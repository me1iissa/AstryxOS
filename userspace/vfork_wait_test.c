/* vfork_wait_test.c — a CLONE_VFORK parent stays suspended until its child
 * calls execve(2) or _exit(2).
 *
 * Compiled by scripts/create-data-disk.sh (musl, static) and run by the
 * kernel test runner as /disk/bin/vfork_wait_test.
 *
 * vfork(2): "the calling thread is suspended until the child terminates ...
 * or it makes a call to execve(2)"; clone(2) CLONE_VFORK says the same.
 * Each case creates a CLONE_VM | CLONE_VFORK child, through clone(2) or
 * clone3(2), that ends in _exit(2) or execve(2):
 *
 *   prompt  the child finishes at once.  The parent must resume because of
 *           that, with the child's pid, and wait4(2) must return the child's
 *           exit status.  The resume must also be fast: the best of up to
 *           PROMPT_TRIES tries must stay under PROMPT_EXIT_NS, or
 *           PROMPT_EXEC_NS for execve, which includes loading the program.
 *           Taking the best try keeps a stalled host from failing the case.
 *           The bounds leave room for the serial console, whose lines during
 *           the resume cost 40 to 80 ms on some hosts; a smaller delay is
 *           not detected, only printed as lag_us.
 *   held    the child first blocks reading the pipe at fd HOLD_RD.  The test
 *           runner makes the suspended parent runnable several times, then
 *           writes the byte that releases the child.  The parent must not
 *           return from the clone call before the child is done.
 *
 * With argument "killed", the child does neither: it is ended by somebody else
 * while it is blocked, in user mode or in a system call (enum end below).  That
 * too is the child terminating: the parent must resume well before the time
 * limit, no thread of the child may run any more by then, the stack the kernel mapped
 * for it must be gone, and wait4(2) must return how it ended.  There is no case
 * for kill(2) of a child blocked in read(2): the kernel does not yet interrupt
 * a pipe read for a signal that arrives during it, so that child stays alive.
 *
 * One "[VFORK_WAIT] PASS|FAIL <case>" line per case; exit status is the
 * number of failed cases.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SELF    "/disk/bin/vfork_wait_test"
#define HOLD_RD 10 /* the test runner finds the hold pipe by this number */
#define HOLD_WR 11
#define FLAGS   (CLONE_VM | CLONE_VFORK | SIGCHLD)
#define EXIT_CODE 42
#define EXEC_CODE 7
#define PROMPT_TRIES   5
#define PROMPT_EXIT_NS 250000000LL  /* 250 ms */
#define PROMPT_EXEC_NS 500000000LL  /* 500 ms */
/* No single resume may take this long: it means the parent was woken by the
 * kernel's own time limit (about 5 s) and not by the child. */
#define TIME_LIMIT_NS  3000000000LL

struct child_arg {
    int hold, do_exec;
    volatile int done;        /* set right before _exit / execve */
    volatile long long done_ns;
};

/* The first 64 bytes of struct clone_args (clone3(2)). */
struct clone3_args {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal;
    uint64_t stack, stack_size, tls;
};

static char child_stack[64 * 1024] __attribute__((aligned(16)));
static int failures;

static long long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static int child_main(void *p) {
    struct child_arg *a = p;
    char *argv[] = { SELF, "child", NULL };
    char *envp[] = { NULL };
    char b;
    if (a->hold)
        while (read(HOLD_RD, &b, 1) < 0 && errno == EINTR) {}
    a->done_ns = now_ns();
    a->done = 1;
    if (a->do_exec) execve(SELF, argv, envp);
    _exit(EXIT_CODE); /* also the "execve failed" exit: wrong code there */
}

static long clone3_call(uint64_t flags, uint64_t exit_signal, char *stack, size_t size,
                        int (*fn)(void *), void *arg) {
    struct clone3_args ca = {
        .flags = flags, .exit_signal = exit_signal,
        .stack = (uintptr_t)stack, .stack_size = size,
    };
    register void *r8 __asm__("r8") = arg;
    long ret = SYS_clone3;
    /* The child starts on its own empty stack with the caller's registers. */
    __asm__ volatile("syscall\n\t"
                     "test %%rax, %%rax\n\t"
                     "jnz 1f\n\t"
                     "xor %%ebp, %%ebp\n\t"
                     "mov %%r8, %%rdi\n\t"
                     "call *%%rdx\n\t"
                     "hlt\n"
                     "1:"
                     : "+a"(ret)
                     : "D"(&ca), "S"(sizeof ca), "d"(fn), "r"(r8)
                     : "rcx", "r11", "memory", "cc");
    if (ret < 0) { errno = (int)-ret; return -1; }
    return ret;
}

static long clone3_vfork(int (*fn)(void *), struct child_arg *a) {
    return clone3_call(CLONE_VM | CLONE_VFORK, SIGCHLD, child_stack, sizeof child_stack, fn, a);
}

/* Run one case and return 1 if the resume was fast enough.  When it was only
 * too slow and `last` is 0, print nothing so that the caller can try again. */
static int run_case(int use_clone3, int do_exec, int hold, int last) {
    struct child_arg a = { .hold = hold, .do_exec = do_exec };
    int fds[2], status = 0, want = do_exec ? EXEC_CODE : EXIT_CODE;
    int slow = 0;
    char why[96] = "";

    if (hold) {
        if (pipe(fds) != 0 || dup2(fds[0], HOLD_RD) < 0 || dup2(fds[1], HOLD_WR) < 0)
            snprintf(why, sizeof why, "pipe setup errno=%d", errno);
        close(fds[0]);
        close(fds[1]);
    }
    long pid = use_clone3 ? clone3_vfork(child_main, &a)
                          : clone(child_main, child_stack + sizeof child_stack, FLAGS, &a);
    long long back_ns = now_ns();
    int early = !a.done;
    if (pid <= 0) {
        snprintf(why, sizeof why, "clone returned %ld errno=%d", pid, errno);
    } else {
        /* Resumed too early: let the child finish so the next case is clean. */
        if (early && hold && write(HOLD_WR, "x", 1) != 1)
            snprintf(why, sizeof why, "release errno=%d", errno);
        pid_t r = waitpid((pid_t)pid, &status, 0);
        if (early)
            snprintf(why, sizeof why, "parent resumed while the child was still running");
        else if (r != pid || !WIFEXITED(status) || WEXITSTATUS(status) != want)
            snprintf(why, sizeof why, "waitpid=%d (pid %ld) status=%#x want exit %d",
                     (int)r, pid, (unsigned)status, want);
        else if (back_ns - a.done_ns > TIME_LIMIT_NS)
            snprintf(why, sizeof why, "parent resumed long after the child was done");
        else if (!hold && back_ns - a.done_ns > (do_exec ? PROMPT_EXEC_NS : PROMPT_EXIT_NS)) {
            slow = 1;
            snprintf(why, sizeof why, "parent resumed late in each of %d tries", PROMPT_TRIES);
        }
    }
    if (hold) {
        close(HOLD_RD);
        close(HOLD_WR);
    }
    if (slow && !last) return 0;
    printf("[VFORK_WAIT] %s %s %s %s lag_us=%lld%s%s\n", why[0] ? "FAIL" : "PASS",
           use_clone3 ? "clone3" : "clone", do_exec ? "execve" : "_exit",
           hold ? "held" : "prompt", early ? -1LL : (back_ns - a.done_ns) / 1000,
           why[0] ? " : " : "", why);
    fflush(stdout);
    if (why[0]) failures++;
    return 1;
}

/* ---- "killed": the child is ended by somebody else ---------------------- */

/* A child for the test runner to end opens one of these when it is ready: */
#define KILL_RD   12 /* end it once it is blocked, reading this pipe */
#define KILL_SPIN 13 /* end it now, it loops in user mode */
#define BLOCK_RD  14
#define KILLED_NS 2000000000LL /* 2 s: the kernel's time limit is about 5 s */
#define CTL_MAGIC 0x45584954524c53UL /* test-mode getpid(CTL_MAGIC, op, arg) */
#define OP_GROUP_EXIT_AT 3
#define AT_EXEC          1

enum state { IN_READ, IN_POLL, IN_SYSCALLS, IN_USER,
             IN_READ_SPINNER /* in read, while a thread of the child is in user mode */ };
enum end {
    BY_SIGKILL,   /* kill(2) from a third process */
    BY_GROUP,     /* kill(2) of the parent's process group, which it ignores */
    BY_KERNEL,    /* the test runner ends the process from outside */
    BY_SIBLING,   /* another thread of the child calls exit_group(2) */
    IN_EXEC,      /* as if by another thread, in the middle of its execve(2) */
};
static const struct kill_case { const char *name; enum end end; enum state state; } kill_cases[] = {
    { "SIGKILL, looping in system calls",         BY_SIGKILL, IN_SYSCALLS },
    { "SIGKILL, blocked in poll",                 BY_SIGKILL, IN_POLL },
    { "group SIGTERM, blocked in poll",           BY_GROUP,   IN_POLL },
    { "ended from outside, blocked in read",      BY_KERNEL,  IN_READ },
    { "ended from outside, in user mode",         BY_KERNEL,  IN_USER },
    { "ended from outside, a thread in user mode", BY_KERNEL, IN_READ_SPINNER },
    { "sibling's exit_group, blocked in read",    BY_SIBLING, IN_READ },
    { "sibling's exit_group, in system calls",    BY_SIBLING, IN_SYSCALLS },
    { "sibling's exit_group, in user mode",       BY_SIBLING, IN_USER },
    { "group exit during its execve",             IN_EXEC,    IN_READ },
};

static struct shared { volatile int child; volatile long long end_ns; } *shared;
static const struct kill_case *kc;
static volatile unsigned long beats; /* advances while the child loops */
static char sibling_stack[16 * 1024] __attribute__((aligned(16)));

static void sleep_ms(long ms) {
    nanosleep(&(struct timespec){ 0, ms * 1000000L }, NULL);
}

static int sibling_main(void *arg) {
    sleep_ms(50);
    shared->end_ns = now_ns();
    syscall(SYS_exit_group, EXIT_CODE);
    return arg != NULL;
}

static int spinner_main(void *arg) {
    for (;;) beats++;
    return arg != NULL;
}

static int killed_child(void *p) {
    char *argv[] = { SELF, "child", NULL }, *envp[] = { NULL }, b;
    (void)p;
    signal(SIGTERM, SIG_DFL);
    int (*thread)(void *) = kc->end == BY_SIBLING ? sibling_main
                          : kc->state == IN_READ_SPINNER ? spinner_main : NULL;
    if (thread
        && clone3_call(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
                       | CLONE_SYSVSEM, 0, sibling_stack, sizeof sibling_stack, thread, NULL) < 0)
        _exit(1);
    if (thread == spinner_main) while (!beats) sleep_ms(1);
    shared->end_ns = now_ns(); /* overwritten by whoever ends us later */
    shared->child = (int)syscall(SYS_getpid);
    if (kc->end == IN_EXEC) {
        syscall(SYS_getpid, CTL_MAGIC, OP_GROUP_EXIT_AT, AT_EXEC << 8 | EXIT_CODE);
        execve(SELF, argv, envp);
        _exit(2);
    }
    if (kc->end == BY_KERNEL) dup2(BLOCK_RD, kc->state == IN_USER ? KILL_SPIN : KILL_RD);
    if (kc->state == IN_READ || kc->state == IN_READ_SPINNER) syscall(SYS_read, BLOCK_RD, &b, 1);
    if (kc->state == IN_POLL) poll(&(struct pollfd){ BLOCK_RD, POLLIN, 0 }, 1, -1);
    if (kc->state == IN_SYSCALLS) for (;;) { beats++; syscall(SYS_getppid); }
    if (kc->state == IN_USER) for (;;) beats++;
    _exit(3); /* read or poll returned */
}

/* The third process: waits for the child to be under way, then kills. */
static void killer(pid_t parent) {
    setpgid(0, 0);
    while (!shared->child) sleep_ms(5);
    sleep_ms(50);
    shared->end_ns = now_ns();
    if (kc->end == BY_GROUP) kill(-parent, SIGTERM); else kill(shared->child, SIGKILL);
    _exit(0);
}

static int vfork_stack_mapped(void) {
    char line[256];
    int found = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return -1;
    while (fgets(line, sizeof line, f)) found |= strstr(line, "[vfork-stack]") != NULL;
    fclose(f);
    return found;
}

static void run_killed(int use_clone3) {
    int fds[2], status = 0, sig = 0, want;
    int loops = kc->state >= IN_SYSCALLS;
    char why[128] = "";
    pid_t k = -1, r = 0;

    shared->child = 0;
    shared->end_ns = 0;
    beats = 0;
    if (pipe(fds) != 0 || dup2(fds[0], BLOCK_RD) < 0) snprintf(why, sizeof why, "pipe");
    close(fds[0]);
    fflush(stdout);
    if (kc->end == BY_SIGKILL || kc->end == BY_GROUP) {
        pid_t me = getpid();
        if ((k = fork()) == 0) killer(me);
    }
    long pid = use_clone3 ? clone3_vfork(killed_child, NULL)
                          : clone(killed_child, child_stack + sizeof child_stack, FLAGS, NULL);
    unsigned long seen = beats;
    long long lag = now_ns() - shared->end_ns;
    int mapped = vfork_stack_mapped();
    sleep_ms(30);
    int ran_on = beats != seen;

    /* A child that nobody could end must not hang the test: let it go. */
    for (int i = 0; pid > 0 && r == 0 && i < 100; i++) {
        r = waitpid((pid_t)pid, &status, WNOHANG);
        if (r == 0) sleep_ms(10);
    }
    int alive = pid > 0 && r == 0;
    if (alive) { write(fds[1], "x", 1); r = waitpid((pid_t)pid, &status, 0); }
    if (kc->end == BY_SIGKILL || kc->end == BY_KERNEL) sig = SIGKILL;
    if (kc->end == BY_GROUP) sig = SIGTERM;
    want = sig ? sig : EXIT_CODE << 8;

    if (why[0]) {}
    else if (pid <= 0) snprintf(why, sizeof why, "clone returned %ld errno=%d", pid, errno);
    else if (!shared->child || !shared->end_ns || (loops && !seen))
        snprintf(why, sizeof why, "the child ended before it was in the state to test");
    else if (ran_on) snprintf(why, sizeof why, "the child still ran after the parent resumed");
    else if (alive) snprintf(why, sizeof why, "the child was still alive 1 s after the parent resumed");
    else if (r != pid || status != want)
        snprintf(why, sizeof why, "waitpid=%d (pid %ld) status=%#x want %#x", (int)r, pid, (unsigned)status, (unsigned)want);
    else if (mapped) snprintf(why, sizeof why, "the child's stack is still mapped (%d)", mapped);
    else if (lag > KILLED_NS) snprintf(why, sizeof why, "parent resumed long after the child ended");
    printf("[VFORK_WAIT] %s %s killed: %s lag_us=%lld%s%s\n", why[0] ? "FAIL" : "PASS",
           use_clone3 ? "clone3" : "clone", kc->name, lag / 1000, why[0] ? " : " : "", why);
    fflush(stdout);
    if (why[0]) failures++;
    if (k > 0) waitpid(k, NULL, 0);
    close(BLOCK_RD);
    close(fds[1]);
}

static int run_killed_cases(void) {
    shared = mmap(NULL, sizeof *shared, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) return 99;
    setpgid(0, 0);
    signal(SIGTERM, SIG_IGN);
    for (size_t i = 0; i < sizeof kill_cases / sizeof kill_cases[0]; i++)
        for (int c3 = 0; c3 < 2; c3++) {
            kc = &kill_cases[i];
            run_killed(c3);
        }
    return failures;
}

int main(int argc, char **argv) {
    /* Test builds of the kernel log 8 KiB of the caller's stack above its
     * stack pointer at each vfork-style clone; keep that range mapped. */
    volatile char pad[16 * 1024];
    if (argc > 1 && strcmp(argv[1], "child") == 0) _exit(EXEC_CODE);
    for (size_t i = 0; i < sizeof pad; i += 1024) pad[i] = 0;
    if (argc > 1 && strcmp(argv[1], "killed") == 0) return run_killed_cases();
    for (int hold = 0; hold < 2; hold++)
        for (int c3 = 0; c3 < 2; c3++)
            for (int ex = 0; ex < 2; ex++)
                for (int try = 1; !run_case(c3, ex, hold, try == PROMPT_TRIES); try++) {}
    return failures;
}
