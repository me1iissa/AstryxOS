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
 * One "[VFORK_WAIT] PASS|FAIL <case>" line per case; exit status is the
 * number of failed cases.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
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

static long clone3_vfork(struct child_arg *a) {
    struct clone3_args ca = {
        .flags = CLONE_VM | CLONE_VFORK, .exit_signal = SIGCHLD,
        .stack = (uintptr_t)child_stack, .stack_size = sizeof child_stack,
    };
    register struct child_arg *r8 __asm__("r8") = a;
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
                     : "D"(&ca), "S"(sizeof ca), "d"(child_main), "r"(r8)
                     : "rcx", "r11", "memory", "cc");
    if (ret < 0) { errno = (int)-ret; return -1; }
    return ret;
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
    long pid = use_clone3 ? clone3_vfork(&a)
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

int main(int argc, char **argv) {
    /* Test builds of the kernel log 8 KiB of the caller's stack above its
     * stack pointer at each vfork-style clone; keep that range mapped. */
    volatile char pad[16 * 1024];
    if (argc > 1 && strcmp(argv[1], "child") == 0) _exit(EXEC_CODE);
    for (size_t i = 0; i < sizeof pad; i += 1024) pad[i] = 0;
    for (int hold = 0; hold < 2; hold++)
        for (int c3 = 0; c3 < 2; c3++)
            for (int ex = 0; ex < 2; ex++)
                for (int try = 1; !run_case(c3, ex, hold, try == PROMPT_TRIES); try++) {}
    return failures;
}
