/* signal_inherit_test.c - signal state across fork, clone and execve.
 *
 * Compiled by scripts/create-data-disk.sh (static, musl) and run by the kernel
 * test runner.  POSIX.1-2017:
 *   fork()  the child has a copy of the parent's signal actions and mask, and
 *           no pending signal;
 *   exec    caught signals go back to the default action, ignored ones stay
 *           ignored, the mask and the pending signals are kept.
 * clone3(2): CLONE_CLEAR_SIGHAND resets the caught signals of the child only.
 *
 * Every case runs in a worker process that first gives itself a known signal
 * state (arm()), so no case depends on another one or on inheritance.  What a
 * process finds is a set of facts (look()), handed on as its exit status.
 *
 * fork is made with syscall(2): the library's fork() blocks all signals and has
 * the child restore the mask from memory, which hides a mask the kernel lost.
 * Signals are sent with kill(): raise() uses a thread id the library caches.
 *
 * One "[SIGINHERIT] PASS|FAIL <case>" line per case; the exit status is the
 * number of failed cases.  argv[0] must be the path of this program.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define BIT(sig) (1ULL << ((sig) - 1))
#define BLOCKED (BIT(SIGTERM) | BIT(SIGUSR2) | BIT(SIGCHLD))
#define PENDING (BIT(SIGUSR2) | BIT(SIGCHLD))
#define USR1_FLAGS SA_RESTART
#define USR1_MASK BIT(SIGWINCH)
#define CLEAR_SIGHAND 0x100000000ULL
#define BAD_ELF "/tmp/signal_inherit_bad"

/* Facts about the calling process. */
enum {
    CAUGHT = 1,     /* SIGUSR1 has the handler, flags and mask of arm() */
    DEFAULTED = 2,  /* SIGUSR1 has the default action, no flags, no mask */
    IGNORED = 4,    /* SIGHUP is ignored */
    MASKED = 8,     /* exactly the signals of arm() are blocked */
    KEPT = 16,      /* exactly the signals of arm() are pending */
    EMPTY = 32,     /* nothing is pending */
};
#define SURVIVED 64             /* a signal sent to oneself did not end it */
#define KILLED(sig) (128 + (sig))

/* The kernel's layout, to see the flags without the library's changes. */
struct kact { uint64_t handler, flags, restorer, mask; };

static const char *self;
static int failures;
static volatile sig_atomic_t usr1_ran;

static void on_usr1(int sig) { (void)sig; usr1_ran++; }
static void on_chld(int sig) { (void)sig; }

static long raw_fork(void) { return syscall(SYS_fork); }

/* Two caught signals, one ignored, three blocked and two of those pending. */
static void arm(void)
{
    struct sigaction sa;
    uint64_t set = BLOCKED;

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_usr1;
    sa.sa_flags = USR1_FLAGS;
    sigaddset(&sa.sa_mask, SIGWINCH);
    sigaction(SIGUSR1, &sa, NULL);
    signal(SIGCHLD, on_chld);
    signal(SIGHUP, SIG_IGN);
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, &set, NULL, 8);
    kill(getpid(), SIGUSR2);
    kill(getpid(), SIGCHLD);
}

static int look(void)
{
    struct kact usr1 = { 0 }, hup = { 0 };
    uint64_t blocked = 0, pending = ~0ULL;
    int facts = 0;

    syscall(SYS_rt_sigaction, SIGUSR1, NULL, &usr1, 8);
    syscall(SYS_rt_sigaction, SIGHUP, NULL, &hup, 8);
    syscall(SYS_rt_sigprocmask, SIG_BLOCK, NULL, &blocked, 8);
    syscall(SYS_rt_sigpending, &pending, 8);
    if (usr1.handler == (uint64_t)(uintptr_t)on_usr1
        && (usr1.flags & USR1_FLAGS) == USR1_FLAGS && usr1.mask == USR1_MASK)
        facts |= CAUGHT;
    if (usr1.handler == 0 && usr1.flags == 0 && usr1.mask == 0)
        facts |= DEFAULTED;
    if (hup.handler == 1) facts |= IGNORED;
    if (blocked == BLOCKED) facts |= MASKED;
    if (pending == PENDING) facts |= KEPT;
    if (pending == 0) facts |= EMPTY;
    return facts;
}

/* Exit status of `pid`, or KILLED(signal). */
static int outcome(long pid)
{
    int st;
    if (pid <= 0)
        return -1;
    while (waitpid((pid_t)pid, &st, 0) != pid)
        if (errno != EINTR)
            return -1;
    return WIFSIGNALED(st) ? KILLED(WTERMSIG(st)) : WEXITSTATUS(st);
}

/* Replace the image; the new one does what `what` says (see main). */
static int become(const char *path, const char *what)
{
    char *const argv[] = { (char *)self, (char *)what, NULL };
    char *const envp[] = { NULL };
    execve(path, argv, envp);
    return 0;
}

/* ── The cases; each runs in its own armed worker ─────────────────────────── */

static int by_fork(void)
{
    long pid = raw_fork();
    if (pid == 0) _exit(look());
    return outcome(pid);
}

static int by_exec(void) { return become(self, "look"); }

static int by_fork_exec(void)
{
    long pid = raw_fork();
    if (pid == 0) _exit(become(self, "look"));
    return outcome(pid);
}

static int exec_look(void *arg) { (void)arg; _exit(become(self, "look")); }

static int by_vfork_exec(void)
{
    static char stack[32768] __attribute__((aligned(16)));
    /* A diagnostic in test kernels reads the 8 KiB above the stack pointer of
     * a vfork-style parent; keep that much of the stack mapped. */
    char room[16384];
    memset(room, 0, sizeof room);
    __asm__ volatile("" : : "r"(room) : "memory");
    return outcome(clone(exec_look, stack + sizeof stack,
                         CLONE_VM | CLONE_VFORK | SIGCHLD, NULL));
}

static int by_clone3_clear(void)
{
    /* flags, pidfd, child_tid, parent_tid, exit_signal, stack, size, tls */
    uint64_t args[8] = { CLEAR_SIGHAND, 0, 0, 0, SIGCHLD, 0, 0, 0 };
    long pid = syscall(SYS_clone3, args, sizeof args);
    if (pid == 0) _exit(look());
    return outcome(pid);
}

/* Handlers cannot be both shared and cleared: EINVAL, whatever kind of child is
 * asked for.  One bit for each kind that was refused. */
static int clone3_share_and_clear(void)
{
    static const uint64_t kinds[] = {
        0, CLONE_VM | CLONE_VFORK, CLONE_VM | CLONE_THREAD,
    };
    int refused = 0;
    for (int i = 0; i < 3; i++) {
        uint64_t args[8] = { CLEAR_SIGHAND | CLONE_SIGHAND | kinds[i] };
        long pid;
        args[4] = kinds[i] & CLONE_THREAD ? 0 : SIGCHLD;
        pid = syscall(SYS_clone3, args, sizeof args);
        if (pid == 0) _exit(0);
        if (pid == -1 && errno == EINVAL) refused |= 1 << i;
    }
    return refused;
}

/* Bit 32 is no flag of clone(2), whose flags are 32 bits wide. */
static int by_clone_bit32(void)
{
    long pid = syscall(SYS_clone, CLEAR_SIGHAND | SIGCHLD, 0, 0, 0, 0);
    if (pid == 0) _exit(look());
    return outcome(pid);
}

/* The child's copy of the handler runs, and only there. */
static int caught_in_child(void)
{
    long pid = raw_fork();
    int got;
    if (pid == 0) {
        for (int i = 0; i < 500 && !usr1_ran; i++)
            usleep(10 * 1000);
        _exit(usr1_ran == 1 ? SURVIVED : 0);
    }
    if (pid < 0) return -1; /* kill(-1) is for every process */
    kill((pid_t)pid, SIGUSR1);
    got = outcome(pid);
    return usr1_ran == 0 ? got : 0;
}

/* What the child changes afterwards is its own. */
static int child_changes(void)
{
    long pid = raw_fork();
    if (pid == 0) {
        uint64_t none = 0;
        signal(SIGUSR1, SIG_IGN);
        signal(SIGHUP, SIG_DFL);
        syscall(SYS_rt_sigprocmask, SIG_SETMASK, &none, NULL, 8);
        _exit(0);
    }
    return outcome(pid) == 0 ? look() : 0;
}

static int hup_after_fork_exec(void)
{
    long pid = raw_fork();
    if (pid == 0) _exit(become(self, "hup"));
    return outcome(pid);
}

static int usr1_after_exec(void) { return become(self, "usr1"); }

/* An execve that fails, early or late, leaves the caller as it was. */
static int failed_exec(void)
{
    become("/tmp/signal_inherit_absent", "look");
    become(BAD_ELF, "look");
    return look();
}

static void check(const char *name, int (*fn)(void), int want)
{
    long pid = raw_fork();
    int got;
    if (pid == 0) {
        arm();
        _exit(look() == (CAUGHT | IGNORED | MASKED | KEPT) ? fn() : 0);
    }
    got = outcome(pid);
    printf("[SIGINHERIT] %s %s (got %#x, want %#x)\n",
           got == want ? "PASS" : "FAIL", name, got, want);
    fflush(stdout);
    failures += got != want;
}

int main(int argc, char **argv)
{
    static const char bad[64] = "\177ELF";
    int fd;

    self = argv[0];
    if (argc > 1) {
        if (strcmp(argv[1], "look") == 0) return look();
        kill(getpid(), strcmp(argv[1], "hup") == 0 ? SIGHUP : SIGUSR1);
        return SURVIVED;
    }
    fd = open(BAD_ELF, O_CREAT | O_TRUNC | O_WRONLY, 0755);
    if (fd < 0 || write(fd, bad, sizeof bad) != (ssize_t)sizeof bad)
        return 99;
    close(fd);

    check("fork: actions and mask copied, nothing pending", by_fork,
          CAUGHT | IGNORED | MASKED | EMPTY);
    check("fork: the child's changes are its own", child_changes,
          CAUGHT | IGNORED | MASKED | KEPT);
    check("fork: a caught signal runs the child's handler", caught_in_child, SURVIVED);
    check("exec: caught to default, ignored, mask and pending kept", by_exec,
          DEFAULTED | IGNORED | MASKED | KEPT);
    check("exec: a formerly caught signal has its default action", usr1_after_exec,
          KILLED(SIGUSR1));
    check("exec: a failed call changes nothing", failed_exec,
          CAUGHT | IGNORED | MASKED | KEPT);
    check("fork and exec", by_fork_exec, DEFAULTED | IGNORED | MASKED | EMPTY);
    check("fork and exec: an ignored signal does no harm", hup_after_fork_exec, SURVIVED);
    check("clone(CLONE_VM | CLONE_VFORK) and exec", by_vfork_exec,
          DEFAULTED | IGNORED | MASKED | EMPTY);
    check("clone3(CLONE_CLEAR_SIGHAND)", by_clone3_clear,
          DEFAULTED | IGNORED | MASKED | EMPTY);
    check("clone3: CLONE_CLEAR_SIGHAND with CLONE_SIGHAND is EINVAL",
          clone3_share_and_clear, 7);
    check("clone: bit 32 of the flags means nothing", by_clone_bit32,
          CAUGHT | IGNORED | MASKED | EMPTY);
    unlink(BAD_ELF);
    printf("[SIGINHERIT] done failures=%d\n", failures);
    return failures;
}
