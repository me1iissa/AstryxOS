/* signal_wake_test.c — a signal that ends a process ends it while it sleeps.
 *
 * Compiled by scripts/create-data-disk.sh (musl, static) and run by the kernel
 * test runner as /disk/bin/signal_wake_test SECTION:
 *
 *   sites    SIGKILL, SIGTERM and SIGINT with their default action, sent to a
 *            process asleep in each kind of blocking call.  The call ends, and
 *            with it the process (signal(7)); wait4(2) reports the signal.
 *   threads  the same for a process of eight threads that all sleep, for one of
 *            whose two sleeping threads only one may take the signal, and for
 *            signals that must not end a sleep because they are blocked or ignored.
 *   vfork    the parent of a CLONE_VFORK child is killed while it waits for the
 *            child, which goes on in the memory they shared: also when the parent
 *            has been waited for (wait4(2)) at once, with memory it has not used
 *            before, and up to its execve(2).
 *   terminals  as sites, for a read of the terminal on descriptor 0 and of either
 *            end of a pseudo-terminal, and Ctrl-C typed at a sleeping program.
 *   race     kills at a random moment around the start of a sleep, for RACE_MS
 *            or ROUNDS of them.
 *   masks    the set of blocked signals belongs to a thread (pthread_sigmask(3),
 *            clone(2)): what one thread blocks, others still take, also while
 *            threads are created and processes forked at the same time.
 *   directed signals sent to one thread (tgkill(2), raise(3), pthread_cancel(3)):
 *            each thread has its own, whatever the others have pending, and takes
 *            them along when it ends; and the blocked set after execve(2).
 *   status       a process that a signal ends reports that signal, whatever its
 *                other threads do meanwhile;
 *   exit-signal  SIGTERM for a thread that is ending already, sent by a hook in
 *            the kernel of the test runner when the thread's exit status is 0x51.
 *   loop [N] the eight threads of `threads` and SIGTERM again and again, after N
 *            to N + 150 ms.  Run by hand, to measure how often it fails; where
 *            writing the kernel's log takes real time, N has to be about 300 for
 *            the threads to be there.
 *
 * "Ends" means within LIMIT_MS of kill(2).  A process that has not ended after
 * GIVE_UP_MS counts as one that never does.  The program passes on any system
 * that keeps to signal(7), with one exception: "exit_group after SIGQUIT" in
 * `status`.  POSIX leaves open which of the two is first there, and a system may
 * let the exit win.
 *
 * One "[SIGWAKE] PASS|FAIL <case>" line per case; the exit status is the number
 * of failed cases.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define LIMIT_MS   200
#define GIVE_UP_MS 1000
#define SETTLE_MS  40           /* for a child to fall asleep */
/* The race stops after this many kills or this much time.  Where writing the
 * kernel's log takes real time, as on a virtual serial line, a round takes about
 * 100 ms, else 25. */
#define ROUNDS     500
#define RACE_MS    20000
#define MIN_ROUNDS 50
#define PATIENCE_MS 10000       /* where only the outcome counts, not the time */
#define LONG_S     30           /* a sleep that outlasts the test */
#define FUTEX_WAIT 0            /* futex(2); musl has no <linux/futex.h> */
#define BIT(sig) (1ULL << ((sig) - 1))

static int failures;

static void check(int ok, const char *name, const char *fmt, ...) {
    char buf[320], why[200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(why, sizeof why, fmt, ap);
    va_end(ap);
    int n = snprintf(buf, sizeof buf, "[SIGWAKE] %s %s: %s\n", ok ? "PASS" : "FAIL", name, why);
    if (n > 0) write(1, buf, (size_t)n);
    if (!ok) failures++;
}

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void sleep_ms(long ms) {
    struct timespec t = { ms / 1000, ms % 1000 * 1000000 };
    nanosleep(&t, NULL);
}

static const char *sig_name(int sig) {
    return sig == SIGKILL ? "SIGKILL" : sig == SIGTERM ? "SIGTERM" : "SIGINT";
}

/* Wait for `pid` to end, at most `ms`.  Its wait status, or -1.  With `keep` it
 * stays there to be waited for again. */
static int wait_end(pid_t pid, long ms, long *took, int keep) {
    long start = now_ms();
    for (;;) {
        siginfo_t info = { 0 };
        int r = waitid(P_PID, pid, &info, WEXITED | WNOHANG | (keep ? WNOWAIT : 0));
        *took = now_ms() - start;
        if (r == 0 && info.si_pid == pid)
            return info.si_code == CLD_EXITED ? info.si_status << 8 : info.si_status;
        if (r < 0 || *took >= ms) return -1;
        sleep_ms(5);
    }
}
static int reap(pid_t pid, long ms, long *took) { return wait_end(pid, ms, took, 0); }

/* Judge how `pid` ends by `sig`, which has just been sent; `keep` as above. */
static void judge_end(pid_t pid, int sig, const char *full, int keep) {
    long took;
    int st = wait_end(pid, GIVE_UP_MS, &took, keep);
    if (st == -1) check(0, full, "still there after %ld ms", took);
    else check(WIFSIGNALED(st) && WTERMSIG(st) == sig && took <= LIMIT_MS, full,
               "status %#x after %ld ms", st, took);
}

/* Send `sig` to `pid` and judge how it ended; `keep` as above. */
static void kill_and_judge(pid_t pid, int sig, const char *name, int keep) {
    char full[96];
    snprintf(full, sizeof full, "%s %s", name, sig_name(sig));
    if (kill(pid, sig) != 0) { check(0, full, "kill: errno %d", errno); return; }
    judge_end(pid, sig, full, keep);
}

/* ── Places to sleep.  Each returns only if the call did ───────────────────── */

static long futex_wait(volatile uint32_t *word, const struct timespec *limit) {
    return syscall(SYS_futex, word, FUTEX_WAIT, *word, limit, NULL, 0);
}

static void in_nanosleep(void) { sleep_ms(LONG_S * 1000); }

/* The system-call gate of vector 0x80.  Not used on a host, where that gate has
 * other numbers. */
static void int80_read(int fd) {
    char b;
    long ret;
    __asm__ volatile("int $0x80" : "=a"(ret)
        : "a"(SYS_read), "D"((long)fd), "S"(&b), "d"(1L) : "memory", "cc");
    /* This way back delivers nothing by itself, so make no other call: the
     * signal must have been acted on. */
    for (;;) __asm__ volatile("pause");
}
static void in_int80_pipe_read(void) {
    int p[2];
    if (pipe(p) == 0) int80_read(p[0]);
}

static void in_pipe_read(void) {
    int p[2]; char b;
    if (pipe(p) == 0) read(p[0], &b, 1);
}

static void in_pipe_write(void) {
    static char page[4096];
    int p[2];
    if (pipe(p) == 0) while (write(p[1], page, sizeof page) > 0) { }
}

/* More than fits: a partial write, then a sleep. */
static void in_large_pipe_write(void) {
    static char big[1 << 20];
    int p[2];
    if (pipe(p) == 0) write(p[1], big, sizeof big);
}

static void in_eventfd_read(void) {
    uint64_t v;
    read(eventfd(0, 0), &v, sizeof v);
}

/* For section_loop(): with `meet` set, the last thread is created when this one
 * is about to fork, which it does after a delay. */
static volatile int meet, delay;
static void in_wait4(void) {
    pid_t me = getpid();
    meet = 0;
    for (int i = delay; i > 0; i--) meet = 0;
    if (fork() == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != me) _exit(0);  /* it was killed before that */
        sleep_ms(LONG_S * 1000);
        _exit(0);
    }
    waitpid(-1, NULL, 0);
}

static void in_futex(void) {
    static volatile uint32_t word;
    futex_wait(&word, NULL);
}

static void in_timed_futex(void) {
    static volatile uint32_t word;
    struct timespec t = { LONG_S, 0 };
    futex_wait(&word, &t);
}

static void in_sigsuspend(void) {
    sigset_t none;
    sigemptyset(&none);
    sigsuspend(&none);
}

static void in_poll(void) {
    struct pollfd p = { eventfd(0, 0), POLLIN, 0 };
    while (poll(&p, 1, -1) < 0 && errno == EINTR) { }
}

static void in_select(void) {
    int fd = eventfd(0, 0);
    fd_set r;
    FD_ZERO(&r);
    FD_SET(fd, &r);
    select(fd + 1, &r, NULL, NULL, NULL);
}

static void in_epoll(void) {
    struct epoll_event ev = { .events = EPOLLIN };
    int ep = epoll_create1(0);
    epoll_ctl(ep, EPOLL_CTL_ADD, eventfd(0, 0), &ev);
    epoll_wait(ep, &ev, 1, -1);
}

static void in_accept(void) {
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(20000 + getpid() % 10000) };
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (bind(s, (struct sockaddr *)&a, sizeof a) == 0 && listen(s, 1) == 0) accept(s, NULL, NULL);
}

static void in_local_recvmsg(void) {
    int sv[2]; char b;
    struct iovec io = { &b, 1 };
    struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1 };
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) recvmsg(sv[0], &m, 0);
}

static const struct { const char *name; void (*sleep)(void); } sites[] = {
    { "nanosleep", in_nanosleep }, { "pipe read", in_pipe_read },
    { "full pipe write", in_pipe_write }, { "large pipe write", in_large_pipe_write },
    { "eventfd read", in_eventfd_read }, { "wait4", in_wait4 },
    { "untimed futex", in_futex }, { "timed futex", in_timed_futex },
    { "sigsuspend", in_sigsuspend }, { "poll", in_poll }, { "select", in_select },
    { "epoll_wait", in_epoll }, { "accept", in_accept },
    { "local recvmsg", in_local_recvmsg }, { "pipe read by int 0x80", in_int80_pipe_read },
};

enum { POLL_SITE = 9 };         /* in_poll */

/* Descriptor 0 has to be a terminal, and this process in its foreground group. */
static void in_terminal_read(void) {
    char b;
    read(0, &b, 1);
}

static int pty_pair(int *slave) {
    int m = posix_openpt(O_RDWR | O_NOCTTY);
    if (m < 0 || grantpt(m) != 0 || unlockpt(m) != 0) return -1;
    *slave = open(ptsname(m), O_RDWR | O_NOCTTY);
    return *slave < 0 ? -1 : m;
}
static void in_pty_slave_read(void) {
    int s; char b;
    if (pty_pair(&s) >= 0) read(s, &b, 1);
}
static void in_pty_master_read(void) {
    int s, m = pty_pair(&s); char b;
    if (m >= 0) read(m, &b, 1);
}

static pid_t start(void (*sleep_there)(void)) {
    pid_t pid = fork();
    if (pid == 0) {
        sleep_there();
        _exit(99);      /* the call came back */
    }
    return pid;
}

static void *sleep_at_site(void *site) {
    sites[(long)site].sleep();
    return NULL;
}

static void section_sites(int host) {
    static const int sigs[] = { SIGKILL, SIGTERM, SIGINT };
    for (size_t i = 0; i < sizeof sites / sizeof *sites; i++) {
        if (host && sites[i].sleep == in_int80_pipe_read) continue;
        for (int s = 0; s < 3; s++) {
            pid_t pid = start(sites[i].sleep);
            sleep_ms(SETTLE_MS);
            kill_and_judge(pid, sigs[s], sites[i].name, 0);
        }
    }
    /* Data and signal at the same time: whichever it sees first, it ends. */
    int p[2], bad = 0;
    long took;
    for (int i = 0; i < 10; i++) {
        if (pipe(p) != 0) { bad++; break; }
        pid_t pid = fork();
        if (pid == 0) { char b; while (read(p[0], &b, 1) == 1) { } _exit(99); }
        sleep_ms(SETTLE_MS / 2);
        write(p[1], "x", 1);
        kill(pid, SIGKILL);
        int st = reap(pid, GIVE_UP_MS, &took);
        if (st == -1 || !WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) bad++;
        close(p[0]);
        close(p[1]);
    }
    check(bad == 0, "pipe data and SIGKILL together", "%d of 10 did not end by the signal", bad);
    if (host) return;
    /* The thread that the signal wakes finds a byte, and goes back by a way that
     * delivers no signals; the other one sleeps on. */
    bad = 0;
    for (int i = 0; i < 5; i++) {
        if (pipe(p) != 0) { bad++; break; }
        pid_t pid = fork();
        if (pid == 0) {
            pthread_t t;
            pthread_create(&t, NULL, sleep_at_site, (void *)0);
            int80_read(p[0]);
        }
        sleep_ms(SETTLE_MS);
        kill(pid, SIGTERM);
        write(p[1], "x", 1);
        int st = reap(pid, GIVE_UP_MS, &took);
        if (st == -1) { kill(pid, SIGKILL); reap(pid, GIVE_UP_MS, &took); }
        if (st == -1 || !WIFSIGNALED(st) || WTERMSIG(st) != SIGTERM) bad++;
        close(p[0]);
        close(p[1]);
    }
    check(bad == 0, "SIGTERM, then pipe data for a read by int 0x80",
          "%d of 5 did not end by the signal", bad);
}

static void section_terminals(int host) {
    static const struct { const char *name; void (*sleep)(void); } at[] = {
        { "terminal read", in_terminal_read },
        { "pseudo-terminal slave read", in_pty_slave_read },
        { "pseudo-terminal master read", in_pty_master_read },
    };
    static const int sigs[] = { SIGKILL, SIGTERM, SIGINT };
    check(isatty(0), "descriptor 0 is a terminal", "errno %d", errno);
    for (size_t i = 0; i < sizeof at / sizeof *at; i++)
        for (int s = 0; s < 3; s++) {
            pid_t pid = start(at[i].sleep);
            sleep_ms(SETTLE_MS);
            kill_and_judge(pid, sigs[s], at[i].name, 0);
        }
    if (host) return;
    /* The kernel's test runner presses the keys that a KEYS line names, half a
     * second after it has read the line. */
    long took;
    pid_t pid = start(in_nanosleep);
    setpgid(pid, pid);
    int given = tcsetpgrp(0, pid);
    puts("KEYS 03");
    fflush(stdout);
    int st = reap(pid, 10 * GIVE_UP_MS, &took);
    int back = tcsetpgrp(0, getpgrp());
    if (st == -1) { kill(pid, SIGKILL); reap(pid, GIVE_UP_MS, &took); }
    check(given == 0 && back == 0 && st != -1 && WIFSIGNALED(st) && WTERMSIG(st) == SIGINT,
          "Ctrl-C ends the sleeping foreground program", "tcsetpgrp %d %d, status %#x after %ld ms",
          given, back, st, took);
}

/* ── Threads and blocked signals ───────────────────────────────────────────── */

static void eight_threads(void) {
    pthread_t t;
    /* nanosleep, both pipe calls, a large write, eventfd, wait4, futexes. */
    for (long i = 1; i < 8; i++) {
        while (i == 7 && meet) { }
        pthread_create(&t, NULL, sleep_at_site, (void *)i);
    }
    in_nanosleep();
}

/* SIGTERM is blocked for the thread in sigsuspend(2) only: that thread cannot
 * take it, so the other one has to. */
static void *suspend_without_term(void *unused) {
    uint64_t mask = BIT(SIGTERM);
    (void)unused;
    for (;;) syscall(SYS_rt_sigsuspend, &mask, 8);
    return NULL;
}
static void one_can_take_it(void) {
    pthread_t t;
    pthread_create(&t, NULL, suspend_without_term, NULL);
    sleep_ms(LONG_S * 1000);
}

/* The same with a SIGALRM of the process's own timer, which the thread that
 * cannot take it is the one to notice. */
static void *suspend_without_alarm(void *unused) {
    uint64_t mask = BIT(SIGALRM);
    (void)unused;
    for (;;) syscall(SYS_rt_sigsuspend, &mask, 8);
    return NULL;
}
static void one_can_take_the_alarm(void) {
    pthread_t t;
    struct itimerval in = { .it_value = { .tv_usec = SETTLE_MS * 2000 } };
    setitimer(ITIMER_REAL, &in, NULL);
    pthread_create(&t, NULL, suspend_without_alarm, NULL);
    sleep_ms(LONG_S * 1000);
}

static int set_up[2];           /* a byte says that the signal can do no harm */

/* A blocked signal must neither end nor shorten a sleep. */
static void blocked_term(void) {
    uint64_t mask = BIT(SIGTERM);
    long start_ms = now_ms();
    syscall(SYS_rt_sigprocmask, SIG_BLOCK, &mask, NULL, 8);
    write(set_up[1], "", 1);
    struct timespec t = { 0, 300000000 };
    int r = nanosleep(&t, NULL);
    _exit(r == 0 && now_ms() - start_ms >= 300 ? 7 : 8);
}

/* An ignored one has no effect either, also while other threads sleep. */
static void ignored_term(void) {
    signal(SIGTERM, SIG_IGN);
    long start_ms = now_ms();
    write(set_up[1], "", 1);
    struct timespec t = { 0, 300000000 };
    int r = nanosleep(&t, NULL);
    _exit(r == 0 && now_ms() - start_ms >= 300 ? 7 : 8);
}

static void section_threads(void) {
    static const int sigs[] = { SIGKILL, SIGTERM };
    long took;
    for (int s = 0; s < 2; s++) {
        pid_t pid = start(eight_threads);
        sleep_ms(3 * SETTLE_MS);
        kill_and_judge(pid, sigs[s], "eight sleeping threads", 0);
    }
    pid_t pid = start(one_can_take_it);
    sleep_ms(2 * SETTLE_MS);
    kill_and_judge(pid, SIGTERM, "only the second of two threads can take", 0);

    pid = start(one_can_take_the_alarm);
    sleep_ms(2 * SETTLE_MS);
    judge_end(pid, SIGALRM, "SIGALRM only the second of two threads can take", 0);

    void (*const unharmed[])(void) = { blocked_term, ignored_term };
    for (int i = 0; i < 2; i++) {
        char b;
        if (pipe(set_up) != 0) { check(0, "blocked and ignored", "pipe: errno %d", errno); return; }
        pid = start(unharmed[i]);
        read(set_up[0], &b, 1);
        sleep_ms(SETTLE_MS);
        for (int k = 0; k < 5; k++) { kill(pid, SIGTERM); sleep_ms(10); }
        int st = reap(pid, 10 * GIVE_UP_MS, &took);
        check(st != -1 && WIFEXITED(st) && WEXITSTATUS(st) == 7,
              i ? "ignored SIGTERM does not end nanosleep" : "blocked SIGTERM does not end nanosleep",
              "status %#x", st);
    }
}

/* ── vfork ─────────────────────────────────────────────────────────────────── */

static int report_fd;           /* the child writes a byte when it runs, and one at its end */
static char child_stack[65536] __attribute__((aligned(16)));
static volatile int shared_word = 1;

/* Runs in its parent's memory, before and after the parent has been killed. */
static int vfork_child(void *unused) {
    (void)unused;
    syscall(SYS_write, report_fd, "s", 1);
    for (int i = 0; i < 10; i++) { sleep_ms(50); shared_word++; }
    char b = shared_word == 11 ? 'k' : 'x';
    syscall(SYS_write, report_fd, &b, 1);
    syscall(SYS_exit, 0);
    return 0;
}

/* The parent of this one is gone, reaped, before the byte on `go_fd` comes.  It
 * then writes to pages it has not written before, itself and through read(2):
 * pages that were never used, and pages it still shares with its grandparent. */
static int go_fd;
static char *exec_args[] = { "signal_wake_test", "orphan-exec", NULL, NULL };
static char unused_pages[2][4096] __attribute__((aligned(4096)));
static char shared_pages[2][4096] __attribute__((aligned(4096))) = { { 1 }, { 1 } };

static int orphan_child(void *how) {
    char b;
    syscall(SYS_write, report_fd, "s", 1);
    int ok = syscall(SYS_read, go_fd, &b, 1) == 1
        && syscall(SYS_read, go_fd, unused_pages[0], 1) == 1
        && syscall(SYS_read, go_fd, shared_pages[0], 1) == 1
        && unused_pages[0][0] == 'g' && shared_pages[0][0] == 'g';
    ((volatile char *)unused_pages[1])[0] = 'u';
    ((volatile char *)shared_pages[1])[0] = 'u';
    char *more = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (more == MAP_FAILED) ok = 0;
    else more[4096] = 'u';
    if (ok && how) {
        static char *no_env[] = { NULL };
        execve("/disk/bin/signal_wake_test", exec_args, no_env);
        execve("/proc/self/exe", exec_args, no_env);
        ok = 0;
    }
    syscall(SYS_write, report_fd, ok ? "k" : "x", 1);
    syscall(SYS_exit, 0);
    return 0;
}

static void vfork_orphan(int exec) {
    const char *name = exec ? "child of a killed and reaped vfork parent, up to its execve"
                            : "child of a killed and reaped vfork parent, up to its exit";
    int p[2], go[2];
    char b = 0, num[12];
    if (pipe(p) != 0 || pipe(go) != 0) { check(0, name, "pipe: errno %d", errno); return; }
    shared_pages[0][1] = shared_pages[1][1] = 2;        /* now present, copied on write */
    pid_t pid = fork();
    if (pid == 0) {
        close(p[0]);
        close(go[1]);
        report_fd = p[1];
        go_fd = go[0];
        snprintf(num, sizeof num, "%d", report_fd);
        exec_args[2] = num;
        volatile char room[16384];
        room[0] = 0;
        clone(orphan_child, child_stack + sizeof child_stack, CLONE_VM | CLONE_VFORK | SIGCHLD,
              exec ? exec_args : NULL);
        _exit(99);
    }
    close(p[1]);
    close(go[0]);
    read(p[0], &b, 1);
    sleep_ms(3 * SETTLE_MS);
    kill_and_judge(pid, SIGKILL, "vfork parent, reaped at once", 0);
    b = 0;
    write(go[1], "ggg", 3);
    long n = read(p[0], &b, 1);
    check(n == 1 && b == (exec ? 'e' : 'k'), name, "read %ld byte(s), '%c'", n, b ? b : '-');
    close(p[0]);
    close(go[1]);
}

static void section_vfork(void) {
    static const int sigs[] = { SIGKILL, SIGTERM };
    for (int s = 0; s < 2; s++) {
        int p[2];
        char b = 0;
        if (pipe(p) != 0) { check(0, "vfork", "pipe: errno %d", errno); return; }
        pid_t pid = fork();
        if (pid == 0) {
            close(p[0]);
            report_fd = p[1];
            /* Room above the stack pointer, as a real program has. */
            volatile char room[16384];
            room[0] = 0;
            clone(vfork_child, child_stack + sizeof child_stack, CLONE_VM | CLONE_VFORK | SIGCHLD, NULL);
            _exit(99);
        }
        close(p[1]);
        read(p[0], &b, 1);
        sleep_ms(3 * SETTLE_MS);
        kill_and_judge(pid, sigs[s], "vfork parent of a sleeping child", 1);
        /* End of file without a byte: the child did not get to its end. */
        b = 0;
        long n = read(p[0], &b, 1);
        check(n == 1 && b == 'k', "vfork child goes on after its parent's end",
              "read %ld byte(s), '%c'", n, b ? b : '-');
        close(p[0]);
        waitpid(pid, NULL, 0);
    }
    vfork_orphan(0);
    vfork_orphan(1);
}

/* ── Kills around the start of a sleep ─────────────────────────────────────── */

static void section_race(void) {
    static void (*const places[])(void) = {
        in_nanosleep, in_pipe_read, in_futex, in_eventfd_read, in_pipe_write, in_poll,
        in_timed_futex, in_wait4,
    };
    enum { PLACES = sizeof places / sizeof *places };
    volatile int *ready = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    uint32_t rnd = 2463534242u;
    int i, lost = 0, wrong = 0, late = 0, slowest = 0;
    long worst = 0, begin = now_ms(), starting = 0, ending = 0;
    if (ready == MAP_FAILED) { check(0, "race", "mmap: errno %d", errno); return; }
    for (i = 0; i < ROUNDS && lost < 3 && now_ms() - begin < RACE_MS; i++) {
        long t0 = now_ms();
        *ready = 0;
        pid_t pid = fork();
        if (pid == 0) {
            *ready = 1;
            places[i % PLACES]();
            _exit(99);
        }
        while (!*ready) sched_yield();
        rnd ^= rnd << 13; rnd ^= rnd >> 17; rnd ^= rnd << 5;
        for (volatile uint32_t spin = rnd % 4096; spin; spin--) { }
        long took;
        starting += now_ms() - t0;
        kill(pid, SIGKILL);
        int st = reap(pid, GIVE_UP_MS, &took);
        if (st == -1) lost++;
        else if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) wrong++;
        else if (took > LIMIT_MS) late++;
        if (took > worst) { worst = took; slowest = i; }
        ending += took;
    }
    /* A round that the machine itself held up is no lost signal (the kernel now
     * and then writes a report of all processes to its log, which takes longest
     * on a busy host): a few may be late, but none may stay asleep. */
    check(i >= MIN_ROUNDS && lost == 0 && wrong == 0 && late <= 5 + i / 100, "kill around the start of a sleep",
          "%d rounds: %d lost, %d wrong status, %d late, longest %ld ms (round %d); %ld ms for the starts, %ld for the ends",
          i, lost, wrong, late, worst, slowest, starting, ending);
}

/* ── The blocked set of a thread ───────────────────────────────────────────── */

static uint64_t change_mask(int how, uint64_t set) {
    uint64_t old = ~0ULL;
    syscall(SYS_rt_sigprocmask, how, &set, &old, 8);
    return old;
}
static uint64_t my_mask(void) { return change_mask(SIG_BLOCK, 0); }

/* What /proc says of the pending and blocked sets of a process that is still there. */
static void show_sets(pid_t pid) {
    char path[40], text[2048];
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    int fd = open(path, O_RDONLY);
    long n = fd < 0 ? 0 : read(fd, text, sizeof text - 1);
    if (fd >= 0) close(fd);
    text[n > 0 ? n : 0] = 0;
    for (char *l = strtok(text, "\n"); l; l = strtok(NULL, "\n"))
        if (!strncmp(l, "Sig", 3) || !strncmp(l, "Shd", 3)) printf("[SIGWAKE]   %d %s\n", pid, l);
    fflush(stdout);
}

/* At most `max` rounds of `victim` and SIGTERM, after `least` to `most` ms, for
 * `ms`; how many ended some other way. */
static int term_rounds(void (*victim)(void), int max, long ms, int least, int most, int *rounds) {
    int lost = 0;
    long took, begin = now_ms();
    for (*rounds = 0; *rounds < max && now_ms() - begin < ms && lost < 5; ++*rounds) {
        pid_t pid = start(victim);
        sleep_ms(least + *rounds * 7 % (most - least + 1));
        kill(pid, SIGTERM);
        int st = reap(pid, GIVE_UP_MS, &took);
        if (st != -1 && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM) continue;
        lost++;
        printf("[SIGWAKE]   round %d: status %#x\n", *rounds, st);
        if (st == -1) { show_sets(pid); kill(pid, SIGKILL); reap(pid, GIVE_UP_MS, &took); }
    }
    return lost;
}

/* One thread creates threads while another one forks.  A C library blocks all
 * signals around both, and then sets back the set it found. */
static void *no_op(void *unused) { return unused; }
static void *forks(void *unused) {
    for (int i = 0; i < 10; i++) {
        pid_t pid = fork();
        if (pid == 0) _exit(0);
        waitpid(pid, NULL, 0);
    }
    return unused;
}
static void create_and_fork(void) {
    pthread_t f, t;
    pthread_create(&f, NULL, forks, NULL);
    for (int i = 0; i < 30; i++)
        if (pthread_create(&t, NULL, no_op, NULL) == 0) pthread_join(t, NULL);
    pthread_join(f, NULL);
    in_nanosleep();
}

/* A thread that blocks SIGTERM and SIGUSR1 and starts another one. */
static volatile uint64_t set_seen[2];
static void *sees_its_set(void *unused) {
    set_seen[1] = my_mask();
    return unused;
}
static void *blocks_two(void *hold) {
    pthread_t t;
    change_mask(SIG_BLOCK, BIT(SIGTERM) | BIT(SIGUSR1));
    if (syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0) == 0) _exit(my_mask() == (BIT(SIGTERM) | BIT(SIGUSR1)) ? 7 : 8);
    pthread_create(&t, NULL, sees_its_set, NULL);
    pthread_join(t, NULL);
    set_seen[0] = my_mask();
    if (hold) in_nanosleep();
    return NULL;
}
static void other_thread_blocks_term(void) {
    pthread_t t;
    pthread_create(&t, NULL, blocks_two, "");
    in_nanosleep();
}

/* A signal that every thread blocks waits for the one that stops blocking it. */
static void *unblocks_pending_term(void *unused) {
    uint64_t pending = 0;
    while (!(pending & BIT(SIGTERM))) {
        sleep_ms(5);
        syscall(SYS_rt_sigpending, &pending, 8);
    }
    change_mask(SIG_UNBLOCK, BIT(SIGTERM));
    in_nanosleep();
    return unused;
}
static void all_block_term(void) {
    pthread_t t;
    pthread_create(&t, NULL, unblocks_pending_term, NULL);
    in_nanosleep();
}

/* `pid` has to end with wait status `want`; when does not matter. */
static void outcome(pid_t pid, int want, const char *name) {
    long took;
    int st = reap(pid, PATIENCE_MS, &took);
    if (st == -1) { show_sets(pid); kill(pid, SIGKILL); reap(pid, GIVE_UP_MS, &took); }
    check(st == want, name, "status %#x, want %#x", st, want);
}

/* The handler runs in the one thread that does not block the signal. */
static volatile pid_t handled_by;
static void note_thread(int sig) { (void)sig; handled_by = syscall(SYS_gettid); }

static void section_masks(void) {
    const uint64_t two = BIT(SIGTERM) | BIT(SIGUSR1);
    pthread_t t;
    int st;
    change_mask(SIG_SETMASK, 0);
    pthread_create(&t, NULL, blocks_two, NULL);
    pthread_join(t, NULL);
    wait(&st);
    uint64_t mine = my_mask();
    check(mine == 0 && set_seen[0] == two, "a thread blocks signals for itself only",
          "it has %#llx, its creator %#llx", (unsigned long long)set_seen[0], (unsigned long long)mine);
    check(set_seen[1] == two && st == 7 << 8, "a new thread and a new process start with their creator's set",
          "thread %#llx, process status %#x", (unsigned long long)set_seen[1], st);

    signal(SIGUSR1, note_thread);
    pthread_create(&t, NULL, blocks_two, "");
    sleep_ms(SETTLE_MS);
    kill(getpid(), SIGUSR1);
    for (int i = 0; i < 20 && !handled_by; i++) sleep_ms(5);
    check(handled_by == syscall(SYS_gettid) && my_mask() == 0, "the thread that can take it runs the handler",
          "thread %d of %d", (int)handled_by, (int)getpid());
    signal(SIGUSR1, SIG_DFL);

    /* raise(3) has run the handler when it returns, whoever else could. */
    int elsewhere = 0;
    signal(SIGUSR1, note_thread);
    pthread_create(&t, NULL, sleep_at_site, (void *)POLL_SITE);
    sleep_ms(SETTLE_MS);
    for (int i = 0; i < 20; i++) {
        handled_by = 0;
        raise(SIGUSR1);
        if (handled_by != syscall(SYS_gettid)) elsewhere++;
        sleep_ms(2);
    }
    check(elsewhere == 0, "raise runs the handler in the calling thread", "%d of 20 did not", elsewhere);
    signal(SIGUSR1, SIG_DFL);

    pid_t pid = start(other_thread_blocks_term);
    sleep_ms(2 * SETTLE_MS);
    kill_and_judge(pid, SIGTERM, "blocked by another thread", 0);
    /* It starts with SIGTERM blocked, and unblocks it once it is pending. */
    change_mask(SIG_BLOCK, BIT(SIGTERM));
    pid = start(all_block_term);
    change_mask(SIG_UNBLOCK, BIT(SIGTERM));
    kill(pid, SIGTERM);
    outcome(pid, SIGTERM, "blocked by all, then unblocked by one");

    int rounds, lost = term_rounds(create_and_fork, 20, 8000, 0, 150, &rounds);
    check(lost == 0 && rounds > 0, "SIGTERM after threads and processes started together",
          "%d of %d rounds lost it", lost, rounds);
}

/* ── Signals for one thread ────────────────────────────────────────────────── */

/* Each case is a process of its own that ends with status 0 if all is well. */
#define THREADS 4
static volatile pid_t tids[THREADS];
static volatile int runs[THREADS + 1];          /* of the handler, per thread; last: any other */
static volatile int release;
static void count_run(int sig) {
    int i = 0;
    pid_t me = syscall(SYS_gettid);
    (void)sig;
    while (i < THREADS && tids[i] != me) i++;
    __sync_fetch_and_add(&runs[i], 1);
}
static long usr1_to(pid_t tid) { return syscall(SYS_tgkill, getpid(), tid, SIGUSR1); }
static uint64_t my_pending(void) {
    uint64_t set = 0;
    syscall(SYS_rt_sigpending, &set, 8);
    return set;
}
static int within(volatile int *word, int want) {
    for (long begin = now_ms(); *word < want; sleep_ms(1))
        if (now_ms() - begin > GIVE_UP_MS) return 0;
    return *word == want;
}
static void *blocks_usr1(void *n) {
    change_mask(SIG_BLOCK, BIT(SIGUSR1));
    tids[(long)n] = syscall(SYS_gettid);
    while (!release) sleep_ms(1);
    if (release == 2) syscall(SYS_exit, 0);     /* at once: pthread_exit() would block signals */
    change_mask(SIG_UNBLOCK, BIT(SIGUSR1));
    in_nanosleep();
    return NULL;
}
static void *in_futex_with_tid(void *n) { tids[(long)n] = syscall(SYS_gettid); for (;;) in_futex(); return n; }
static void *in_poll_with_tid(void *n) { tids[(long)n] = syscall(SYS_gettid); for (;;) in_poll(); return n; }
static void *naps_with_tid(void *n) { tids[(long)n] = syscall(SYS_gettid); for (;;) sleep_ms(20); return n; }
static void *no_blocked_set(void *n) {
    change_mask(SIG_SETMASK, 0);
    return blocks_usr1(n);
}
static pthread_t handles[THREADS];
static void create_threads(int n, void *(*f)(void *)) {
    signal(SIGUSR1, count_run);
    for (long i = 0; i < n; i++) pthread_create(&handles[i], NULL, f, (void *)i);
    for (int i = 0; i < n; i++) while (!tids[i]) sleep_ms(1);
}
static int raises_run(void) {
    for (int i = 1; i <= 10; i++) {
        raise(SIGUSR1);
        if (runs[THREADS] != i) return 0;
    }
    return 1;
}

static void raise_beside_blocked(void) {
    create_threads(1, blocks_usr1);
    usr1_to(tids[0]);
    _exit(!raises_run());
}
static void raise_beside_futex(void) {
    create_threads(1, in_futex_with_tid);
    sleep_ms(SETTLE_MS);
    usr1_to(tids[0]);
    _exit(!raises_run());
}
static void one_for_each(void) {
    create_threads(2, blocks_usr1);
    usr1_to(tids[0]);
    usr1_to(tids[1]);
    release = 1;
    _exit(!(within(&runs[0], 1) && within(&runs[1], 1) && runs[THREADS] == 0));
}
static void each_poller_its_own(void) {
    create_threads(THREADS, in_poll_with_tid);
    sleep_ms(SETTLE_MS);
    for (int round = 1; round <= 20; round++) {
        for (int i = 0; i < THREADS; i++) usr1_to(tids[i]);
        for (int i = 0; i < THREADS; i++) if (!within(&runs[i], round)) _exit(1);
    }
    _exit(runs[THREADS]);
}
/* sigpending(2) and signalfd(2) of one thread do not see the signal of another,
 * and do see its own. */
static void seen_by_its_thread(void) {
    uint64_t usr1 = BIT(SIGUSR1);
    char info[128];
    create_threads(1, blocks_usr1);
    change_mask(SIG_BLOCK, usr1);
    int fd = syscall(SYS_signalfd4, -1L, &usr1, 8, O_NONBLOCK);
    struct pollfd p = { fd, POLLIN, 0 };
    usr1_to(tids[0]);
    if (my_pending() || poll(&p, 1, 0) != 0 || read(fd, info, sizeof info) != -1) _exit(1);
    raise(SIGUSR1);
    if (my_pending() != usr1 || poll(&p, 1, 0) != 1 || read(fd, info, sizeof info) != 128) _exit(2);
    _exit(my_pending() != 0);
}
/* A thread ends with signals pending for it: they are gone, the process lives. */
static void wait_for_end(void) {
    release = 2;
    while (syscall(SYS_tgkill, getpid(), tids[0], 0) == 0) sleep_ms(1);
}
static void takes_them_along(void) {
    change_mask(SIG_BLOCK, BIT(SIGTERM));
    create_threads(1, blocks_usr1);
    usr1_to(tids[0]);
    syscall(SYS_tgkill, getpid(), tids[0], SIGTERM);
    wait_for_end();
    change_mask(SIG_UNBLOCK, BIT(SIGTERM));
    sleep_ms(SETTLE_MS);
    _exit(!(my_pending() == 0 && runs[THREADS] == 0 && raises_run()));
}
/* The set of a thread that has ended does not count: all others block SIGTERM. */
static void set_goes_along(void) {
    change_mask(SIG_BLOCK, BIT(SIGTERM));
    create_threads(1, no_blocked_set);
    wait_for_end();
    kill(getpid(), SIGTERM);
    sleep_ms(SETTLE_MS);
    _exit(my_pending() != BIT(SIGTERM));
}
/* The process ends before the call returns, although the calling thread blocks
 * the signal and the other one, which does not, is not in the kernel to see it. */
static void *busy(void *unused) {
    for (;; sched_yield())
        for (long begin = now_ms(); now_ms() - begin < 4; ) { }
    return unused;
}
static void sent_by_a_blocker(void) {
    pthread_t t;
    pthread_create(&t, NULL, busy, NULL);
    sleep_ms(SETTLE_MS);
    change_mask(SIG_BLOCK, BIT(SIGTERM));
    kill(getpid(), SIGTERM);
    _exit(77);
}
static void cancel_all(int n, void *(*f)(void *)) {
    create_threads(n, f);
    sleep_ms(SETTLE_MS);
    for (int i = 0; i < n; i++) pthread_cancel(handles[i]);
    for (int i = 0; i < n; i++) {
        void *end = NULL;
        pthread_join(handles[i], &end);
        if (end != PTHREAD_CANCELED) _exit(1);
    }
    _exit(0);
}
static void cancel_nap(void) { cancel_all(1, naps_with_tid); }
static void cancel_naps(void) { cancel_all(THREADS, naps_with_tid); }
static void cancel_polls(void) { cancel_all(THREADS, in_poll_with_tid); }
static void exec_with_sibling(void) {
    static char *args[] = { "signal_wake_test", "exec-mask", NULL };
    create_threads(1, in_futex_with_tid);
    change_mask(SIG_BLOCK, BIT(SIGTERM));
    execv("/disk/bin/signal_wake_test", args);
    execv("/proc/self/exe", args);
    _exit(99);
}
static int exec_mask(void) {
    kill(getpid(), SIGTERM);
    sleep_ms(SETTLE_MS);
    return !(my_mask() == BIT(SIGTERM) && my_pending() == BIT(SIGTERM));
}

static void section_directed(void) {
    static const struct { const char *name; void (*run)(void); int want; } cases[] = {
        { "raise while the signal is pending for a thread that blocks it", raise_beside_blocked, 0 },
        { "raise while the signal is pending for a thread asleep", raise_beside_futex, 0 },
        { "one signal for each of two threads", one_for_each, 0 },
        { "signals for each of four polling threads", each_poller_its_own, 0 },
        { "sigpending and signalfd show a signal to its thread only", seen_by_its_thread, 0 },
        { "a thread takes its signals along when it ends", takes_them_along, 0 },
        { "the blocked set of an ended thread does not count", set_goes_along, 0 },
        { "SIGTERM sent by a thread that blocks it", sent_by_a_blocker, SIGTERM },
        { "cancel a thread between sleeps", cancel_nap, 0 },
        { "cancel four threads between sleeps", cancel_naps, 0 },
        { "cancel four threads in poll", cancel_polls, 0 },
        { "the blocked set after execve beside another thread", exec_with_sibling, 0 },
    };
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++)
        outcome(start(cases[i].run), cases[i].want, cases[i].name);
}

/* From the moment at which a signal that ends the process is sent, the process ends
 * by it, whatever its threads do next: an exit with a status of its own, or an
 * execve(2).  Whoever sends it to the own process blocks it and must not even
 * return to user mode.  In the last cases signal and exit come at the same time,
 * and either may be first. */
enum sender {
    TO_YIELDER,     /* a thread; the other one, which takes it, is in system calls */
    TO_SLEEPER,     /* a thread; the other one is in pause(2) */
    BEFORE,         /* the parent, whose kill(2) returns before the process goes on */
    BESIDE          /* the parent, at about the same time */
};
enum end { EXIT_GROUP, EXIT, EXECVE };
static const struct { const char *name; int sig; enum sender from; enum end end; } ends[] = {
    { "exit_group after SIGTERM", SIGTERM, BEFORE, EXIT_GROUP },
    { "exit after SIGTERM", SIGTERM, BEFORE, EXIT },
    { "execve after SIGTERM", SIGTERM, BEFORE, EXECVE },
    { "exit_group after SIGTERM for a sleeping thread", SIGTERM, TO_SLEEPER, EXIT_GROUP },
    { "exit_group after SIGTERM for a running thread", SIGTERM, TO_YIELDER, EXIT_GROUP },
    { "exit_group after SIGQUIT for a running thread", SIGQUIT, TO_YIELDER, EXIT_GROUP },
    { "exit after SIGTERM for a running thread", SIGTERM, TO_YIELDER, EXIT },
    { "exit_group beside SIGTERM", SIGTERM, BESIDE, EXIT_GROUP },
    { "exit_group beside SIGKILL", SIGKILL, BESIDE, EXIT_GROUP },
};
#define ENDS (sizeof ends / sizeof *ends)
static volatile int *shared;    /* [0]: ready, [1]: the sender went on, [2]: kill returned */
static void *yields(void *unused) {
    for (;; sched_yield()) shared[0] = 1;
    return unused;
}
static void *pauses(void *unused) {
    for (shared[0] = 1;;) pause();
    return unused;
}
static void end_by(unsigned how) {
    static char *args[] = { "signal_wake_test", "exit77", NULL };
    enum sender from = ends[how].from;
    pthread_t t;
    if (from == BEFORE) {
        /* No system call, which would notice the signal, but now and then, for the
         * parent's sake if there is one CPU. */
        shared[0] = 1;
        for (unsigned n = 1; !shared[2]; n++) if (n % 1000000 == 0) sched_yield();
    } else {
        pthread_create(&t, NULL, from == TO_SLEEPER ? pauses : yields, NULL);
        while (!shared[0]) sched_yield();
    }
    if (from == TO_SLEEPER) sleep_ms(5);
    if (from == TO_SLEEPER || from == TO_YIELDER) {
        change_mask(SIG_BLOCK, BIT(SIGTERM) | BIT(SIGQUIT));
        kill(getpid(), ends[how].sig);
        shared[1] = 1;
    }
    if (ends[how].end == EXIT) syscall(SYS_exit, 77);
    if (ends[how].end == EXECVE) {
        execv("/disk/bin/signal_wake_test", args);
        execv("/proc/self/exe", args);
        _exit(98);
    }
    _exit(77);
}
/* Without an argument for some ten seconds at most. */
static void section_status(int rounds, int only) {
    int n[ENDS] = { 0 }, wrong[ENDS] = { 0 }, on[ENDS] = { 0 }, last[ENDS] = { 0 };
    shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    long begin = now_ms();
    for (int i = 0; i < (rounds ? rounds : 180) && now_ms() - begin < (rounds ? 45000 : 10000); i++) {
        unsigned how = only < 0 ? i % ENDS : (unsigned)only;
        int st = -1;
        shared[0] = shared[1] = shared[2] = 0;
        pid_t pid = fork();
        if (pid == 0) end_by(how);
        if (ends[how].from >= BEFORE) {
            while (!shared[0]) sched_yield();
            kill(pid, ends[how].sig);
            shared[2] = 1;
        }
        waitpid(pid, &st, 0);
        n[how]++;
        if (st != ends[how].sig && !(ends[how].from == BESIDE && st == 0x4d00)) { wrong[how]++; last[how] = st; }
        on[how] += shared[1];
    }
    for (unsigned i = 0; i < ENDS; i++)
        if (only < 0 || i == (unsigned)only)
            check(n[i] && !wrong[i] && !on[i], ends[i].name, "of %d: %d wrong status (%#x), %d went on",
                  n[i], wrong[i], last[i], on[i]);
}

/* The only thread that can take SIGTERM is ending when it is sent. */
static void *ends_with_hook(void *unused) {
    sleep_ms(2 * SETTLE_MS);
    syscall(SYS_exit, 0x51);
    return unused;
}
static void sent_at_exit(void) {
    pthread_t t;
    pthread_create(&t, NULL, ends_with_hook, NULL);
    suspend_without_term(NULL);
}
/* The best of a few, so that a slow machine does not matter: a sleeping thread
 * that nobody wakes looks for itself after a second. */
static void section_exit_signal(void) {
    long took, best = PATIENCE_MS;
    int wrong = 0;
    for (int i = 0; i < 4; i++) {
        pid_t pid = start(sent_at_exit);
        int st = reap(pid, PATIENCE_MS, &took);
        if (st != SIGTERM) wrong++;
        else if (took < best) best = took;
        if (st == -1) kill(pid, SIGKILL);
    }
    check(!wrong && best < 700, "SIGTERM for a thread that is ending",
          "%d of 4 ended otherwise, the fastest took %ld ms", wrong, best);
}

/* As they are, and with the creation of the last one next to the fork, which
 * needs two CPUs. */
static void eight_threads_meet(void) {
    meet = 1;
    delay = getpid() % 64 * 1000;
    eight_threads();
}
static void section_loop(int later) {
    int rounds, lost = term_rounds(eight_threads, 1000, 12000, later, later + 150, &rounds);
    check(lost == 0, "loop of eight sleeping threads", "%d of %d rounds lost SIGTERM", lost, rounds);
    lost = term_rounds(eight_threads_meet, 1000, 6000, later + 80, later + 150, &rounds);
    check(lost == 0, "the same, a creation next to the fork", "%d of %d rounds lost SIGTERM", lost, rounds);
}

int main(int argc, char **argv) {
    const char *section = argc > 1 ? argv[1] : "";
    if (!strcmp(section, "sites")) section_sites(argc > 2);
    else if (!strcmp(section, "terminals")) section_terminals(argc > 2);
    else if (!strcmp(section, "threads")) section_threads();
    else if (!strcmp(section, "vfork")) section_vfork();
    else if (!strcmp(section, "race")) section_race();
    else if (!strcmp(section, "masks")) section_masks();
    else if (!strcmp(section, "directed")) section_directed();
    else if (!strcmp(section, "exit-signal")) section_exit_signal();
    else if (!strcmp(section, "status")) section_status(argc > 2 ? atoi(argv[2]) : 0, argc > 3 ? atoi(argv[3]) : -1);
    else if (!strcmp(section, "exit77")) return 77;
    else if (!strcmp(section, "exec-mask")) return exec_mask();
    else if (!strcmp(section, "loop")) section_loop(argc > 2 ? atoi(argv[2]) : 0);
    else if (!strcmp(section, "orphan-exec") && argc > 2) return write(atoi(argv[2]), "e", 1) != 1;
    else check(0, "usage", "unknown section '%s'", section);
    printf("[SIGWAKE] done failures=%d\n", failures);
    return failures;
}
