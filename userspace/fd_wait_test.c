/* fd_wait_test.c — waiting on descriptors and signals, and descriptor identity.
 *
 * Compiled by scripts/create-data-disk.sh:
 *   musl-gcc -static -no-pie -O2 -o build/fd_wait_test userspace/fd_wait_test.c
 * and run by the kernel test runner once per section, named by argv[1]:
 *
 *   select    select(2) and pselect6: the sets name the descriptors for the
 *             whole call, are changed only to report the result, and the
 *             timeout and signal mask are honoured (POSIX.1-2017 pselect())
 *   fstat     fstat(2) on descriptors without a file (POSIX.1-2017 fstat(),
 *             inode(7), pty(7))
 *   dupfd     fcntl(2) F_DUPFD and F_DUPFD_CLOEXEC
 *   shared    a socket, timerfd or signalfd lives until the last descriptor for
 *             it is closed, in any process (POSIX.1-2017 close(), fork())
 *   sigwait   pause(2), rt_sigsuspend(2), rt_sigtimedwait(2)
 *
 * Children act after a delay so that the parent is asleep by then.  A time that
 * must be at least that delay is measured from before the fork, and a signal that
 * may arrive before the call it is to end is sent again and again: a slower
 * machine makes a case weaker, not wrong, and does not hang it.  Every wait that
 * a defective kernel could get wrong is bounded, by a timeout or by a limit on
 * the number of calls.
 * One "[FDWAIT] PASS|FAIL <case>" line per case; the exit status is the number
 * of failed cases.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define BIT(sig) (1ULL << ((sig) - 1))
#define ALL (~(BIT(SIGKILL) | BIT(SIGSTOP)))
#define SLACK_MS 20             /* two clock ticks */

static int failures;
static volatile sig_atomic_t count[65];
static volatile uint64_t mask_in_handler;

static void check(int ok, const char *name, const char *fmt, ...) {
    char buf[320], why[200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(why, sizeof why, fmt, ap);
    va_end(ap);
    int n = snprintf(buf, sizeof buf, "[FDWAIT] %s %s%s%s\n", ok ? "PASS" : "FAIL",
                     name, ok ? "" : " : ", ok ? "" : why);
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

static uint64_t set_mask(uint64_t set) {
    uint64_t old = 0;
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, &set, &old, 8);
    return old;
}

static uint64_t get_mask(void) {
    uint64_t old = 0;
    syscall(SYS_rt_sigprocmask, SIG_BLOCK, NULL, &old, 8);
    return old;
}

static uint64_t pending(void) {
    uint64_t set = 0;
    syscall(SYS_rt_sigpending, &set, 8);
    return set;
}

static int sigsuspend_raw(uint64_t set) { return (int)syscall(SYS_rt_sigsuspend, &set, 8); }

static int sigtimedwait_raw(uint64_t set, siginfo_t *si, long ms) {
    struct timespec t = { ms / 1000, ms % 1000 * 1000000 };
    return (int)syscall(SYS_rt_sigtimedwait, &set, si, &t, 8);
}

static void on_signal(int sig) {
    count[sig]++;
    mask_in_handler = get_mask();
}

static void handle(int sig) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(sig, &sa, NULL);
    count[sig] = 0;
}

/* A child that sends `sig` to the parent (0: none) after `ms`, then exits. */
static pid_t signal_after(long ms, int sig) {
    pid_t pid = fork();
    if (pid == 0) {
        set_mask(ALL);
        sleep_ms(ms);
        if (sig) kill(getppid(), sig);
        _exit(0);
    }
    return pid;
}

/* A child that sends `sig` to the parent every `ms`, until end() or 100 times. */
static pid_t signal_every(long ms, int sig) {
    pid_t pid = fork();
    if (pid == 0) {
        set_mask(ALL);
        for (int i = 0; i < 100; i++) {
            sleep_ms(ms);
            kill(getppid(), sig);
        }
        _exit(0);
    }
    return pid;
}

static pid_t write_after(long ms, int fd) {
    pid_t pid = fork();
    if (pid == 0) {
        sleep_ms(ms);
        write(fd, "x", 1);
        _exit(0);
    }
    return pid;
}

static void reap(pid_t pid) {
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) { }
}

static void end(pid_t pid) {
    kill(pid, SIGKILL);
    reap(pid);
}

/* ── select ───────────────────────────────────────────────────────────────── */

static void section_select(void) {
    int quiet[2], busy[2];
    char c;
    pipe(quiet);
    pipe(busy);
    int n = (quiet[1] > busy[1] ? quiet[1] : busy[1]) + 1;
    fd_set r, w, x;

    struct timeval tv = { 5, 0 };
    FD_ZERO(&r); FD_SET(quiet[0], &r); FD_SET(busy[0], &r);
    long t0 = now_ms();
    pid_t child = write_after(200, busy[1]);
    int ret = select(n, &r, NULL, NULL, &tv);
    long ms = now_ms() - t0;
    int woken = ret == 1 && FD_ISSET(busy[0], &r) && !FD_ISSET(quiet[0], &r)
                && ms >= 200 - SLACK_MS && ms < 4000;
    check(woken, "select is woken by a write to a pipe it waits on",
          "ret=%d busy=%d quiet=%d after %ld ms", ret, !!FD_ISSET(busy[0], &r),
          !!FD_ISSET(quiet[0], &r), ms);
    reap(child);
    read(busy[0], &c, 1);

    if (woken) {        /* without a timeout a deaf select would never return */
        FD_ZERO(&r); FD_SET(quiet[0], &r); FD_SET(busy[0], &r);
        child = write_after(100, busy[1]);
        ret = select(n, &r, NULL, NULL, NULL);
        check(ret == 1 && FD_ISSET(busy[0], &r) && !FD_ISSET(quiet[0], &r),
              "select without a timeout is woken by a write", "ret=%d", ret);
        reap(child);
        read(busy[0], &c, 1);
    } else {
        check(0, "select without a timeout is woken by a write", "not tried");
    }

    tv = (struct timeval){ 0, 300000 };
    FD_ZERO(&r); FD_SET(quiet[0], &r); FD_SET(busy[0], &r);
    t0 = now_ms();
    ret = select(n, &r, NULL, NULL, &tv);
    ms = now_ms() - t0;
    check(ret == 0 && !FD_ISSET(quiet[0], &r) && !FD_ISSET(busy[0], &r)
          && ms >= 300 - SLACK_MS && ms < 3000,
          "select times out with empty sets", "ret=%d after %ld ms", ret, ms);

    /* The timeout of pselect6 is in nanoseconds, that of select in microseconds. */
    struct timespec ts = { 0, 20000000 };
    FD_ZERO(&r); FD_SET(quiet[0], &r);
    t0 = now_ms();
    ret = (int)syscall(SYS_pselect6, n, &r, NULL, NULL, &ts, NULL);
    ms = now_ms() - t0;
    check(ret == 0 && ms < 3000, "pselect6 takes its timeout in nanoseconds",
          "ret=%d after %ld ms, want 0 after 20", ret, ms);

    write(busy[1], "x", 1);
    tv = (struct timeval){ 1, 0 };
    FD_ZERO(&r); FD_SET(quiet[0], &r); FD_SET(busy[0], &r);
    FD_ZERO(&w); FD_SET(busy[1], &w);
    FD_ZERO(&x); FD_SET(busy[0], &x);
    ret = select(n, &r, &w, &x, &tv);
    check(ret == 2 && FD_ISSET(busy[0], &r) && !FD_ISSET(quiet[0], &r)
          && FD_ISSET(busy[1], &w) && !FD_ISSET(busy[0], &x),
          "select reports read, write and exceptional sets separately",
          "ret=%d read=%d write=%d except=%d", ret, !!FD_ISSET(busy[0], &r),
          !!FD_ISSET(busy[1], &w), !!FD_ISSET(busy[0], &x));
    read(busy[0], &c, 1);

    int evfd = eventfd(0, 0);
    tv = (struct timeval){ 1, 0 };
    FD_ZERO(&r); FD_SET(evfd, &r);
    FD_ZERO(&w); FD_SET(evfd, &w);
    ret = select(evfd + 1, &r, &w, NULL, &tv);
    check(ret == 1 && !FD_ISSET(evfd, &r) && FD_ISSET(evfd, &w),
          "an eventfd at zero is writable and not readable", "ret=%d", ret);
    close(evfd);

    /* Received datagrams are handed to sockets only by a caller that serves the
     * network; while this one waits, that is select itself. */
    struct sockaddr_in sin = { .sin_family = AF_INET, .sin_port = htons(47123) };
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rx = socket(AF_INET, SOCK_DGRAM, 0), tx = socket(AF_INET, SOCK_DGRAM, 0);
    int bound = bind(rx, (struct sockaddr *)&sin, sizeof sin);
    ssize_t sent = sendto(tx, "n", 1, 0, (struct sockaddr *)&sin, sizeof sin);
    tv = (struct timeval){ 5, 0 };
    FD_ZERO(&r); FD_SET(rx, &r);
    ret = select(rx + 1, &r, NULL, NULL, &tv);
    check(bound == 0 && sent == 1 && ret == 1 && FD_ISSET(rx, &r),
          "select serves the network while it waits", "bind=%d sent=%zd ret=%d", bound, sent, ret);
    close(rx);
    close(tx);

    int saved = dup(0);
    dup2(quiet[0], 0);
    tv = (struct timeval){ 0, 50000 };
    FD_ZERO(&r); FD_SET(0, &r);
    ret = select(1, &r, NULL, NULL, &tv);
    check(ret == 0, "an empty pipe on descriptor 0 is not readable", "ret=%d", ret);
    if (saved >= 0) { dup2(saved, 0); close(saved); } else close(0);

    tv = (struct timeval){ -1, 0 };
    ret = select(0, NULL, NULL, NULL, &tv);
    int e1 = ret < 0 ? errno : 0;
    tv = (struct timeval){ 0, 10000 };
    ret = (int)syscall(SYS_select, -1, NULL, NULL, NULL, &tv);
    int e2 = ret < 0 ? errno : 0;
    check(e1 == EINVAL && e2 == EINVAL, "a negative timeout or count is EINVAL",
          "errno %d and %d", e1, e2);

    /* A pending signal that only the mask of pselect6 lets through. */
    uint64_t none = 0;
    struct { const uint64_t *set; size_t size; } arg = { &none, 8 };
    handle(SIGUSR1);
    set_mask(BIT(SIGUSR1));
    kill(getpid(), SIGUSR1);
    ts = (struct timespec){ 1, 0 };
    FD_ZERO(&r); FD_SET(quiet[0], &r);
    ret = (int)syscall(SYS_pselect6, n, &r, NULL, NULL, &ts, &arg);
    int err = errno;
    uint64_t after = set_mask(0);
    check(ret == -1 && err == EINTR && count[SIGUSR1] == 1 && after == BIT(SIGUSR1)
          && FD_ISSET(quiet[0], &r),
          "pselect6 waits with its signal mask and restores the old one",
          "ret=%d errno=%d handler ran %d times, mask after=%#llx, set kept=%d", ret, err,
          count[SIGUSR1], (unsigned long long)after, !!FD_ISSET(quiet[0], &r));
}

/* ── fstat ────────────────────────────────────────────────────────────────── */

#define MAX_SEEN 16
static struct { dev_t dev; ino_t ino; } seen[MAX_SEEN];
static int nseen;

/* fstat works, says `type` (0: any) and `rdev`, gives a duplicate the same
 * identity, and names an object no earlier call named.  The last is not asked of
 * the descriptors that may share a file: a pty master, an eventfd, an epoll one. */
static void check_new(int fd, mode_t type, dev_t rdev, const char *name) {
    struct stat a, b;
    int dupped = dup(fd), fresh = 1, may_share = !type || rdev == makedev(5, 2);
    int ra = fstat(fd, &a), ea = ra ? errno : 0, rb = fstat(dupped, &b);
    close(dupped);
    if (ra || rb) { check(0, name, "fstat ret=%d errno=%d, on a dup ret=%d", ra, ea, rb); return; }
    for (int i = 0; i < nseen; i++)
        if (seen[i].dev == a.st_dev && seen[i].ino == a.st_ino) fresh = 0;
    seen[nseen].dev = a.st_dev;
    seen[nseen++].ino = a.st_ino;
    check((!type || (a.st_mode & S_IFMT) == type) && a.st_rdev == rdev && a.st_blksize > 0
          && (fresh || may_share) && a.st_ino == b.st_ino && a.st_dev == b.st_dev && a.st_rdev == b.st_rdev,
          name, "mode=%o rdev=%#lx blksize=%ld ino=%lu dup ino=%lu unique=%d", a.st_mode,
          (unsigned long)a.st_rdev, (long)a.st_blksize, (unsigned long)a.st_ino,
          (unsigned long)b.st_ino, fresh);
}

static void section_fstat(void) {
    int p[2], q[2], s[2];
    struct stat a, b;
    pipe(p);
    pipe(q);
    socketpair(AF_UNIX, SOCK_STREAM, 0, s);

    check_new(p[0], S_IFIFO, 0, "a pipe is a FIFO");
    check_new(q[1], S_IFIFO, 0, "a second pipe is another object");
    int ra = fstat(p[0], &a), rb = fstat(p[1], &b);
    check(!ra && !rb && a.st_ino == b.st_ino && a.st_dev == b.st_dev,
          "the two ends of a pipe are one object", "ret=%d,%d", ra, rb);
    check_new(s[0], S_IFSOCK, 0, "a local socket is a socket");
    check_new(s[1], S_IFSOCK, 0, "its peer is another socket");
    int inet = socket(AF_INET, SOCK_DGRAM, 0);
    check_new(inet, S_IFSOCK, 0, "an internet socket is a socket");
    check_new(eventfd(0, 0), 0, 0, "fstat works on an eventfd");
    check_new(epoll_create1(0), 0, 0, "fstat works on an epoll descriptor");

    for (int i = 0; i < 2; i++) {       /* two pairs: numbers must differ */
        int n = -1, zero = 0;
        char path[32];
        int master = open("/dev/ptmx", O_RDWR | O_NOCTTY);
        /* Raw: ioctl(3)'s int argument would sign-extend these numbers. */
        syscall(SYS_ioctl, master, (unsigned)TIOCSPTLCK, &zero);
        syscall(SYS_ioctl, master, (unsigned)TIOCGPTN, &n);
        snprintf(path, sizeof path, "/dev/pts/%d", n);
        int slave = open(path, O_RDWR | O_NOCTTY);
        check_new(master, S_IFCHR, makedev(5, 2), i ? "a second pty master" : "a pty master is a character device");
        check_new(slave, S_IFCHR, makedev(136, n), i ? "a second pty slave" : "a pty slave is a character device");
    }

    errno = 0;
    ra = fstat(200, &a);
    check(ra == -1 && errno == EBADF, "a closed descriptor is still EBADF",
          "ret=%d errno=%d", ra, errno);
}

/* ── dupfd ────────────────────────────────────────────────────────────────── */

static void section_dupfd(void) {
    int p[2];
    char c = 0;
    pipe(p);

    int a = fcntl(p[1], F_DUPFD, 10), b = fcntl(p[1], F_DUPFD, 10);
    check(a == 10 && b == 11, "F_DUPFD with minimum 10 gives 10, then 11", "%d, %d", a, b);
    int d = fcntl(p[1], F_DUPFD, 100);
    check(d == 100, "F_DUPFD beyond the end of the table gives 100", "%d", d);
    write(d, "k", 1);
    int got = (int)read(p[0], &c, 1);
    check(got == 1 && c == 'k', "the duplicate refers to the same pipe", "read %d", got);
    int e = fcntl(p[1], F_DUPFD_CLOEXEC, 100);
    int fe = fcntl(e, F_GETFD), fd = fcntl(d, F_GETFD);
    check(e == 101 && fe == FD_CLOEXEC && fd == 0,
          "F_DUPFD_CLOEXEC honours the minimum and sets close-on-exec",
          "fd=%d flags=%d, F_DUPFD flags=%d", e, fe, fd);
    int low = fcntl(p[1], F_DUPFD, 0);
    check(low == p[1] + 1, "F_DUPFD with minimum 0 gives the lowest free number",
          "%d, want %d", low, p[1] + 1);
    close(low);

    struct rlimit rl = { 0, 0 }, small;
    getrlimit(RLIMIT_NOFILE, &rl);
    int bad[4] = { -1, (int)rl.rlim_cur, 1 << 20, -1 };
    int cmds[4] = { F_DUPFD, F_DUPFD, F_DUPFD, F_DUPFD_CLOEXEC };
    for (int i = 0, wrong = 0; i < 4; i++) {
        errno = 0;
        int r = fcntl(p[1], cmds[i], bad[i]);
        if (r != -1 || errno != EINVAL) wrong++;
        if (i == 3) check(!wrong, "a minimum out of range is EINVAL", "%d of 4 not refused", wrong);
    }
    errno = 0;
    int r = fcntl(200, F_DUPFD, 10);
    check(r == -1 && errno == EBADF, "a closed descriptor is EBADF", "ret=%d errno=%d", r, errno);

    small = rl;
    small.rlim_cur = 12;                /* 10 and 11 are in use, 5 to 9 are not */
    setrlimit(RLIMIT_NOFILE, &small);
    errno = 0;
    r = fcntl(p[1], F_DUPFD, 10);
    int err = errno;
    setrlimit(RLIMIT_NOFILE, &rl);
    check(r == -1 && err == EMFILE, "no free number from the minimum up is EMFILE",
          "ret=%d errno=%d", r, err);
}

/* ── sigwait ──────────────────────────────────────────────────────────────── */

#define SPIN_LIMIT 1000        /* calls after which a loop counts as spinning */

static void suspend_cases(void) {
    /* What a shell does for `wait`: block everything, then suspend until the
     * SIGCHLD handler has run. */
    handle(SIGCHLD);
    set_mask(ALL);
    pid_t child = signal_after(200, 0);
    int calls = 0, ret = 0, err = 0;
    while (!count[SIGCHLD] && calls < SPIN_LIMIT) {
        ret = sigsuspend_raw(0);
        err = errno;
        calls++;
    }
    uint64_t after = get_mask();
    check(count[SIGCHLD] == 1 && calls <= 3 && ret == -1 && err == EINTR && after == ALL
          && mask_in_handler == BIT(SIGCHLD),
          "sigsuspend sleeps until a child's SIGCHLD is handled",
          "handler ran %d times after %d calls, ret=%d errno=%d, mask in handler=%#llx after=%#llx",
          count[SIGCHLD], calls, ret, err, (unsigned long long)mask_in_handler,
          (unsigned long long)after);
    signal(SIGCHLD, SIG_DFL);
    reap(child);

    handle(SIGUSR1);
    handle(SIGUSR2);
    set_mask(BIT(SIGUSR1));
    kill(getpid(), SIGUSR1);
    long t0 = now_ms();
    child = signal_after(2000, SIGUSR2);        /* so that a lost signal ends */
    ret = sigsuspend_raw(0);
    long ms = now_ms() - t0;
    after = get_mask();
    check(ret == -1 && count[SIGUSR1] == 1 && count[SIGUSR2] == 0 && after == BIT(SIGUSR1)
          && ms < 1500, "sigsuspend takes a signal sent just before the call",
          "handler ran %d times, after %ld ms, mask after=%#llx", count[SIGUSR1], ms,
          (unsigned long long)after);
    kill(child, SIGKILL);
    reap(child);

    /* SIGUSR2 is open before the call and closed by it: it must not end the wait. */
    set_mask(BIT(SIGUSR1));
    count[SIGUSR1] = count[SIGUSR2] = 0;
    t0 = now_ms();
    child = signal_after(100, SIGUSR2);
    pid_t child2 = signal_after(300, SIGUSR1);
    ret = sigsuspend_raw(BIT(SIGUSR2));
    ms = now_ms() - t0;
    check(ret == -1 && count[SIGUSR1] == 1 && count[SIGUSR2] == 1 && ms >= 300 - SLACK_MS,
          "a signal the mask blocks does not end sigsuspend",
          "SIGUSR1 %d, SIGUSR2 %d (want 1 each), after %ld ms", count[SIGUSR1],
          count[SIGUSR2], ms);
    reap(child);
    reap(child2);

    /* Each side signals only after the other's signal arrived; a wake lost
     * between the test for a signal and the sleep would stop the exchange.
     * The child goes first, so that its handler is in place before a signal. */
    set_mask(BIT(SIGUSR1));
    count[SIGUSR1] = 0;
    t0 = now_ms();
    child = fork();
    if (child == 0) {
        set_mask(BIT(SIGUSR1));
        handle(SIGUSR1);
        for (int i = 1; i <= 100; i++) {
            kill(getppid(), SIGUSR1);
            while (count[SIGUSR1] < i && calls++ < SPIN_LIMIT) sigsuspend_raw(0);
        }
        _exit(0);
    }
    int round = 0;
    for (calls = 0; round < 100 && calls < SPIN_LIMIT; round++) {
        while (count[SIGUSR1] <= round && calls < SPIN_LIMIT) { sigsuspend_raw(0); calls++; }
        kill(child, SIGUSR1);
    }
    ms = now_ms() - t0;
    check(count[SIGUSR1] == 100 && calls == 100 && ms < 20000,
          "100 signal exchanges lose none and take one call each",
          "%d signals, %d calls, %ld ms", count[SIGUSR1], calls, ms);
    kill(child, SIGKILL);
    reap(child);
    set_mask(0);

    errno = 0;
    ret = (int)syscall(SYS_rt_sigsuspend, &after, 4);
    err = errno;
    errno = 0;
    int ret2 = (int)syscall(SYS_rt_sigsuspend, NULL, 8);
    check(ret == -1 && err == EINVAL && ret2 == -1 && errno == EFAULT,
          "sigsuspend refuses a bad size and a bad address", "errno %d and %d", err, errno);
}

static void pause_cases(void) {
    /* The first child's SIGCHLD is ignored by default and must not end pause. */
    set_mask(0);
    handle(SIGUSR1);
    long t0 = now_ms();
    pid_t child = signal_after(100, 0), child2 = signal_every(300, SIGUSR1);
    int before = count[SIGUSR1];
    int ret = pause();
    int err = errno, ran = count[SIGUSR1] - before;
    long ms = now_ms() - t0;
    check(ret == -1 && err == EINTR && ran >= 1 && ms >= 300 - SLACK_MS,
          "pause returns only after a handler has run",
          "ret=%d errno=%d handler ran %d times, after %ld ms", ret, err, ran, ms);
    reap(child);
    end(child2);

    /* SIGUSR1 ends the pause, and fails the case, if the alarm does not. */
    handle(SIGALRM);
    handle(SIGUSR1);
    child = signal_every(3000, SIGUSR1);
    alarm(1);
    int calls = 0;
    while (!count[SIGALRM] && calls < SPIN_LIMIT) { pause(); calls++; }
    alarm(0);
    check(count[SIGALRM] == 1 && calls == 1 && !count[SIGUSR1], "alarm ends pause",
          "handler ran %d times after %d calls, %d fallback signals", count[SIGALRM],
          calls, count[SIGUSR1]);
    end(child);

    child = fork();
    if (child == 0) { for (calls = 0; calls < SPIN_LIMIT; calls++) pause(); _exit(1); }
    sleep_ms(100);
    kill(child, SIGTERM);
    int status = 0;
    waitpid(child, &status, 0);
    check(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM,
          "a fatal signal ends a process in pause", "status=%#x", status);
}

static void timedwait_cases(void) {
    siginfo_t si;
    uint64_t set = BIT(SIGUSR1) | BIT(SIGUSR2);
    handle(SIGUSR1);
    handle(SIGUSR2);
    handle(SIGHUP);
    set_mask(set);

    kill(getpid(), SIGUSR2);
    kill(getpid(), SIGUSR1);
    memset(&si, 0xff, sizeof si);
    int first = sigtimedwait_raw(set, &si, 1000);
    uint64_t left = pending();
    int second = sigtimedwait_raw(set, NULL, 1000);
    check(first == SIGUSR1 && si.si_signo == SIGUSR1 && left == BIT(SIGUSR2)
          && second == SIGUSR2 && pending() == 0 && !count[SIGUSR1] && !count[SIGUSR2],
          "sigtimedwait takes pending signals, lowest first",
          "%d then %d, si_signo=%d, pending between=%#llx, handlers ran %d", first, second,
          si.si_signo, (unsigned long long)left, count[SIGUSR1] + count[SIGUSR2]);

    long t0 = now_ms();
    int ret = sigtimedwait_raw(set, &si, 200), err = errno;
    long ms = now_ms() - t0;
    check(ret == -1 && err == EAGAIN && ms >= 200 - SLACK_MS && ms < 3000,
          "sigtimedwait fails with EAGAIN when the time is up",
          "ret=%d errno=%d after %ld ms", ret, err, ms);
    ret = sigtimedwait_raw(set, &si, 0);
    err = errno;
    check(ret == -1 && err == EAGAIN, "sigtimedwait with no time only looks",
          "ret=%d errno=%d", ret, err);

    t0 = now_ms();
    pid_t child = signal_after(200, SIGUSR1);
    ret = sigtimedwait_raw(set, &si, 5000);
    ms = now_ms() - t0;
    check(ret == SIGUSR1 && ms >= 200 - SLACK_MS && ms < 4000 && !count[SIGUSR1],
          "sigtimedwait is woken by a blocked signal in its set",
          "ret=%d after %ld ms, handler ran %d times", ret, ms, count[SIGUSR1]);
    reap(child);

    child = signal_every(200, SIGHUP);
    ret = sigtimedwait_raw(set, &si, 3000);
    err = errno;
    check(ret == -1 && err == EINTR && count[SIGHUP] >= 1,
          "a handler for another signal ends sigtimedwait with EINTR",
          "ret=%d errno=%d handler ran %d times", ret, err, count[SIGHUP]);
    end(child);

    struct timespec bad = { 0, 1000000000 }, zero = { 0, 0 };
    ret = (int)syscall(SYS_rt_sigtimedwait, &set, NULL, &bad, 8);
    int e1 = ret < 0 ? errno : 0;
    ret = (int)syscall(SYS_rt_sigtimedwait, &set, NULL, &zero, 4);
    int e2 = ret < 0 ? errno : 0;
    ret = (int)syscall(SYS_rt_sigtimedwait, NULL, NULL, &zero, 8);
    int e3 = ret < 0 ? errno : 0;
    check(e1 == EINVAL && e2 == EINVAL && e3 == EFAULT,
          "sigtimedwait refuses a bad time, size and address", "errno %d, %d, %d", e1, e2, e3);
    set_mask(0);
}

/* ── shared ───────────────────────────────────────────────────────────────── */

static struct sockaddr_in tcp_at, udp_at;
static int far_end, near_end, listener, udp, timer, sigfd;

static int readable(int fd, int ms) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    return poll(&p, 1, ms) == 1 && (p.revents & POLLIN);
}

/* A fixed port below the dynamic range, so that no other socket gets it. */
static int bound_socket(int type, struct sockaddr_in *at) {
    int s = socket(AF_INET, type, 0), on = 1;
    *at = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons(47311),
                                .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    return bind(s, (void *)at, sizeof *at) ? -1 : s;
}

static int connection(int *accepted) {
    int c = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(c, (void *)&tcp_at, sizeof tcp_at)) return -1;
    *accepted = readable(listener, 5000) ? accept(listener, NULL, NULL) : -1;
    return c;
}

/* Each object still does its work.  NULL, or the one that does not. */
static const char *all_work(void) {
    char c = 0;
    if (write(near_end, "a", 1) != 1 || !readable(far_end, 5000)
        || read(far_end, &c, 1) != 1 || c != 'a') return "connection, sending";
    if (write(far_end, "b", 1) != 1 || !readable(near_end, 5000)
        || read(near_end, &c, 1) != 1 || c != 'b') return "connection, receiving";
    int other, s = connection(&other);
    if (s < 0 || other < 0) return "listening socket";
    close(s); close(other);
    s = socket(AF_INET, SOCK_DGRAM, 0);
    if (sendto(s, "d", 1, 0, (void *)&udp_at, sizeof udp_at) != 1 || !readable(udp, 5000)
        || recv(udp, &c, 1, 0) != 1 || c != 'd') return "datagram socket";
    close(s);
    struct itimerspec soon = { .it_value.tv_nsec = 20000000 };
    uint64_t n = 0;
    if (timerfd_settime(timer, 0, &soon, NULL) || !readable(timer, 5000)
        || read(timer, &n, 8) != 8 || n != 1) return "timerfd";
    struct signalfd_siginfo si = { 0 };
    kill(getpid(), SIGUSR2);
    if (!readable(sigfd, 5000) || read(sigfd, &si, sizeof si) != sizeof si
        || si.ssi_signo != SIGUSR2) return "signalfd";
    return NULL;
}

static void still_work(const char *name) {
    const char *bad = all_work();
    check(!bad, name, "%s: errno=%d", bad, errno);
}

/* What a program does between fork and exec to pass on no descriptor. */
static void close_all_listed(void) {
    DIR *d = opendir("/proc/self/fd");
    struct dirent *e;
    if (!d) _exit(1);
    while ((e = readdir(d))) {
        int fd = atoi(e->d_name);
        if (fd > 2 && fd != dirfd(d)) close(fd);
    }
    for (int i = 0; i < 6; i++)
        if (fcntl((int[]){ far_end, near_end, listener, udp, timer, sigfd }[i], F_GETFD) != -1)
            _exit(2);
    _exit(0);
}

static void section_shared(void) {
    sigset_t usr2;
    int status = -1, pair[2];
    sigemptyset(&usr2);
    sigaddset(&usr2, SIGUSR2);
    sigprocmask(SIG_BLOCK, &usr2, NULL);
    listener = bound_socket(SOCK_STREAM, &tcp_at);
    udp = bound_socket(SOCK_DGRAM, &udp_at);
    timer = timerfd_create(CLOCK_MONOTONIC, 0);
    sigfd = signalfd(-1, &usr2, 0);
    if (listen(listener, 8) || (near_end = connection(&far_end)) < 0) far_end = -1;
    int fds[6] = { near_end, far_end, listener, udp, timer, sigfd };
    still_work("the objects work before they are shared");

    pid_t pid = fork();
    if (!pid) close_all_listed();
    waitpid(pid, &status, 0);
    check(status == 0, "a child closes every descriptor it lists", "status %#x", status);
    still_work("they work after a child closed its descriptors");

    pid = fork();
    if (!pid) _exit(0);
    waitpid(pid, &status, 0);
    still_work("they work after a child exited");

    for (int i = 0; i < 6; i++) close(dup(fds[i]));
    still_work("they work after a duplicate was closed");
    for (int i = 0; i < 6; i++) { dup2(fds[i], 100); dup2(0, 100); }
    still_work("they work after dup2 replaced a duplicate");

    /* One more descriptor for each in a message that nobody receives. */
    union { char b[CMSG_SPACE(sizeof fds)]; struct cmsghdr h; } ctl = { 0 };
    struct iovec iov = { "m", 1 };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1,
                        .msg_control = ctl.b, .msg_controllen = sizeof ctl.b };
    ctl.h.cmsg_level = SOL_SOCKET;
    ctl.h.cmsg_type = SCM_RIGHTS;
    ctl.h.cmsg_len = CMSG_LEN(sizeof fds);
    memcpy(CMSG_DATA(&ctl.h), fds, sizeof fds);
    socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
    ssize_t sent = sendmsg(pair[0], &m, 0);
    close(pair[0]); close(pair[1]);
    check(sent == 1, "they are sent in a message", "ret=%zd errno=%d", sent, errno);
    still_work("they work after the message was discarded");

    /* The connection ends with its last descriptor: not before, and not later. */
    int go[2];
    char c;
    pipe(go);
    pid = fork();
    if (!pid) { close(go[1]); read(go[0], &c, 1); _exit(0); }
    close(near_end);
    int early = readable(far_end, 200);
    close(go[1]);
    waitpid(pid, &status, 0);
    int late = readable(far_end, 5000) && read(far_end, &c, 1) == 0;
    check(!early && late, "a connection ends when its last holder exits",
          "ended while held: %d, after: %d", early, late);
}

int main(int argc, char **argv) {
    const char *section = argc > 1 ? argv[1] : "";
    if (!strcmp(section, "select")) section_select();
    else if (!strcmp(section, "fstat")) section_fstat();
    else if (!strcmp(section, "dupfd")) section_dupfd();
    else if (!strcmp(section, "shared")) section_shared();
    else if (!strcmp(section, "sigwait")) { suspend_cases(); pause_cases(); timedwait_cases(); }
    else check(0, "section", "unknown section '%s'", section);

    char buf[64];
    int n = snprintf(buf, sizeof buf, "[FDWAIT] done failures=%d\n", failures);
    write(1, buf, (size_t)n);
    return failures;
}
