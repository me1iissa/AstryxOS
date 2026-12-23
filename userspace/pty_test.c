/* pty_test.c - pseudo-terminals, seen from programs.
 *
 * Compiled by scripts/create-data-disk.sh (static musl) and run by the kernel
 * test runner, once per mode: line, wait, names, session, hangup.  It needs no
 * input and no other program, and every check also holds on a Linux host:
 *     musl-gcc -static -o pty_test userspace/pty_test.c && $PWD/pty_test line ...
 * (by its absolute name, with which it starts itself again).
 *
 * Contract: POSIX.1-2017 XBD chapter 11 (General Terminal Interface), read(),
 * write(), poll(), select(), open(), _exit(); pty(7), pts(4), termios(3),
 * ioctl_tty(2).
 *
 * Each check runs in a process of its own, with a time limit, so one that hangs
 * is reported like one that fails.  Standard output gets one
 * "[PTY_TEST] PASS|FAIL <check>" line per check, with the condition that did not
 * hold; the exit status is the number of failed checks.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#ifndef TIOCGPTPEER
#define TIOCGPTPEER 0x5441
#endif
#ifndef TIOCGPTLCK
#define TIOCGPTLCK 0x80045439
#endif

static const char *self;

static void say(const char *fmt, ...) {
    char buf[300];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > 0) write(1, buf, (size_t)n < sizeof buf ? (size_t)n : sizeof buf - 1);
}

/* A check returns 0, or 1 through this macro. */
#define WANT(cond) do { errno = 0; if (!(cond)) { \
    say("[PTY_TEST]   line %d: not true: %s (errno %d)\n", __LINE__, #cond, errno); return 1; } } while (0)

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* The pair a check works on: master, slave, number and name of the slave. */
static int m, s, num;
static char name[32];

static int new_master(int flags) {
    int unlock = 0;
    m = open("/dev/ptmx", O_RDWR | O_NOCTTY | flags);
    if (m < 0 || ioctl(m, TIOCGPTN, &num) || ioctl(m, TIOCSPTLCK, &unlock)) return -1;
    snprintf(name, sizeof name, "/dev/pts/%d", num);
    return m;
}

static int new_pair(int flags) {
    if (new_master(flags) < 0) return -1;
    return s = open(name, O_RDWR | O_NOCTTY | flags);
}

static int nonblock(int fd, int on) { return fcntl(fd, F_SETFL, O_RDWR | (on ? O_NONBLOCK : 0)); }

/* Non-canonical mode with these MIN and TIME, and nothing processed. */
static int raw(int fd, int min, int time) {
    struct termios t;
    if (tcgetattr(fd, &t)) return -1;
    t.c_iflag = 0;
    t.c_oflag &= ~OPOST;
    t.c_lflag &= ~(ICANON | ECHO | ISIG | IEXTEN);
    t.c_cc[VMIN] = min;
    t.c_cc[VTIME] = time;
    return tcsetattr(fd, TCSANOW, &t);
}

static int no_echo(int fd) {
    struct termios t;
    if (tcgetattr(fd, &t)) return -1;
    t.c_lflag &= ~ECHO;
    return tcsetattr(fd, TCSANOW, &t);
}

static short events(int fd, short want, int ms) {
    struct pollfd p = { fd, want, 0 };
    return poll(&p, 1, ms) < 0 ? -1 : p.revents;
}

/* Whether `fd` gives exactly `want`, in any number of reads, within 5 s. */
static int gives(int fd, const char *want) {
    char b[256];
    size_t len = strlen(want), got = 0;
    while (got < len && events(fd, POLLIN, 5000) & POLLIN) {
        ssize_t n = read(fd, b + got, len - got);
        if (n <= 0) break;
        got += n;
    }
    if (got == len && !memcmp(b, want, len)) return 1;
    say("[PTY_TEST]   got %d byte(s), wanted %d; the first are %02x %02x %02x\n", (int)got, (int)len,
        got > 0 ? b[0] & 255 : 0, got > 1 ? b[1] & 255 : 0, got > 2 ? b[2] & 255 : 0);
    return 0;
}

static int put(int fd, const char *text) { return write(fd, text, strlen(text)) == (ssize_t)strlen(text); }

/* Exit status of `p`, 1000 + its signal, or -1 if it does not end within `ms`. */
static int ended(pid_t p, int ms) {
    int st;
    for (long end = now_ms() + ms; now_ms() < end; usleep(5000))
        if (waitpid(p, &st, WNOHANG) == p) return WIFSIGNALED(st) ? 1000 + WTERMSIG(st) : WEXITSTATUS(st);
    return -1;
}

static volatile int caught[65];
static void on_signal(int sig) { caught[sig] = 1; }
static void catch(int sig) {
    struct sigaction a = { .sa_handler = on_signal }; /* no SA_RESTART */
    sigaction(sig, &a, 0);
}

static int wait_for(int sig, int ms) {
    for (long end = now_ms() + ms; !caught[sig] && now_ms() < end;) usleep(5000);
    return caught[sig];
}

/* In a new process: the leader of a new session on the slave. */
static int new_session(void) {
    close(m);
    return setsid() < 0 || ioctl(s, TIOCSCTTY, 0) ? -1 : 0;
}

/* ── line: the line discipline ─────────────────────────────────────────────── */

static int output_newline(void) {
    WANT(new_pair(0) >= 0);
    WANT(put(s, "a\nb") && gives(m, "a\r\nb"));
    WANT(!raw(s, 1, 0));
    WANT(put(s, "a\nb") && gives(m, "a\nb"));
    return 0;
}

static int echo(void) {
    WANT(new_pair(0) >= 0);
    WANT(put(m, "hi") && gives(m, "hi"));
    WANT(put(m, "\r") && gives(m, "\r\n"));
    WANT(gives(s, "hi\n"));
    WANT(!no_echo(m));
    WANT(put(m, "x\r") && gives(s, "x\n"));
    WANT(events(m, POLLIN, 50) == 0);
    return 0;
}

static int canonical_input(void) {
    char b[64];
    WANT(new_pair(0) >= 0 && !no_echo(s));
    WANT(put(m, "abX\x7f") && events(s, POLLIN, 100) == 0);
    WANT(put(m, "c\n") && gives(s, "abc\n"));
    WANT(put(m, "junk\x15" "ok\n") && gives(s, "ok\n"));
    WANT(put(m, "one\ntwo\n") && read(s, b, sizeof b) == 4 && read(s, b, sizeof b) == 4);
    WANT(put(m, "part\x04") && read(s, b, sizeof b) == 4);
    WANT(put(m, "\x04") && read(s, b, sizeof b) == 0);
    WANT(put(m, "next\n") && gives(s, "next\n"));
    return 0;
}

static int raw_input(void) {
    char b[64];
    WANT(new_pair(0) >= 0 && !raw(s, 1, 0));
    WANT(put(m, "\r\x03\x04\x7f") && gives(s, "\r\x03\x04\x7f"));
    WANT(!raw(s, 3, 0) && put(m, "ab"));
    long t = now_ms(); /* before fork(): the child's delay starts later */
    pid_t p = fork();
    if (!p) { usleep(300000); _exit(!put(m, "c")); }
    WANT(read(s, b, sizeof b) == 3 && now_ms() - t >= 200);
    WANT(ended(p, 5000) == 0);
    WANT(!raw(s, 0, 3));
    t = now_ms();
    WANT(read(s, b, sizeof b) == 0 && now_ms() - t >= 200 && now_ms() - t < 3000);
    WANT(!raw(s, 0, 0) && read(s, b, sizeof b) == 0);
    return 0;
}

static int shared_termios(void) {
    struct termios a, b;
    WANT(new_pair(0) >= 0);
    WANT(!tcgetattr(m, &a) && a.c_lflag & ICANON && a.c_oflag & OPOST);
    a.c_cc[VERASE] = 'E';
    WANT(!tcsetattr(m, TCSANOW, &a) && !tcgetattr(s, &b) && b.c_cc[VERASE] == 'E');
    b.c_lflag &= ~ECHO;
    WANT(!tcsetattr(s, TCSADRAIN, &b) && !tcgetattr(m, &a) && !(a.c_lflag & ECHO));
    WANT(put(m, "abE\n") && gives(s, "a\n"));
    return 0;
}

/* ── wait: blocking, readiness, no lost bytes ──────────────────────────────── */

/* A read of `from` sleeps until a child writes to `to`; a signal ends it. */
static int read_sleeps(int from, int to) {
    char b[16];
    long t = now_ms(); /* before fork(): the child's delay starts later */
    pid_t p = fork();
    if (!p) { usleep(300000); _exit(!put(to, "z\n")); }
    WANT(read(from, b, sizeof b) > 0 && b[0] == 'z' && now_ms() - t >= 200);
    WANT(ended(p, 5000) == 0);
    nonblock(from, 1);
    while (read(from, b, sizeof b) > 0);
    WANT(read(from, b, sizeof b) == -1 && errno == EAGAIN);
    nonblock(from, 0);
    catch(SIGUSR1);
    pid_t me = getpid();
    p = fork();
    if (!p) { usleep(300000); _exit(kill(me, SIGUSR1) != 0); }
    WANT(read(from, b, sizeof b) == -1 && errno == EINTR && caught[SIGUSR1]);
    return 0;
}

static int slave_read_sleeps(void) { WANT(new_pair(0) >= 0 && !no_echo(s)); return read_sleeps(s, m); }
static int master_read_sleeps(void) { WANT(new_pair(0) >= 0); return read_sleeps(m, s); }

/* Before the slave has ever been open, the master waits for it. */
static int master_before_slave(void) {
    char b[8];
    WANT(new_master(O_NONBLOCK) >= 0);
    WANT(read(m, b, sizeof b) == -1 && errno == EAGAIN);
    WANT(events(m, POLLIN | POLLOUT, 0) == POLLOUT);
    return 0;
}

/* Descriptor 0 is not special when it is a pseudo-terminal. */
static int as_standard_input(void) {
    char b[8], c[8];
    struct iovec v[2] = { { b, 2 }, { c, 8 } };
    WANT(new_pair(O_NONBLOCK) >= 0 && !no_echo(s) && dup2(s, 0) == 0);
    WANT(read(0, b, sizeof b) == -1 && errno == EAGAIN);
    WANT(put(m, "line\n") && readv(0, v, 2) == 5 && !memcmp(b, "li", 2) && !memcmp(c, "ne\n", 3));
    WANT(writev(0, v, 1) == 2 && gives(m, "li"));
    WANT(lseek(0, 0, SEEK_CUR) == -1 && errno == ESPIPE);
    WANT(pread(0, b, 1, 0) == -1 && errno == ESPIPE);
    return 0;
}

/* What select() says now: 1 readable, 2 writable. */
static int selected(int fd) {
    fd_set r, w;
    struct timeval tv = { 0, 0 };
    FD_ZERO(&r); FD_ZERO(&w);
    FD_SET(fd, &r);
    FD_SET(fd, &w);
    if (select(fd + 1, &r, &w, 0, &tv) < 0) return -1;
    return (FD_ISSET(fd, &r) ? 1 : 0) | (FD_ISSET(fd, &w) ? 2 : 0);
}

static int readiness_of(int from, int to) {
    struct epoll_event e = { .events = EPOLLIN | EPOLLET }, got;
    char b[16];
    int ep = epoll_create1(0);
    WANT(events(from, POLLIN | POLLOUT, 0) == POLLOUT && selected(from) == 2);
    WANT(!epoll_ctl(ep, EPOLL_CTL_ADD, from, &e) && epoll_wait(ep, &got, 1, 0) == 0);
    for (int round = 0; round < 3; round++) {
        long t = now_ms();
        pid_t p = fork();
        if (!p) { usleep(200000); _exit(!put(to, "z\n")); }
        if (round == 0) WANT(events(from, POLLIN, 5000) == POLLIN);
        if (round == 1) WANT(events(from, POLLIN, 5000) == POLLIN && selected(from) == 3);
        if (round == 2) WANT(epoll_wait(ep, &got, 1, 5000) == 1 && got.events == EPOLLIN);
        WANT(now_ms() - t >= 100 && ended(p, 5000) == 0);
        WANT(epoll_wait(ep, &got, 1, 0) == (round < 2)); /* once per arrival */
        WANT(read(from, b, sizeof b) >= 2 && events(from, POLLIN, 0) == 0);
    }
    return 0;
}

static int slave_readiness(void) { WANT(new_pair(0) >= 0 && !no_echo(s)); return readiness_of(s, m); }
static int master_readiness(void) { WANT(new_pair(0) >= 0); return readiness_of(m, s); }

#define TOTAL (256 * 1024)
static unsigned char pattern(long i) { return (unsigned char)(i * 7 + i / 251); }

/* 256 KiB from a child to a reader that starts late, with blocking writes. */
static int transfer(int from, int to) {
    static unsigned char b[8192];
    pid_t p = fork();
    if (!p) {
        for (long at = 0; at < TOTAL;) {
            long n = TOTAL - at < (long)sizeof b ? TOTAL - at : (long)sizeof b;
            for (long i = 0; i < n; i++) b[i] = pattern(at + i);
            ssize_t w = write(to, b, n);
            if (w <= 0) _exit(2);
            at += w;
        }
        _exit(0);
    }
    usleep(200000);
    long got = 0;
    while (got < TOTAL) {
        ssize_t n = read(from, b, 3000);
        if (n <= 0) break;
        for (long i = 0; i < n; i++, got++)
            if (b[i] != pattern(got)) { say("[PTY_TEST]   byte %ld is wrong\n", got); return 1; }
    }
    WANT(got == TOTAL);
    WANT(ended(p, 5000) == 0);
    return 0;
}

static int transfer_to_master(void) { WANT(new_pair(0) >= 0 && !raw(s, 1, 0)); return transfer(m, s); }
static int transfer_to_slave(void) { WANT(new_pair(0) >= 0 && !raw(s, 1, 0)); return transfer(s, m); }

/* Without blocking: what was accepted is what arrives. */
static int fill(int from, int to) {
    static unsigned char b[8192];
    long sent = 0, got = 0;
    ssize_t n = 0;
    struct epoll_event e = { .events = EPOLLOUT | EPOLLET };
    int ep = epoll_create1(0), on = 1;
    WANT(!ioctl(to, FIONBIO, &on) && !ioctl(from, FIONBIO, &on));
    WANT(!epoll_ctl(ep, EPOLL_CTL_ADD, to, &e) && epoll_wait(ep, &e, 1, 0) == 1);
    for (int i = 0; i < 1000; i++) {
        for (long k = 0; k < (long)sizeof b; k++) b[k] = pattern(sent + k);
        if ((n = write(to, b, sizeof b)) <= 0) break;
        sent += n;
    }
    WANT(n == -1 && sent > 0);
    WANT(write(to, b, 1) == -1 && errno == EAGAIN);
    WANT(events(to, POLLOUT, 0) == 0);
    while ((n = read(from, b, sizeof b)) > 0 || (n < 0 && events(from, POLLIN, 100) & POLLIN))
        for (long i = 0; i < n; i++, got++) if (b[i] != pattern(got)) { say("[PTY_TEST]   byte %ld is wrong\n", got); return 1; }
    WANT(got == sent);
    WANT(events(to, POLLOUT, 1000) == POLLOUT);
    WANT(epoll_wait(ep, &e, 1, 1000) == 1 && e.events == EPOLLOUT); /* room again */
    return 0;
}

static int full_to_master(void) { WANT(new_pair(0) >= 0 && !raw(s, 1, 0)); return fill(m, s); }
static int full_to_slave(void) { WANT(new_pair(0) >= 0 && !raw(s, 1, 0)); return fill(s, m); }

static char big[100000]; /* more than any queue holds */

/* What one call writes stays together, also when it has to wait for room, and a
 * writer that is killed while it waits does not keep the others out. */
static int whole_writes(void) {
    char b[777], now = 0;
    long got = 0, misplaced = 0;
    ssize_t n;
    pid_t p[3];
    WANT(new_pair(0) >= 0 && !raw(s, 1, 0));
    for (int k = 0; k < 3; k++) {
        if ((p[k] = fork())) continue;
        char line[100];
        struct iovec v[2] = { { line, 60 }, { line + 60, 40 } };
        memset(line, 'a' + k, sizeof line);
        for (int i = 0; i < 200; i++)
            if ((i & 1 ? writev(s, v, 2) : write(s, line, sizeof line)) != sizeof line) _exit(1);
        _exit(0);
    }
    usleep(300000); /* all of them wait for room */
    while (got < 60000 && events(m, POLLIN, 5000) & POLLIN && (n = read(m, b, sizeof b)) > 0)
        for (int i = 0; i < n; i++, got++) {
            if (got % 100 == 0) now = b[i];
            misplaced += b[i] != now;
        }
    if (misplaced) say("[PTY_TEST]   %ld of %ld bytes are in the wrong place\n", misplaced, got);
    WANT(got == 60000 && misplaced == 0);
    for (int k = 0; k < 3; k++) WANT(ended(p[k], 5000) == 0);
    pid_t stuck = fork();
    if (!stuck) for (;;) write(s, big, sizeof big);
    usleep(300000);
    kill(stuck, SIGKILL);
    WANT(ended(stuck, 5000) == 1000 + SIGKILL);
    WANT(!tcflush(m, TCIFLUSH));
    while (events(m, POLLIN, 100) & POLLIN && read(m, b, sizeof b) > 0);
    nonblock(s, 1);
    WANT(put(s, "next") && gives(m, "next"));
    return 0;
}

/* tcflow(): stopping and restarting output, and asking the other end to. */
static int flow_control(void) {
    WANT(new_pair(0) >= 0 && !raw(s, 1, 0));
    int end[2] = { s, m };
    for (int i = 0; i < 2; i++) {
        int from = end[i], to = end[!i];
        WANT(!tcflow(from, TCOOFF) && !nonblock(from, 1));
        WANT(write(from, "x", 1) == -1 && errno == EAGAIN);
        WANT(events(from, POLLOUT, 0) == 0 && events(to, POLLIN, 50) == 0);
        nonblock(from, 0);
        pid_t p = fork();
        if (!p) _exit(!put(from, "late"));
        WANT(ended(p, 200) == -1 && events(to, POLLIN, 0) == 0);
        WANT(!tcflow(from, TCOON) && gives(to, "late") && ended(p, 5000) == 0);
        WANT(events(from, POLLOUT, 0) == POLLOUT);
        WANT(!tcflow(from, TCIOFF) && gives(to, "\x13"));
        WANT(!tcflow(from, TCION) && gives(to, "\x11"));
        WANT(ioctl(from, TCXONC, 77) == -1 && errno == EINVAL);
    }
    return 0;
}

/* A timer of the process itself ends its read or write. */
static int alarm_ends_sleep(void) {
    char b[8];
    struct itimerval soon = { .it_value = { 0, 300000 } };
    WANT(new_pair(0) >= 0 && !raw(s, 1, 0));
    catch(SIGALRM);
    for (int i = 0; i < 2; i++) {
        caught[SIGALRM] = 0;
        WANT(!setitimer(ITIMER_REAL, &soon, 0));
        WANT(read(i ? m : s, b, sizeof b) == -1 && errno == EINTR && caught[SIGALRM]);
    }
    caught[SIGALRM] = 0;
    WANT(!setitimer(ITIMER_REAL, &soon, 0));
    ssize_t n = write(s, big, sizeof big);
    WANT(n > 0 && n < (ssize_t)sizeof big && caught[SIGALRM]);
    return 0;
}

/* A program that does not read can still be interrupted. */
static int interrupt_when_full(void) {
    char junk[1024];
    memset(junk, 'j', sizeof junk);
    WANT(new_pair(0) >= 0 && !no_echo(s));
    pid_t p = fork();
    if (!p) {
        if (new_session()) _exit(9);
        for (;;) usleep(20000);
    }
    usleep(200000);
    nonblock(m, 1);
    for (int i = 0; i < 100 && write(m, junk, sizeof junk) > 0; i++);
    WANT(events(m, POLLOUT, 2000) == POLLOUT && put(m, "\x03"));
    WANT(ended(p, 5000) == 1000 + SIGINT);
    return 0;
}

/* ── names: /dev/ptmx and /dev/pts ─────────────────────────────────────────── */

static int ptmx_flags(void) {
    char b[8];
    WANT(new_pair(O_NONBLOCK | O_CLOEXEC) >= 0);
    WANT(fcntl(m, F_GETFD) == FD_CLOEXEC && fcntl(s, F_GETFD) == FD_CLOEXEC);
    WANT((fcntl(m, F_GETFL) & (O_NONBLOCK | O_ACCMODE)) == (O_NONBLOCK | O_RDWR));
    WANT(read(m, b, 1) == -1 && errno == EAGAIN);
    WANT(read(s, b, 1) == -1 && errno == EAGAIN);
    WANT(new_master(0) >= 0 && fcntl(m, F_GETFD) == 0 && !(fcntl(m, F_GETFL) & O_NONBLOCK));
    return 0;
}

static int slave_lock(void) {
    int lock = 1, is = -1;
    WANT((m = open("/dev/ptmx", O_RDWR | O_NOCTTY)) >= 0 && !ioctl(m, TIOCGPTN, &num));
    snprintf(name, sizeof name, "/dev/pts/%d", num);
    WANT(!ioctl(m, TIOCGPTLCK, &is) && is == 1);
    WANT(open(name, O_RDWR | O_NOCTTY) == -1 && errno == EIO);
    lock = 0;
    WANT(!ioctl(m, TIOCSPTLCK, &lock) && !ioctl(m, TIOCGPTLCK, &is) && is == 0);
    WANT((s = open(name, O_RDWR | O_NOCTTY)) >= 0);
    lock = 1;
    WANT(!ioctl(m, TIOCSPTLCK, &lock) && open(name, O_RDWR | O_NOCTTY) == -1 && errno == EIO);
    WANT(open("/dev/pts/9999", O_RDWR | O_NOCTTY) == -1 && errno == ENOENT);
    WANT(open("/dev/pts/x", O_RDWR | O_NOCTTY) == -1 && errno == ENOENT);
    return 0;
}

static int slave_name(void) {
    struct stat st, l;
    int peer_nr;
    WANT(new_pair(0) >= 0);
    WANT(!stat(name, &st) && S_ISCHR(st.st_mode) && st.st_rdev == makedev(136, num));
    WANT(!lstat(name, &l) && l.st_ino == st.st_ino && l.st_rdev == st.st_rdev);
    WANT(!fstatat(AT_FDCWD, name, &l, 0) && l.st_rdev == st.st_rdev);
    WANT(!access(name, R_OK | W_OK));
    WANT(!chmod(name, 0620) && !chown(name, getuid(), getgid()));
    WANT(!fstat(s, &l) && !stat(name, &st) && l.st_ino == st.st_ino && l.st_dev == st.st_dev
         && l.st_rdev == st.st_rdev && l.st_mode == st.st_mode);
    if (geteuid() == 0) /* as a login does for its user */
        WANT(!chown(name, 1000, 5) && !stat(name, &st) && st.st_uid == 1000 && st.st_gid == 5
             && !fstat(s, &l) && l.st_uid == 1000 && l.st_gid == 5);
    /* A descriptor that only names the slave is not an end of the pair. */
    int p = open(name, O_PATH);
    WANT(p >= 0 && !fstat(p, &l) && l.st_ino == st.st_ino && l.st_rdev == st.st_rdev && !close(p));
    WANT(put(s, "up\n") && gives(m, "up\r\n"));
    WANT(ttyname(s) && !strcmp(ttyname(s), name));
    WANT(ioctl(s, TIOCGPTN, &peer_nr) == -1 && errno == ENOTTY);
    WANT(stat("/dev/pts/9999", &st) == -1 && errno == ENOENT);
    WANT(access("/dev/pts/9999", F_OK) == -1 && errno == ENOENT);
    close(s);
    close(m);
    WANT(stat(name, &st) == -1 && errno == ENOENT);
    WANT(open(name, O_RDWR | O_NOCTTY) == -1 && errno == ENOENT);
    return 0;
}

static int listed(int n) {
    char want[16];
    struct dirent *e;
    int found = 0;
    snprintf(want, sizeof want, "%d", n);
    DIR *d = opendir("/dev/pts");
    if (!d) return -1;
    while ((e = readdir(d))) found += !strcmp(e->d_name, want) && e->d_type == DT_CHR;
    closedir(d);
    return found;
}

static int pts_directory(void) {
    WANT(new_pair(0) >= 0);
    int m1 = m, s1 = s, n1 = num;
    WANT(new_pair(0) >= 0 && num != n1);
    WANT(listed(n1) == 1 && listed(num) == 1);
    close(m1);
    close(s1);
    WANT(listed(n1) == 0 && listed(num) == 1);
    return 0;
}

static int peer(void) {
    int unlock = 0;
    WANT((m = open("/dev/ptmx", O_RDWR | O_NOCTTY)) >= 0);
    WANT(ioctl(m, TIOCGPTPEER, O_RDWR | O_NOCTTY) == -1 && errno == EIO); /* locked */
    WANT(!ioctl(m, TIOCSPTLCK, &unlock));
    WANT((s = ioctl(m, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_CLOEXEC)) >= 0 && s != m);
    WANT(fcntl(s, F_GETFD) == FD_CLOEXEC && isatty(s));
    WANT(put(s, "peer") && gives(m, "peer"));
    WANT(ioctl(s, TIOCGPTPEER, O_RDWR) == -1);
    return 0;
}

/* RLIMIT_NOFILE holds for every way to open an end. */
static int descriptor_limit(void) {
    struct rlimit r;
    int last = -1, fd;
    WANT(new_pair(0) >= 0 && !getrlimit(RLIMIT_NOFILE, &r));
    r.rlim_cur = s + 4;
    WANT(!setrlimit(RLIMIT_NOFILE, &r));
    for (int i = 0; i < 20 && (fd = open(name, O_RDWR | O_NOCTTY)) >= 0; i++) last = fd;
    WANT(last == s + 3);
    WANT(open(name, O_RDWR | O_NOCTTY) == -1 && errno == EMFILE);
    WANT(open("/dev/ptmx", O_RDWR | O_NOCTTY) == -1 && errno == EMFILE);
    WANT(ioctl(m, TIOCGPTPEER, O_RDWR | O_NOCTTY) == -1 && errno == EMFILE);
    close(last);
    WANT((fd = open(name, O_RDWR | O_NOCTTY)) == last);
    return 0;
}

/* ── session: controlling terminal, foreground group, window size ──────────── */

static int in_child(int (*body)(void)) {
    pid_t p = fork();
    if (!p) _exit(body());
    return ended(p, 15000);
}

static int leader_opens_slave(void) {
    int t, id = 0;
    WANT(setsid() == getpid());
    WANT(open("/dev/tty", O_RDWR) == -1 && errno == ENXIO);
    WANT((t = open(name, O_RDWR | O_NOCTTY)) >= 0 && open("/dev/tty", O_RDWR) == -1 && errno == ENXIO);
    WANT(tcgetpgrp(t) == -1 && errno == ENOTTY);
    WANT((t = open(name, O_RDWR)) >= 0);
    WANT(tcgetpgrp(t) == getpid() && tcgetsid(t) == getpid());
    WANT(!ioctl(m, TIOCGPGRP, &id) && id == getpid());
    WANT((t = open("/dev/tty", O_RDWR)) >= 0 && put(t, "tty") && gives(m, "tty"));
    /* A second terminal does not replace the first. */
    WANT(new_pair(0) >= 0 && (t = open(name, O_RDWR)) >= 0 && tcgetpgrp(t) == -1 && errno == ENOTTY);
    WANT(ioctl(t, TIOCSCTTY, 0) == -1 && errno == EPERM);
    return 0;
}

static int ctty_by_open(void) {
    WANT(new_pair(0) >= 0);
    WANT(in_child(leader_opens_slave) == 0);
    WANT(tcgetpgrp(s) == -1 && errno == ENOTTY); /* not this session's */
    return 0;
}

static int leader_gives_up(void) {
    int t;
    WANT(setsid() > 0 && !ioctl(s, TIOCSCTTY, 0) && !ioctl(s, TIOCSCTTY, 0));
    WANT((t = open("/dev/tty", O_RDWR)) >= 0);
    signal(SIGHUP, SIG_IGN);
    WANT(!ioctl(t, TIOCNOTTY));
    WANT(open("/dev/tty", O_RDWR) == -1 && errno == ENXIO);
    WANT(ioctl(s, TIOCNOTTY) == -1 && errno == ENOTTY);
    return 0;
}

static int ctty_by_ioctl(void) {
    WANT(new_pair(0) >= 0);
    WANT(in_child(leader_gives_up) == 0);
    WANT(in_child(leader_gives_up) == 0); /* the next session can have it */
    return 0;
}

static int leader_with_job(void) {
    if (new_session()) return 9;
    signal(SIGTTOU, SIG_IGN);
    pid_t job = fork();
    if (!job) { setpgid(0, 0); for (;;) usleep(20000); }
    catch(SIGINT); /* not before: the job must not start with the handler */
    setpgid(job, job);
    WANT(!tcsetpgrp(s, job) && tcgetpgrp(s) == job);
    WANT(put(s, "job\n"));
    WANT(ended(job, 5000) == 1000 + SIGINT && !caught[SIGINT]);
    WANT(!tcsetpgrp(s, getpid()));
    WANT(put(s, "self\n") && wait_for(SIGINT, 5000));
    WANT(tcsetpgrp(s, 1 << 22) == -1);
    return 0;
}

static int foreground_group(void) {
    WANT(new_pair(0) >= 0 && !no_echo(s));
    pid_t p = fork();
    if (!p) _exit(leader_with_job());
    WANT(gives(m, "job\r\n") && put(m, "\x03"));
    WANT(gives(m, "self\r\n") && put(m, "\x03"));
    WANT(ended(p, 10000) == 0);
    return 0;
}

/* The signal keys that are not Ctrl-C, and the input typed around them. */
static int quit_and_suspend(void) {
    WANT(new_pair(0) >= 0 && !no_echo(s));
    pid_t p = fork();
    if (!p) {
        if (new_session()) _exit(9);
        signal(SIGTSTP, SIG_IGN);
        put(s, "up\n");
        if (!gives(s, "cd\n")) _exit(8);
        put(s, "ok\n");
        for (;;) usleep(20000);
    }
    WANT(gives(m, "up\r\n"));
    WANT(put(m, "\x1a" "cd\n") && gives(m, "ok\r\n"));
    WANT(put(m, "\x1c") && ended(p, 5000) == 1000 + SIGQUIT);
    return 0;
}

/* What a login does; the "shell" is this program in mode `shell`. */
static int login(void) {
    WANT(new_pair(O_CLOEXEC) >= 0);
    pid_t p = fork();
    if (!p) {
        close(m);
        close(s);
        if (setsid() < 0 || (s = open(name, O_RDWR)) < 0 || ioctl(s, TIOCSCTTY, 0)) _exit(9);
        for (int i = 0; i < 3; i++) dup2(s, i);
        if (s > 2) close(s);
        execl(self, self, "shell", (char *)0);
        _exit(9);
    }
    WANT(gives(m, "$ "));
    close(s); /* now the shell has the only ones */
    WANT(put(m, "date\r") && gives(m, "date\r\nran date\r\n$ "));
    WANT(put(m, "\x03") && ended(p, 5000) == 1000 + SIGINT);
    WANT(gives(m, "^C"));
    WANT(events(m, POLLIN, 5000) & POLLHUP);
    return 0;
}

static int shell(void) {
    char b[64];
    if (!isatty(0) || tcgetpgrp(0) != getpgrp() || open("/dev/tty", O_RDWR) < 0) return 7;
    for (;;) {
        put(1, "$ ");
        ssize_t n = read(0, b, sizeof b - 1);
        if (n <= 0) return 6;
        b[n] = 0;
        put(1, "ran ");
        put(1, b);
    }
}

static int window_size(void) {
    struct winsize a = { 33, 99, 1, 2 }, b = { 0 };
    WANT(new_pair(0) >= 0);
    WANT(!ioctl(m, TIOCSWINSZ, &a) && !ioctl(s, TIOCGWINSZ, &b) && !memcmp(&a, &b, sizeof a));
    pid_t p = fork();
    if (!p) {
        catch(SIGWINCH);
        if (new_session()) _exit(9);
        put(s, "up\n");
        _exit(wait_for(SIGWINCH, 5000) ? 0 : 1);
    }
    WANT(gives(m, "up\r\n"));
    a.ws_row = 50;
    WANT(!ioctl(s, TIOCSWINSZ, &a) && !ioctl(m, TIOCGWINSZ, &b) && b.ws_row == 50);
    WANT(ended(p, 10000) == 0);
    return 0;
}

/* ── hangup: closing, release, the remaining requests ──────────────────────── */

static int hung_up_session(void) {
    char b[8];
    struct termios t;
    catch(SIGHUP);
    catch(SIGCONT);
    if (new_session()) return 9;
    WANT(put(s, "up\n"));
    ssize_t n;
    do n = read(s, b, sizeof b); while (n < 0 && errno == EINTR); /* asleep when it happens */
    /* The read that was asleep may report the disconnect itself; later ones may not. */
    if (n != 0) WANT(tcgetattr(s, &t) == -1 && errno == EIO);
    WANT(wait_for(SIGHUP, 5000) && wait_for(SIGCONT, 5000));
    WANT(read(s, b, sizeof b) == 0);
    WANT(write(s, "x", 1) == -1 && errno == EIO);
    WANT(events(s, POLLIN | POLLOUT, 0) & POLLHUP);
    WANT(tcgetattr(s, &t) == -1 && errno == EIO);
    WANT(open(name, O_RDWR | O_NOCTTY) == -1);
    return 0;
}

static int master_closed(void) {
    WANT(new_pair(0) >= 0);
    int again = dup(m);
    pid_t p = fork();
    if (!p) { close(again); _exit(hung_up_session()); }
    WANT(gives(m, "up\r\n"));
    close(m); /* not the last one */
    WANT(ended(p, 200) == -1);
    close(again);
    WANT(ended(p, 10000) == 0);
    return 0;
}

static int slave_closed(void) {
    char b[16];
    WANT(new_pair(0) >= 0);
    WANT(put(s, "last"));
    close(s);
    WANT((events(m, POLLIN, 0) & (POLLIN | POLLHUP)) == (POLLIN | POLLHUP));
    WANT(read(m, b, sizeof b) == 4 && read(m, b, sizeof b) == -1 && errno == EIO);
    WANT(events(m, POLLIN, 0) & POLLHUP);
    WANT((s = open(name, O_RDWR | O_NOCTTY)) >= 0); /* a new use of the pair */
    WANT(events(m, POLLIN, 0) == 0 && put(s, "new") && gives(m, "new"));
    pid_t p = fork(); /* this read is asleep when the last slave goes */
    if (!p) { usleep(300000); _exit(0); }
    close(s);
    WANT(read(m, b, sizeof b) == -1 && errno == EIO);
    return 0;
}

/* A writer that waits for room learns that the last master is gone. */
static int hangup_ends_write(void) {
    WANT(new_pair(0) >= 0);
    pid_t p = fork();
    if (!p) {
        close(m);
        ssize_t n = write(s, big, sizeof big);
        _exit(n >= (ssize_t)sizeof big || (n < 0 && errno != EIO) ? 1 : write(s, "x", 1) != -1 || errno != EIO ? 2 : 0);
    }
    WANT(ended(p, 300) == -1); /* asleep */
    close(m);
    WANT(ended(p, 5000) == 0);
    return 0;
}

/* Sleepers in poll() and epoll_wait() are woken by the last close of the other
 * end.  They also look again about once a second by themselves, so the fastest
 * of several rounds counts: it shows a wake-up, on a slow machine too. */
static int hangup_ends_poll(void) {
    for (int way = 0; way < 4; way++) {
        long best = 100000;
        for (int round = 0; round < 5 && best >= 800; round++) {
            WANT(new_pair(0) >= 0);
            int end = way & 1 ? s : m, other = way & 1 ? m : s;
            struct epoll_event e = { .events = EPOLLIN }, got = { 0 };
            int ep = epoll_create1(0);
            WANT(!epoll_ctl(ep, EPOLL_CTL_ADD, end, &e));
            long t = now_ms();
            pid_t p = fork();
            /* It stays, because its exit would wake the sleeper as well. */
            if (!p) { close(end); usleep(200000); close(other); for (;;) pause(); }
            close(other);
            if (way & 2) WANT(epoll_wait(ep, &got, 1, 10000) == 1 && got.events & EPOLLHUP);
            else WANT(events(end, POLLIN, 10000) & POLLHUP);
            t = now_ms() - t;
            if (t < best) best = t;
            kill(p, SIGKILL);
            WANT(ended(p, 5000) == 1000 + SIGKILL);
            close(ep);
            close(end);
        }
        if (best >= 800) say("[PTY_TEST]   way %d: %ld ms\n", way, best);
        WANT(best < 800);
    }
    return 0;
}

/* The master is closed while the session's leader exits, or while it takes the
 * terminal: a leader that got it is told, and the pair is released. */
static int hangup_races(void) {
    int first = -1, go[2];
    char c;
    for (int i = 0; i < 60; i++) {
        WANT(new_pair(0) >= 0 && !pipe(go));
        if (i == 0) first = num;
        WANT(num == first);
        pid_t p = fork();
        if (!p) {
            catch(SIGHUP);
            close(m);
            if (setsid() < 0) _exit(9);
            if (i & 1) {
                if (ioctl(s, TIOCSCTTY, 0)) _exit(8);
                write(go[1], "g", 1);
                _exit(0);
            }
            write(go[1], "g", 1);
            _exit(ioctl(s, TIOCSCTTY, 0) == 0 && !wait_for(SIGHUP, 5000));
        }
        close(s);
        WANT(read(go[0], &c, 1) == 1);
        close(m);
        int r = ended(p, 10000);
        WANT(r == 0 || r == 1000 + SIGHUP);
        close(go[0]);
        close(go[1]);
    }
    return 0;
}

/* fork, dup, dup2, F_DUPFD_CLOEXEC and a descriptor in a message each count as
 * open. */
static int counted_descriptors(void) {
    int v[2], fd = -1;
    char data = 'd', ctl[CMSG_SPACE(sizeof(int))] = { 0 };
    struct iovec io = { &data, 1 };
    struct msghdr h = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = ctl, .msg_controllen = sizeof ctl };
    WANT(new_pair(0) >= 0 && !socketpair(AF_UNIX, SOCK_STREAM, 0, v));
    struct cmsghdr *c = CMSG_FIRSTHDR(&h);
    *c = (struct cmsghdr){ .cmsg_len = CMSG_LEN(sizeof(int)), .cmsg_level = SOL_SOCKET, .cmsg_type = SCM_RIGHTS };
    memcpy(CMSG_DATA(c), &s, sizeof(int));
    WANT(sendmsg(v[0], &h, 0) == 1);
    close(s);
    WANT(!(events(m, POLLIN, 0) & POLLHUP));
    h.msg_controllen = sizeof ctl;
    WANT(recvmsg(v[1], &h, 0) == 1 && CMSG_FIRSTHDR(&h));
    memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&h)), sizeof(int));
    int d = dup(fd);
    close(fd);
    WANT(put(d, "x") && gives(m, "x"));
    WANT(dup2(d, 100) == 100);
    close(d);
    d = fcntl(100, F_DUPFD_CLOEXEC, 200);
    close(100);
    WANT(d >= 200 && put(d, "z") && gives(m, "z"));
    pid_t p = fork();
    if (!p) { usleep(200000); _exit(!put(d, "y")); }
    close(d);
    WANT(gives(m, "y") && ended(p, 5000) == 0);
    WANT(events(m, POLLIN, 1000) & POLLHUP);
    return 0;
}

static int many_rounds(void) {
    int first = -1;
    for (int i = 0; i < 200; i++) {
        WANT(new_pair(0) >= 0);
        if (i == 0) first = num;
        WANT(num == first && put(s, "r") && gives(m, "r"));
        if (i % 4 == 3) { /* left to _exit() */
            pid_t p = fork();
            if (!p) _exit(0);
            WANT(ended(p, 5000) == 0);
        }
        close(i & 1 ? s : m);
        close(i & 1 ? m : s);
    }
    pid_t p = fork();
    if (!p) _exit(new_pair(0) < 0);
    WANT(ended(p, 5000) == 0 && new_master(0) >= 0 && num == first);
    return 0;
}

static int many_at_once(void) {
    int ms[40], ss[40], nr[40];
    char text[8];
    for (int i = 0; i < 40; i++) {
        WANT(new_pair(0) >= 0);
        ms[i] = m; ss[i] = s; nr[i] = num;
        for (int k = 0; k < i; k++) WANT(nr[k] != num);
        snprintf(text, sizeof text, "p%d", i);
        WANT(put(s, text));
    }
    for (int i = 0; i < 40; i++) {
        snprintf(text, sizeof text, "p%d", i);
        WANT(gives(ms[i], text));
        close(ms[i]);
        close(ss[i]);
    }
    return 0;
}

static int queue_requests(void) {
    int n = -1;
    char b[16];
    WANT(new_pair(0) >= 0 && !no_echo(s));
    WANT(put(s, "12345") && events(m, POLLIN, 5000) == POLLIN && !ioctl(m, FIONREAD, &n) && n == 5);
    WANT(!ioctl(s, TIOCOUTQ, &n) && n >= 0 && !ioctl(m, TIOCOUTQ, &n) && n >= 0);
    WANT(!tcflush(m, TCIFLUSH) && !ioctl(m, FIONREAD, &n) && n == 0);
    WANT(put(m, "abc\n") && events(s, POLLIN, 5000) == POLLIN && !ioctl(s, FIONREAD, &n) && n == 4);
    WANT(!tcflush(s, TCIFLUSH) && !ioctl(s, FIONREAD, &n) && n == 0);
    WANT(events(s, POLLIN, 0) == 0);
    WANT(ioctl(s, TCFLSH, 9) == -1 && errno == EINVAL);
    WANT(ioctl(s, 0x5999, b) == -1 && errno == ENOTTY);
    WANT(ioctl(m, 0x5999, b) == -1 && errno == ENOTTY);
    WANT(ioctl(m, TCGETS, 0) == -1 && errno == EFAULT);
    return 0;
}

/* ── the runner ────────────────────────────────────────────────────────────── */

static const struct { const char *mode, *name; int (*run)(void); } checks[] = {
    { "line", "output-newline-becomes-cr-lf", output_newline },
    { "line", "typed-characters-are-echoed", echo },
    { "line", "erase-kill-eof-and-lines", canonical_input },
    { "line", "raw-mode-min-and-time", raw_input },
    { "line", "one-termios-for-both-ends", shared_termios },
    { "wait", "slave-read-sleeps", slave_read_sleeps },
    { "wait", "master-read-sleeps", master_read_sleeps },
    { "wait", "master-read-before-slave-is-open", master_before_slave },
    { "wait", "slave-as-standard-input", as_standard_input },
    { "wait", "slave-readiness", slave_readiness },
    { "wait", "master-readiness", master_readiness },
    { "wait", "large-transfer-to-master", transfer_to_master },
    { "wait", "large-transfer-to-slave", transfer_to_slave },
    { "wait", "full-queue-to-master", full_to_master },
    { "wait", "full-queue-to-slave", full_to_slave },
    { "wait", "writes-stay-whole", whole_writes },
    { "wait", "stop-and-restart-output", flow_control },
    { "wait", "timer-ends-read-and-write", alarm_ends_sleep },
    { "wait", "interrupt-key-when-input-is-full", interrupt_when_full },
    { "names", "open-flags-are-honoured", ptmx_flags },
    { "names", "locked-slave-cannot-be-opened", slave_lock },
    { "names", "slave-is-a-character-device", slave_name },
    { "names", "dev-pts-lists-live-pairs", pts_directory },
    { "names", "peer-request-opens-the-slave", peer },
    { "names", "descriptor-limit-holds", descriptor_limit },
    { "session", "open-gives-controlling-terminal", ctty_by_open },
    { "session", "take-and-give-up-by-ioctl", ctty_by_ioctl },
    { "session", "interrupt-key-reaches-foreground-group", foreground_group },
    { "session", "quit-and-suspend-keys", quit_and_suspend },
    { "session", "login-sequence", login },
    { "session", "window-size-and-its-signal", window_size },
    { "hangup", "master-closed", master_closed },
    { "hangup", "slave-closed", slave_closed },
    { "hangup", "master-closed-ends-a-sleeping-write", hangup_ends_write },
    { "hangup", "close-wakes-poll-and-epoll", hangup_ends_poll },
    { "hangup", "close-while-leader-exits-or-starts", hangup_races },
    { "hangup", "every-descriptor-counts", counted_descriptors },
    { "hangup", "200-rounds-reuse-the-number", many_rounds },
    { "hangup", "40-pairs-at-once", many_at_once },
    { "hangup", "queue-and-unknown-requests", queue_requests },
};

int main(int argc, char **argv) {
    int failures = 0, ran = 0;
    self = argv[0][0] == '/' ? argv[0] : "/disk/bin/pty_test";
    signal(SIGPIPE, SIG_IGN);
    if (argc > 1 && !strcmp(argv[1], "shell")) return shell();
    for (size_t i = 0; i < sizeof checks / sizeof checks[0]; i++) {
        int wanted = 0;
        for (int a = 1; a < argc; a++) wanted |= !strcmp(argv[a], checks[i].mode);
        if (!wanted) continue;
        say("[PTY_TEST] run  %s\n", checks[i].name);
        pid_t p = fork();
        if (!p) _exit(checks[i].run());
        int r = ended(p, 25000);
        if (r < 0) kill(p, SIGKILL);
        say("[PTY_TEST] %s %s%s\n", r == 0 ? "PASS" : "FAIL", checks[i].name,
            r < 0 ? ": no end within 25 s" : r >= 1000 ? ": killed by a signal" : "");
        failures += r != 0;
        ran++;
    }
    return ran ? failures : 99;
}
