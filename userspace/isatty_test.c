/* isatty_test.c - which descriptors are terminals, and what ioctl(2) answers
 * on the ones that are not.
 *
 * Compiled by scripts/create-data-disk.sh (static musl) and run by the kernel
 * test runner, once per mode: isatty, enotty, generic.  Descriptor 0 is the
 * console, the controlling terminal; standard output is a pipe to the runner.
 *
 * Contract: POSIX.1-2017 isatty(), ttyname(), tcgetattr() (ENOTTY for a
 * descriptor that is not associated with a terminal); ioctl(2), ioctl_tty(2),
 * pipe(7), udp(7), tcp(7), unix(7), inotify(7).
 *
 * One "[ISATTY] PASS|FAIL <case>" line per case; the exit status is the number
 * of failed cases.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <termios.h>
#include <unistd.h>

static int failures;

static void check(int ok, long got, const char *fmt, ...) {
    char name[160], line[224];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(name, sizeof name, fmt, ap);
    va_end(ap);
    int n = snprintf(line, sizeof line, "[ISATTY] %s %s (got %ld)\n", ok ? "PASS" : "FAIL", name, got);
    write(1, line, (size_t)n);
    if (!ok) failures++;
}

/* The result of ioctl(): 0 or more, or a negative errno. */
static long io(int fd, unsigned long request, void *arg) {
    int r = ioctl(fd, request, arg);
    return r < 0 ? -errno : r;
}

/* ── Descriptors ─────────────────────────────────────────────────────────── */

enum { REG, DIR_, PTSDIR, PIPE_R, PIPE_W, UNIX_, TCP, UDP, EVENT, EPOLL, TIMER, SIGNAL, INOTIFY, MEMFD, NUL, ZERO, NPLAIN };
static const char *const plain_name[NPLAIN] = {
    "regular file", "directory", "/dev/pts", "pipe, read end", "pipe, write end", "UNIX socket",
    "TCP socket", "UDP socket", "eventfd", "epoll", "timerfd", "signalfd", "inotify", "memfd",
    "/dev/null", "/dev/zero",
};
static int plain[NPLAIN], unix_peer;

static void open_plain(void) {
    int p[2], s[2];
    sigset_t none;
    sigemptyset(&none);
    pipe(p);
    socketpair(AF_UNIX, SOCK_STREAM, 0, s);
    unix_peer = s[1];
    plain[REG] = open("/tmp/isatty_test", O_RDWR | O_CREAT | O_TRUNC, 0600);
    plain[DIR_] = open("/tmp", O_RDONLY | O_DIRECTORY);
    plain[PTSDIR] = open("/dev/pts", O_RDONLY | O_DIRECTORY);
    plain[PIPE_R] = p[0];
    plain[PIPE_W] = p[1];
    plain[UNIX_] = s[0];
    plain[TCP] = socket(AF_INET, SOCK_STREAM, 0);
    plain[UDP] = socket(AF_INET, SOCK_DGRAM, 0);
    plain[EVENT] = eventfd(0, 0);
    plain[EPOLL] = epoll_create1(0);
    plain[TIMER] = timerfd_create(CLOCK_MONOTONIC, 0);
    plain[SIGNAL] = signalfd(-1, &none, 0);
    plain[INOTIFY] = inotify_init1(0);
    plain[MEMFD] = memfd_create("isatty_test", 0);
    plain[NUL] = open("/dev/null", O_RDWR);
    plain[ZERO] = open("/dev/zero", O_RDWR);
    for (int i = 0; i < NPLAIN; i++)
        if (plain[i] < 0) check(0, -errno, "open the %s", plain_name[i]);
}

enum { CONSOLE, DEV_TTY, SLAVE, MASTER, NTERM };
static const char *const term_name[NTERM] = { "console", "/dev/tty", "pty slave", "pty master" };
static int term[NTERM];
static char slave_name[32];

static void open_terminals(void) {
    int unlock = 0;
    term[CONSOLE] = 0;
    term[DEV_TTY] = open("/dev/tty", O_RDWR);
    term[MASTER] = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    ioctl(term[MASTER], TIOCSPTLCK, &unlock);
    int r = ptsname_r(term[MASTER], slave_name, sizeof slave_name);
    term[SLAVE] = r ? -1 : open(slave_name, O_RDWR | O_NOCTTY);
    for (int i = 0; i < NTERM; i++)
        if (term[i] < 0) check(0, -errno, "open the %s", term_name[i]);
}

/* ── isatty: the C library's own answers ─────────────────────────────────── */

static void mode_isatty(void) {
    char name[64];
    for (int i = 0; i < NTERM; i++) {
        struct termios t;
        check(isatty(term[i]) == 1, errno, "isatty: %s", term_name[i]);
        check(tcgetattr(term[i], &t) == 0, errno, "tcgetattr: %s", term_name[i]);
    }
    int r = ttyname_r(0, name, sizeof name);
    check(r == 0 && !strcmp(name, "/dev/console"), r, "ttyname: console");
    r = ttyname_r(term[DEV_TTY], name, sizeof name);
    check(r == 0 && !strcmp(name, "/dev/tty"), r, "ttyname: /dev/tty");

    for (int i = 0; i < NPLAIN; i++) {
        struct termios t;
        errno = 0;
        int is = isatty(plain[i]);
        check(is == 0 && errno == ENOTTY, is ? is : -errno, "isatty is 0 with ENOTTY: %s", plain_name[i]);
        r = ttyname_r(plain[i], name, sizeof name);
        check(r == ENOTTY, r, "ttyname is ENOTTY: %s", plain_name[i]);
        r = tcgetattr(plain[i], &t);
        check(r == -1 && errno == ENOTTY, r ? -errno : r, "tcgetattr is ENOTTY: %s", plain_name[i]);
    }
    /* Neither a high number nor that of standard input is special once closed. */
    int saved = dup(0), closed = dup(0);
    close(closed);
    errno = 0;
    r = isatty(closed);
    check(r == 0 && errno == EBADF, r ? r : -errno, "isatty is 0 with EBADF: closed descriptor");
    close(0);
    errno = 0;
    r = isatty(0);
    int e = errno;
    dup2(saved, 0);
    check(r == 0 && e == EBADF, r ? r : -e, "isatty is 0 with EBADF: closed standard input");
}

/* ── enotty: every terminal request, and one that nothing knows ──────────── */

/* The numbers of requests a C library may not name. */
#define TCGETS2_ 0x802c542aUL
#define TCSETS2_ 0x402c542bUL
#define TCSETSW2_ 0x402c542cUL
#define TCSETSF2_ 0x402c542dUL
#define TIOCGPTPEER_ 0x5441UL
#define UNKNOWN 0x7a7aUL /* 'z', 0x7a: assigned to nothing */

static void mode_enotty(void) {
#define R(r) { #r, r }
    static const struct { const char *name; unsigned long request; } reqs[] = {
        R(TCGETS), R(TCSETS), R(TCSETSW), R(TCSETSF), R(TCGETS2_), R(TCSETS2_), R(TCSETSW2_),
        R(TCSETSF2_), R(TIOCGWINSZ), R(TIOCSWINSZ), R(TIOCGPGRP), R(TIOCSPGRP), R(TIOCGSID),
        R(TIOCSCTTY), R(TIOCNOTTY), R(TCFLSH), R(TCSBRK), R(TCXONC), R(TIOCOUTQ), R(TIOCGPTN),
        R(TIOCSPTLCK), R(TIOCGPTLCK), R(TIOCGPTPEER_), R(TIOCPKT), R(TIOCEXCL), R(TIOCSTI), R(UNKNOWN),
    };
    char arg[64];
    for (int i = 0; i < NPLAIN; i++) {
        int wrong = 0;
        for (unsigned k = 0; k < sizeof reqs / sizeof reqs[0]; k++) {
            /* On a socket this number is SIOCOUTQ: tcp(7), udp(7), unix(7). */
            if (reqs[k].request == TIOCOUTQ && (i == UNIX_ || i == TCP || i == UDP)) continue;
            memset(arg, 0, sizeof arg);
            long r = io(plain[i], reqs[k].request, arg);
            if (r == -ENOTTY) continue;
            check(0, r, "%s is ENOTTY: %s", reqs[k].name, plain_name[i]);
            wrong++;
        }
        check(!wrong, wrong, "all terminal requests are ENOTTY: %s", plain_name[i]);
    }
    for (int i = 0; i < NTERM; i++) {
        long r = io(term[i], UNKNOWN, arg);
        check(r == -ENOTTY, r, "an unknown request is ENOTTY: %s", term_name[i]);
        struct winsize ws;
        check(io(term[i], TIOCGWINSZ, &ws) == 0, errno, "TIOCGWINSZ: %s", term_name[i]);
        check(tcflush(term[i], TCIFLUSH) == 0, errno, "tcflush: %s", term_name[i]);
        check(tcdrain(term[i]) == 0, errno, "tcdrain: %s", term_name[i]);
    }
    int ev = open("/dev/input/event0", O_RDONLY);
    long r = io(ev, UNKNOWN, arg);
    check(r == -ENOTTY, r, "an unknown request is ENOTTY: input device");
    r = io(ev, TCGETS, arg);
    check(r == -ENOTTY, r, "TCGETS is ENOTTY: input device");

    /* The C library passes the request as an int, which extends its sign. */
    int n = -1;
    r = io(term[MASTER], TIOCGPTN, &n);
    snprintf(arg, sizeof arg, "/dev/pts/%d", n);
    check(r == 0 && !strcmp(arg, slave_name), n, "TIOCGPTN through ioctl(): pty master");
}

/* ── generic: FIONREAD, FIONBIO, FIOCLEX, FIONCLEX ───────────────────────── */

/* Bytes that can be read, or a negative errno; -1000 if none was stored. */
static long unread(int fd) {
    int n = -1000;
    long r = io(fd, FIONREAD, &n);
    return r < 0 ? r : n;
}

static void check_flags(int fd, const char *name) {
    int on = 1, off = 0;
    long r = io(fd, FIOCLEX, NULL);
    check(r == 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC, r, "FIOCLEX: %s", name);
    r = io(fd, FIONCLEX, NULL);
    check(r == 0 && fcntl(fd, F_GETFD) == 0, r, "FIONCLEX: %s", name);
    int before = fcntl(fd, F_GETFL);
    r = io(fd, FIONBIO, &on);
    check(r == 0 && fcntl(fd, F_GETFL) == (before | O_NONBLOCK), r, "FIONBIO sets O_NONBLOCK: %s", name);
    r = io(fd, FIONBIO, &off);
    check(r == 0 && fcntl(fd, F_GETFL) == (before & ~O_NONBLOCK), r, "FIONBIO clears it: %s", name);
}

static void mode_generic(void) {
    char buf[64];
    for (int i = 0; i < NPLAIN; i++) check_flags(plain[i], plain_name[i]);
    for (int i = 0; i < NTERM; i++) check_flags(term[i], term_name[i]);

    write(plain[REG], "0123456789", 10);
    lseek(plain[REG], 4, SEEK_SET);
    check(unread(plain[REG]) == 6, unread(plain[REG]), "FIONREAD: regular file, from the offset to the end");
    lseek(plain[REG], 0, SEEK_END);
    check(unread(plain[REG]) == 0, unread(plain[REG]), "FIONREAD: regular file, at its end");

    check(unread(plain[PIPE_R]) == 0, unread(plain[PIPE_R]), "FIONREAD: empty pipe");
    write(plain[PIPE_W], "abcde", 5);
    check(unread(plain[PIPE_R]) == 5, unread(plain[PIPE_R]), "FIONREAD: pipe, read end");
    check(unread(plain[PIPE_W]) == 5, unread(plain[PIPE_W]), "FIONREAD: pipe, write end");

    check(unread(plain[UNIX_]) == 0, unread(plain[UNIX_]), "FIONREAD: UNIX socket without data");
    write(unix_peer, "abc", 3);
    write(unix_peer, "defg", 4);
    check(unread(plain[UNIX_]) == 7, unread(plain[UNIX_]), "FIONREAD: UNIX stream socket");
    int seq[2];
    socketpair(AF_UNIX, SOCK_SEQPACKET, 0, seq);
    write(seq[1], "abc", 3);
    write(seq[1], "defg", 4);
    check(unread(seq[0]) == 7, unread(seq[0]), "FIONREAD: UNIX packet socket, all that is queued");

    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(40777) };
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int r = bind(plain[UDP], (struct sockaddr *)&a, sizeof a);
    check(r == 0 && unread(plain[UDP]) == 0, unread(plain[UDP]), "FIONREAD: UDP socket without data");
    int out = socket(AF_INET, SOCK_DGRAM, 0);
    sendto(out, "abc", 3, 0, (struct sockaddr *)&a, sizeof a);
    sendto(out, "defgh", 5, 0, (struct sockaddr *)&a, sizeof a);
    struct pollfd arrival = { .fd = plain[UDP], .events = POLLIN };
    poll(&arrival, 1, 5000);
    check(unread(plain[UDP]) == 3, unread(plain[UDP]), "FIONREAD: UDP socket, size of the next datagram");
    a.sin_port = htons(40778);
    r = bind(plain[TCP], (struct sockaddr *)&a, sizeof a) || listen(plain[TCP], 1);
    check(r == 0 && unread(plain[TCP]) == -EINVAL, unread(plain[TCP]), "FIONREAD is EINVAL: listening TCP socket");

    check(unread(plain[INOTIFY]) == 0, unread(plain[INOTIFY]), "FIONREAD: inotify without events");

    static const int none[] = { DIR_, EVENT, EPOLL, TIMER, SIGNAL, NUL, ZERO };
    for (unsigned i = 0; i < sizeof none / sizeof none[0]; i++) {
        long u = unread(plain[none[i]]);
        check(u == -ENOTTY, u, "FIONREAD is ENOTTY: %s", plain_name[none[i]]);
    }
    long n = io(plain[PIPE_R], FIONREAD, (void *)8);
    check(n == -EFAULT, n, "FIONREAD to a bad address is EFAULT");
    n = io(plain[PIPE_R], FIONBIO, (void *)8);
    check(n == -EFAULT, n, "FIONBIO from a bad address is EFAULT");

    /* And the flag has its effect: these reads would block. */
    int on = 1;
    read(plain[PIPE_R], buf, sizeof buf);
    ioctl(plain[PIPE_R], FIONBIO, &on);
    if (fcntl(plain[PIPE_R], F_GETFL) & O_NONBLOCK) {
        n = read(plain[PIPE_R], buf, sizeof buf);
        check(n == -1 && errno == EAGAIN, n, "read after FIONBIO is EAGAIN: empty pipe");
    }
    read(plain[UNIX_], buf, sizeof buf);
    ioctl(plain[UNIX_], FIONBIO, &on);
    if (fcntl(plain[UNIX_], F_GETFL) & O_NONBLOCK) {
        n = read(plain[UNIX_], buf, sizeof buf);
        check(n == -1 && errno == EAGAIN, n, "read after FIONBIO is EAGAIN: UNIX socket");
    }
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    open_plain();
    open_terminals();
    if (!strcmp(mode, "isatty")) mode_isatty();
    else if (!strcmp(mode, "enotty")) mode_enotty();
    else if (!strcmp(mode, "generic")) mode_generic();
    else check(0, argc, "known mode");
    unlink("/tmp/isatty_test");
    return failures;
}
