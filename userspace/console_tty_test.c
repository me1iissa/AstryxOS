/* console_tty_test.c - the system console as a terminal, seen from a program.
 *
 * Compiled by scripts/create-data-disk.sh (static musl) and run by the kernel
 * test runner, once per mode: read, poll, signal, session, pty.  Descriptor 0 is
 * the console; standard output is a pipe to the test runner.
 *
 * The program asks for key strokes by writing "KEYS <hex bytes>" to standard
 * output.  About half a second later the test runner feeds the scan codes of
 * those keys through the function the keyboard interrupt uses.  A call that
 * must sleep until the keys arrive is therefore checked by its duration.
 *
 * Contract: POSIX.1-2017 XBD chapter 11 (General Terminal Interface), poll(),
 * tcsetpgrp(), setsid(); termios(3); ioctl_tty(2).
 *
 * One "[CONSOLE_TTY] PASS|FAIL <case>" line per case; the exit status is the
 * number of failed cases.
 */
#define _GNU_SOURCE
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
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* The keys come 500 ms after the request; allow for coarse clocks. */
#define KEY_DELAY_MIN_MS 300

static int failures;

static void say(const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n > 0) write(1, buf, (size_t)n);
}

static void check(const char *name, int ok, long got) {
    say("[CONSOLE_TTY] %s %s (got %ld)\n", ok ? "PASS" : "FAIL", name, got);
    if (!ok) failures++;
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static void sleep_ms(long ms) {
    for (long end = now_ms() + ms; now_ms() < end;) {
        struct timespec ts = { 0, 10 * 1000000L };
        nanosleep(&ts, NULL);
    }
}

static long asked_at;
static void ask_keys(const char *keys, size_t len) {
    char line[128] = "KEYS ";
    for (size_t i = 0; i < len; i++) sprintf(line + 5 + 2 * i, "%02x", (unsigned char)keys[i]);
    strcat(line, "\n");
    asked_at = now_ms();
    write(1, line, strlen(line));
}
#define KEYS(s) ask_keys(s, sizeof(s) - 1)

/* A child that calls `fn` after `ms`.  Used to act on this process while it is
 * blocked, and to end a wait that should have ended by itself, so that the
 * failure is reported and does not hang the test. */
static pid_t later(long ms, void (*fn)(void)) {
    pid_t p = fork();
    if (p == 0) { sleep_ms(ms); fn(); _exit(0); }
    return p;
}
static void end_child(pid_t p) {
    kill(p, SIGKILL);
    waitpid(p, NULL, 0);
}
/* Far more than the 500 ms a key needs, also on a slow machine. */
#define RESCUE_MS 8000
#define IN_TIME_MS 6000
static void rescue_keys(void) { KEYS("zz\r"); }
static void usr1_parent(void) { kill(getppid(), SIGUSR1); }

/* read() once; the case passes if exactly `want` came back, not before the keys. */
static void expect_read(const char *name, int fd, const char *want, size_t len, int slept) {
    char buf[32];
    ssize_t n = read(fd, buf, sizeof buf);
    long waited = now_ms() - asked_at;
    int ok = n == (ssize_t)len && memcmp(buf, want, len) == 0;
    if (slept && waited < KEY_DELAY_MIN_MS) {
        say("  read returned %ld after %ld ms, before any key was pressed\n", (long)n, waited);
        ok = 0;
    }
    check(name, ok, n < 0 ? -errno : n);
}
#define EXPECT(name, fd, want, slept) expect_read(name, fd, want, sizeof(want) - 1, slept)

static void mode_read(void) {
    KEYS("ab\x7f" "c\r");
    EXPECT("blocking read returns the edited line", 0, "ac\n", 1);
    KEYS("abc\x15" "d\r");
    EXPECT("the kill character discards the line", 0, "d\n", 1);

    int dupfd = dup(0);
    KEYS("one\rtwo\r");
    sleep_ms(1500);
    EXPECT("first of two lines typed ahead", 0, "one\n", 0);
    EXPECT("second line, through another descriptor", dupfd, "two\n", 0);

    char head[3], tail[16];
    struct iovec iov[2] = { { head, sizeof head }, { tail, sizeof tail } };
    KEYS("ab\rcd\r");
    sleep_ms(1500);
    ssize_t n = readv(0, iov, 2);
    check("readv stops at the end of the line", n == 3 && !memcmp(head, "ab\n", 3), n < 0 ? -errno : n);
    n = readv(0, iov, 2);
    check("and the next one gets the next line", n == 3 && !memcmp(head, "cd\n", 3), n < 0 ? -errno : n);

    KEYS("\x04");
    EXPECT("end-of-file character on an empty line", 0, "", 1);
    KEYS("x\x04");
    EXPECT("end-of-file character ends a partial line", 0, "x", 1);

    char c[8];
    int fl = fcntl(0, F_GETFL);
    fcntl(0, F_SETFL, fl | O_NONBLOCK);
    n = read(0, c, sizeof c);
    check("O_NONBLOCK read without input is EAGAIN", n == -1 && errno == EAGAIN, n < 0 ? -errno : n);
    fcntl(0, F_SETFL, fl);

    struct termios old, raw;
    tcgetattr(0, &old);
    raw = old;
    raw.c_lflag &= ~(ICANON | ECHO);
    raw.c_iflag &= ~ICRNL;
    raw.c_cc[VMIN] = 3;
    raw.c_cc[VTIME] = 0;
    tcsetattr(0, TCSANOW, &raw);
    KEYS("x\ry");
    EXPECT("MIN=3: non-canonical read waits for three bytes", 0, "x\ry", 1);

    KEYS("v");
    pid_t rescue = later(RESCUE_MS, rescue_keys);
    n = read(0, c, 1);
    long waited = now_ms() - asked_at;
    end_child(rescue);
    check("MIN=3: a read of one byte returns for the first key", n == 1 && c[0] == 'v' && waited < IN_TIME_MS, waited);
    tcflush(0, TCIFLUSH);

    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 4;
    tcsetattr(0, TCSANOW, &raw);
    long t = now_ms();
    n = read(0, c, sizeof c);
    t = now_ms() - t;
    check("MIN=0 TIME=4: read gives up after 0.4 s", n == 0 && t >= 300 && t < 5000, t);
    tcsetattr(0, TCSANOW, &old);
}

static int wait_ready(int how, int ms) {
    if (how == 0) {
        struct pollfd p = { 0, POLLIN, 0 };
        int r = poll(&p, 1, ms);
        return r == 1 && !(p.revents & POLLIN) ? -1 : r;
    }
    if (how == 1) {
        fd_set r;
        struct timeval tv = { ms / 1000, ms % 1000 * 1000 };
        FD_ZERO(&r);
        FD_SET(0, &r);
        return select(1, &r, NULL, NULL, &tv);
    }
    struct epoll_event ev = { .events = EPOLLIN }, out;
    int ep = epoll_create1(0);
    epoll_ctl(ep, EPOLL_CTL_ADD, 0, &ev);
    int r = epoll_wait(ep, &out, 1, ms);
    close(ep);
    return r;
}

/* Edge-triggered watches (epoll(7)): every event is reported once, and none is
 * lost because the call that found it had no room for it. */
static void edge_triggered(void) {
    enum { PIPE = 1, CONSOLE = 2 };
    struct epoll_event ev = { .events = EPOLLIN | EPOLLET }, out;
    int p[2], ep = epoll_create1(0);
    pipe(p);
    write(p[1], "x", 1);
    KEYS("e\r");
    wait_ready(0, 20000);
    ev.data.u32 = PIPE;
    epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev);
    ev.data.u32 = CONSOLE;
    epoll_ctl(ep, EPOLL_CTL_ADD, 0, &ev);

    out.data.u32 = 0;
    int r = epoll_wait(ep, &out, 1, 0);
    check("EPOLLET: room for one event, the pipe's", r == 1 && out.data.u32 == PIPE, r);
    out.data.u32 = 0;
    r = epoll_wait(ep, &out, 1, 0);
    check("EPOLLET: the next call reports the console", r == 1 && out.data.u32 == CONSOLE, r);
    r = epoll_wait(ep, &out, 1, 0);
    check("EPOLLET: an unread line is not reported again", r == 0, r);
    KEYS("g");
    r = epoll_wait(ep, &out, 1, 1500);
    check("EPOLLET: nor when an unfinished line follows it", r == 0, r);
    KEYS("\r");
    out.data.u32 = 0;
    r = epoll_wait(ep, &out, 1, 20000);
    check("EPOLLET: a second line is", r == 1 && out.data.u32 == CONSOLE, r);
    close(ep);
    close(p[0]);
    close(p[1]);
    if (r != 1) wait_ready(0, 1500); /* let the keys arrive */
    tcflush(0, TCIFLUSH);
}

static void mode_poll(void) {
    static const char *const names[] = { "poll", "select", "epoll_wait" };
    char name[80];
    for (int how = 0; how < 3; how++) {
        long t = now_ms();
        int r = wait_ready(how, 300);
        t = now_ms() - t;
        snprintf(name, sizeof name, "%s times out without input", names[how]);
        check(name, r == 0 && t >= 200, r ? r : t);

        KEYS("p\r");
        r = wait_ready(how, 20000);
        t = now_ms() - asked_at;
        snprintf(name, sizeof name, "%s reports the line when it is typed", names[how]);
        check(name, r == 1 && t >= KEY_DELAY_MIN_MS && t < 15000, r == 1 ? t : r);
        if (r == 1) EXPECT("the line is there", 0, "p\n", 1);
    }
    KEYS("q");
    int r = wait_ready(0, 1500);
    check("an unfinished line is not readable", r == 0, r);
    KEYS("\r");
    r = wait_ready(0, 20000);
    check("the finished line is", r == 1, r);
    if (r == 1) EXPECT("and is read whole", 0, "q\n", 0);
    edge_triggered();
}

static volatile sig_atomic_t last_sig, sig_count;
static void on_signal(int s) { last_sig = s; sig_count++; }

static void mode_signal(void) {
    static const struct { int sig; char key; const char *name; } k[] = {
        { SIGINT, 0x03, "Ctrl-C interrupts a foreground child that is not reading" },
        { SIGQUIT, 0x1c, "Ctrl-\\ sends SIGQUIT" },
        { SIGTSTP, 0x1a, "Ctrl-Z sends SIGTSTP" },
    };
    struct sigaction sa = { .sa_handler = on_signal };
    for (int i = 0; i < 3; i++) sigaction(k[i].sig, &sa, NULL);
    signal(SIGTTOU, SIG_IGN);

    int up[2];
    pipe(up);
    pid_t child = fork();
    if (child == 0) {
        for (int i = 0; i < 3; i++) sigaction(k[i].sig, &sa, NULL);
        for (int i = 0; i < 3; i++) {
            for (int spin = 0; !last_sig && spin < 1500; spin++) {
                struct timespec ts = { 0, 10 * 1000000L };
                nanosleep(&ts, NULL);
            }
            char got = (char)last_sig;
            last_sig = 0;
            write(up[1], &got, 1);
        }
        _exit(0);
    }
    close(up[1]);
    setpgid(child, child);
    int r = tcsetpgrp(0, child);
    check("tcsetpgrp to the child's group", r == 0 && tcgetpgrp(0) == child, r ? -errno : tcgetpgrp(0));
    for (int i = 0; i < 3; i++) {
        char got = 0;
        ask_keys(&k[i].key, 1);
        read(up[0], &got, 1);
        check(k[i].name, got == k[i].sig, got);
    }
    waitpid(child, NULL, 0);
    check("the background parent got none of them", sig_count == 0, sig_count);

    tcsetpgrp(0, getpgrp());
    char c;
    KEYS("\x03");
    ssize_t n = read(0, &c, 1);
    int e = errno;
    check("Ctrl-C interrupts a blocked read with EINTR",
          n == -1 && e == EINTR && last_sig == SIGINT, n < 0 ? -e : n);

    /* Signals that do not come from the terminal. */
    sigaction(SIGUSR1, &sa, NULL);
    pid_t rescue = later(RESCUE_MS, rescue_keys), sender = later(500, usr1_parent);
    long t = now_ms();
    n = read(0, &c, 1);
    e = errno;
    t = now_ms() - t;
    end_child(rescue);
    waitpid(sender, NULL, 0);
    check("kill() from another process interrupts a blocked read",
          n == -1 && e == EINTR && last_sig == SIGUSR1 && t < IN_TIME_MS, n < 0 ? -e : n);
    tcflush(0, TCIFLUSH);

    child = fork();
    if (child == 0) { read(0, &c, 1); _exit(0); }
    sleep_ms(500);
    rescue = later(RESCUE_MS, rescue_keys);
    t = now_ms();
    kill(child, SIGKILL);
    int st = 0;
    waitpid(child, &st, 0);
    t = now_ms() - t;
    end_child(rescue);
    check("SIGKILL ends a process blocked in a read", WIFSIGNALED(st) && t < IN_TIME_MS, t);
    tcflush(0, TCIFLUSH);

    /* A write that takes long must not keep Ctrl-C from being processed.  Blanks
     * and returns: the text is of no interest in the log. */
    static char big[65536];
    memset(big, ' ', sizeof big);
    for (size_t i = 63; i < sizeof big; i += 64) big[i] = '\r';
    int cut = 0;
    t = now_ms();
    for (int i = 0; i < 3 && !cut; i++) {
        last_sig = 0;
        KEYS("\x03");
        while (!last_sig && now_ms() - t < 60000) {
            n = write(0, big, sizeof big);
            cut = last_sig == SIGINT && n > 0 && n < (ssize_t)sizeof big;
        }
    }
    check("Ctrl-C cuts a long write short", cut, n);
}

static int is_chr(int fd) {
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISCHR(st.st_mode);
}
static int is_chr_path(const char *p) {
    struct stat st;
    return stat(p, &st) == 0 && S_ISCHR(st.st_mode);
}
static int opens_tty(void) {
    int fd = open("/dev/tty", O_RDWR);
    if (fd < 0) return -errno;
    close(fd);
    return 0;
}
/* Run `fn` in a child; its result is the number of failed checks. */
static void in_child(void (*fn)(void)) {
    pid_t p = fork();
    if (p == 0) { failures = 0; fn(); _exit(failures); }
    int st = 0;
    waitpid(p, &st, 0);
    failures += WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}
#define FAILS_WITH(name, expr, e) do {                         \
        errno = 0;                                             \
        long r_ = (expr);                                      \
        int e_ = errno;                                        \
        check(name, r_ == -1 && e_ == (e), r_ == -1 ? -e_ : r_); \
    } while (0)

static void child_new_session(void) {
    pid_t sid = setsid();
    check("setsid in a child", sid == getpid(), sid);
    int r = opens_tty();
    check("/dev/tty without a controlling terminal is ENXIO", r == -ENXIO, r);
    FAILS_WITH("tcgetpgrp in another session is ENOTTY", tcgetpgrp(0), ENOTTY);
    FAILS_WITH("tcsetpgrp in another session is ENOTTY", tcsetpgrp(0, getpgrp()), ENOTTY);
    FAILS_WITH("tcgetsid in another session is ENOTTY", tcgetsid(0), ENOTTY);
    FAILS_WITH("TIOCSCTTY on another session's terminal is EPERM", ioctl(0, TIOCSCTTY, 0), EPERM);
    int fd = open("/dev/console", O_RDWR | O_NOCTTY);
    check("/dev/console opens and is a character device", fd >= 0 && is_chr(fd) && isatty(fd), fd);
    struct pollfd p = { .fd = 0, .events = POLLIN };
    KEYS("mine\r");
    r = poll(&p, 1, 1500);
    check("another session gets none of the input", r == 0, r);
}
static void child_same_session(void) {
    int r = opens_tty();
    check("fork inherits the controlling terminal", r == 0, r);
    FAILS_WITH("TIOCSCTTY by a process that leads no session is EPERM", ioctl(0, TIOCSCTTY, 0), EPERM);
    r = ioctl(0, TIOCNOTTY);
    check("TIOCNOTTY gives the terminal up", r == 0 && opens_tty() == -ENXIO, r);
    FAILS_WITH("TIOCNOTTY without one is ENOTTY", ioctl(0, TIOCNOTTY), ENOTTY);
}
static void child_group_id_in_use(void) {
    setpgid(0, 0);
    pid_t p = fork();
    if (p == 0) for (;;) sleep_ms(100);
    int r = setpgid(0, getpgid(getppid()));
    check("move to the parent's group", r == 0 && getpgrp() != getpid(), r);
    FAILS_WITH("setsid while another process is in the group with the caller's id is EPERM", setsid(), EPERM);
    end_child(p);
    r = setsid();
    check("setsid once that process is gone", r == getpid(), r);
}
/* The terminal is free: which open(2) of it gives it to a session leader? */
static void child_opens_console(void) {
    setsid();
    int fd = open("/dev/console", O_WRONLY);
    FAILS_WITH("a write-only open does not acquire the terminal", tcgetsid(0), ENOTTY);
    close(fd);

    char name[32];
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY), unlock = 0, pty = -1;
    ioctl(master, TIOCSPTLCK, &unlock);
    if (ptsname_r(master, name, sizeof name) == 0) pty = open(name, O_RDWR);
    check("open a pseudo-terminal", master >= 0 && pty >= 0, pty);
    fd = open("/dev/console", O_RDWR);
    FAILS_WITH("nor does an open by a session that has a pseudo-terminal", tcgetsid(0), ENOTTY);
    close(fd);
    close(pty);
    close(master);

    fd = open("/dev/console", O_RDWR | O_NOCTTY);
    FAILS_WITH("nor does an open with O_NOCTTY", tcgetsid(0), ENOTTY);
    close(fd);
    fd = open("/dev/console", O_RDWR);
    check("an open for reading does", fd >= 0 && tcgetsid(0) == getpid(), fd);
}
static void child_exec(void) {
    execl("/disk/bin/console_tty_test", "console_tty_test", "after-exec", (char *)NULL);
    check("execl", 0, errno);
}

static void mode_session(void) {
    signal(SIGTTOU, SIG_IGN);
    check("tcgetpgrp is the caller's group", tcgetpgrp(0) == getpgrp(), tcgetpgrp(0));
    check("tcgetsid is the session leader", tcgetsid(0) == getpid(), tcgetsid(0));
    FAILS_WITH("setsid by a group leader is EPERM", setsid(), EPERM);
    check("TIOCSCTTY by the owner succeeds", ioctl(0, TIOCSCTTY, 0) == 0, errno);

    pid_t p = fork();
    if (p == 0) for (;;) sleep_ms(100);
    setpgid(p, p);
    int r = tcsetpgrp(0, p);
    check("tcsetpgrp and tcgetpgrp round trip", r == 0 && tcgetpgrp(0) == p, tcgetpgrp(0));
    r = tcsetpgrp(0, getpgrp());
    check("and back", r == 0 && tcgetpgrp(0) == getpgrp(), tcgetpgrp(0));
    kill(p, SIGKILL);
    waitpid(p, NULL, 0);
    /* A group lasts until its last member has been waited for. */
    p = fork();
    if (p == 0) { setpgid(0, 0); _exit(0); }
    siginfo_t info;
    r = waitid(P_PID, p, &info, WEXITED | WNOWAIT);
    check("tcsetpgrp to a group whose only member has ended",
          r == 0 && tcsetpgrp(0, p) == 0 && tcgetpgrp(0) == p, errno);
    tcsetpgrp(0, getpgrp());
    waitpid(p, NULL, 0);
    FAILS_WITH("and once that has been waited for is EPERM", tcsetpgrp(0, p), EPERM);
    FAILS_WITH("tcsetpgrp to a group that does not exist is EPERM", tcsetpgrp(0, 999999), EPERM);
    FAILS_WITH("tcsetpgrp to a negative group is EINVAL", tcsetpgrp(0, -5), EINVAL);

    check("descriptor 0 is a character device", is_chr(0), 0);
    const char *named = ttyname(0);
    check("ttyname of descriptor 0 is /dev/console", named && !strcmp(named, "/dev/console"), errno);
    int by_name = open("/dev/tty", O_RDWR);
    named = ttyname(by_name);
    check("ttyname of an open /dev/tty is that name", named && !strcmp(named, "/dev/tty"), errno);
    close(by_name);
    check("/dev/tty is a character device", is_chr_path("/dev/tty"), 0);
    check("/dev/console is a character device", is_chr_path("/dev/console"), 0);
    int fd = open("/dev/tty", O_RDWR);
    check("/dev/tty opens as a character device", fd > 2 && is_chr(fd) && isatty(fd), fd);
    static const char text[] = "[CONSOLE_TTY] this line was written to /dev/tty\n";
    ssize_t n = write(fd, text, sizeof text - 1);
    check("write to /dev/tty", n == sizeof text - 1, n);
    KEYS("t\r");
    EXPECT("read from /dev/tty", fd, "t\n", 1);
    close(fd);

    in_child(child_same_session);
    in_child(child_exec);
    in_child(child_new_session);
    char buf[16];
    n = read(0, buf, sizeof buf);
    check("the terminal's own session does", n == 5 && !memcmp(buf, "mine\n", 5), n < 0 ? -errno : n);
    in_child(child_group_id_in_use);

    signal(SIGHUP, SIG_IGN);
    r = ioctl(0, TIOCNOTTY);
    check("the session leader gives the terminal up", r == 0 && tcgetsid(0) == -1, r);
    in_child(child_opens_console);
}

/* What an interactive shell does when it starts on a pseudo-terminal: it uses
 * /dev/tty, or descriptor 2 if that does not open, and goes on only once its
 * own process group is the foreground group. */
static char pty_name[32];
static int pty_master;

static int shell_start(void) {
    pid_t sid = setsid();
    int pty = open(pty_name, O_RDWR);
    ioctl(pty, TIOCSCTTY, 0);
    dup2(pty, 2);
    if (pty != 2) close(pty);
    int tty = open("/dev/tty", O_RDWR);
    if (tty < 0) tty = 2;
    check("the shell leads a session with a pseudo-terminal", sid == getpid() && pty >= 0, pty);
    return tty;
}
static void child_pty_shell(void) {
    int tty = shell_start();
    pid_t fg = tcgetpgrp(tty);
    check("a shell on a new pseudo-terminal is in the foreground", fg == getpgrp(), fg);

    pid_t job = fork();
    if (job == 0) for (;;) sleep_ms(100);
    setpgid(job, job);
    int r = tcsetpgrp(2, job);
    check("a foreground group that was set is reported", r == 0 && tcgetpgrp(2) == job, tcgetpgrp(2));
    end_child(job);
    tcsetpgrp(2, getpgrp()); /* and leave it so, as a shell does at its end */
}
static void child_pty_next_shell(void) {
    int tty = shell_start();
    pid_t fg = tcgetpgrp(tty);
    check("so is the next session's shell on the same one", fg == getpgrp(), fg);
}
static void child_pty_dev_tty(void) {
    shell_start();
    int fd = open("/dev/tty", O_RDWR | O_CLOEXEC);
    check("/dev/tty opens", fd >= 0, fd < 0 ? -errno : fd);
    check("with the flags asked for", fcntl(fd, F_GETFD) == FD_CLOEXEC, fcntl(fd, F_GETFD));
    char buf[8] = "";
    write(fd, "out", 3);
    ssize_t n = read(pty_master, buf, sizeof buf);
    check("a write to it goes to the pseudo-terminal", n == 3 && !memcmp(buf, "out", 3), n);
    write(pty_master, "in\n", 3);
    n = read(fd, buf, sizeof buf);
    check("a read from it gets the pseudo-terminal's input", n == 3 && !memcmp(buf, "in\n", 3), n);
}

static void mode_pty(void) {
    int unlock = 0;
    pty_master = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_NONBLOCK);
    ioctl(pty_master, TIOCSPTLCK, &unlock);
    int r = ptsname_r(pty_master, pty_name, sizeof pty_name);
    check("open a pseudo-terminal", pty_master >= 0 && r == 0, r);
    in_child(child_pty_shell);
    in_child(child_pty_next_shell);
    in_child(child_pty_dev_tty);
    close(pty_master);
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strcmp(mode, "read")) mode_read();
    else if (!strcmp(mode, "poll")) mode_poll();
    else if (!strcmp(mode, "signal")) mode_signal();
    else if (!strcmp(mode, "session")) mode_session();
    else if (!strcmp(mode, "pty")) mode_pty();
    else if (!strcmp(mode, "after-exec")) {
        int r = opens_tty();
        check("execve keeps the controlling terminal", r == 0 && tcgetpgrp(0) == getpgrp(), r);
    } else check("known mode", 0, argc);
    return failures;
}
