/* open_file_test.c — descriptors that refer to one open file description.
 *
 * Compiled by scripts/create-data-disk.sh (static musl) and run by the kernel
 * test runner ("open file descriptions (userspace)") as
 *     /disk/bin/open_file_test /tmp /disk
 * i.e. once in a directory of the RAM file system and once in one of the disk
 * file system.  It runs unchanged on any POSIX system with the Linux calls it
 * uses, which is where the expected results come from.
 *
 * One "[OFD] PASS|FAIL <fs> <check>" line per check; the exit status is the
 * number of failed checks.
 *
 * Specifications: POSIX.1-2017 XSH 2.14 (file descriptors and open file
 * descriptions) and the pages of dup, fork, exec, fcntl, lseek, read, write and
 * close, unlink; flock(2), sendfile(2), timerfd_create(2), signalfd(2),
 * inotify_init(2), getdents64(2), recvmsg(2), prctl(2), proc(5) and unix(7) of the Linux man-pages.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/sendfile.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *self, *fs;
static char base[256], path[300], other[300];
static int failures;

#define NEED(cond) do { if (!(cond)) return why(#cond); } while (0)
#define FAILS(call, err) do { errno = 0; long r_ = (long)(call); \
    if (r_ != -1 || errno != (err)) return why(#call " must fail with " #err); } while (0)

static const char *why(const char *what) {
    static char buf[384];
    snprintf(buf, sizeof buf, "%s (errno %d)", what, errno);
    return buf;
}

static off_t pos(int fd) { return lseek(fd, 0, SEEK_CUR); }

/* A new file holding "0123456789", open for reading and writing at offset 0. */
static int digits(void) {
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "0123456789", 10) != 10 || lseek(fd, 0, SEEK_SET) != 0) return -1;
    return fd;
}

static int holds(const char *text) {
    char buf[128];
    int fd = open(path, O_RDONLY);
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    return n == (ssize_t)strlen(text) && memcmp(buf, text, (size_t)n) == 0;
}

static int ended_ok(pid_t pid) {
    int st;
    return pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

/* Run `body` in a forked child; its value is true when the child succeeded. */
#define IN_CHILD(body) ({ pid_t p_ = fork(); \
    if (p_ == 0) { int ok_ = 0; body; _exit(!ok_); } ended_ok(p_); })

static int pass_fd(int sock, int fd) {
    char byte = 'x';
    union { struct cmsghdr h; char room[CMSG_SPACE(sizeof(int))]; } u;
    struct iovec io = { &byte, 1 };
    struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1,
                        .msg_control = u.room, .msg_controllen = sizeof u.room };
    memset(&u, 0, sizeof u);
    u.h.cmsg_level = SOL_SOCKET;
    u.h.cmsg_type = SCM_RIGHTS;
    u.h.cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(&u.h), &fd, sizeof fd);
    return sendmsg(sock, &m, 0) == 1 ? 0 : -1;
}

static int take_fd_flags(int sock, int flags) {
    char byte;
    int fd = -1;
    union { struct cmsghdr h; char room[CMSG_SPACE(sizeof(int))]; } u;
    struct iovec io = { &byte, 1 };
    struct msghdr m = { .msg_iov = &io, .msg_iovlen = 1,
                        .msg_control = u.room, .msg_controllen = sizeof u.room };
    if (recvmsg(sock, &m, flags) != 1 || !CMSG_FIRSTHDR(&m)) return -1;
    memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof fd);
    return fd;
}

static int take_fd(int sock) { return take_fd_flags(sock, 0); }

static double seconds(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

/* Like ended_ok, for a child that might hang: it is then killed, and not waited
 * for, because it may hang in the kernel. */
static int ended_in_time(pid_t pid, int limit) {
    int st;
    for (double end = seconds() + limit; seconds() < end; usleep(20000))
        if (waitpid(pid, &st, WNOHANG) != 0) return WIFEXITED(st) && WEXITSTATUS(st) == 0;
    kill(pid, SIGKILL);
    errno = ETIMEDOUT;
    return 0;
}

/* ── Offset ─────────────────────────────────────────────────────────────── */

static const char *dup_shares_offset(void) {
    char c;
    for (int how = 0; how < 5; how++) {
        int a = digits(), b = -1;
        NEED(a >= 0);
        switch (how) {
        case 0: b = dup(a); break;
        case 1: b = dup2(a, 50); break;
        case 2: b = dup3(a, 51, O_CLOEXEC); break;
        case 3: b = fcntl(a, F_DUPFD, 40); break;
        case 4: b = fcntl(a, F_DUPFD_CLOEXEC, 40); break;
        }
        NEED(b >= 0 && b != a);
        NEED(read(a, &c, 1) == 1 && c == '0');
        NEED(read(b, &c, 1) == 1 && c == '1');
        NEED(lseek(b, 7, SEEK_SET) == 7 && pos(a) == 7);
        NEED(write(a, "AB", 2) == 2 && pos(b) == 9);
        close(a);
        NEED(read(b, &c, 1) == 1 && c == '9');
        close(b);
        NEED(holds("0123456AB9"));
    }
    return NULL;
}

static const char *open_is_independent(void) {
    char c;
    int a = digits(), b = open(path, O_RDWR);
    NEED(a >= 0 && b >= 0);
    NEED(lseek(a, 5, SEEK_SET) == 5 && pos(b) == 0);
    NEED(read(b, &c, 1) == 1 && c == '0' && pos(a) == 5);
    NEED(fcntl(a, F_SETFL, O_NONBLOCK) == 0 && !(fcntl(b, F_GETFL) & O_NONBLOCK));
    close(a);
    close(b);
    return NULL;
}

static const char *fork_shares_offset(void) {
    /* A test kernel prints 8 KiB of the stack of a program that waits for a
     * vfork child (posix_spawn below): be deep enough in the stack for that. */
    volatile char deep[3 * 4096];
    char c;
    deep[0] = 0;
    (void)deep[0];
    int a = digits();
    NEED(a >= 0);
    NEED(IN_CHILD(ok_ = lseek(a, 4, SEEK_SET) == 4));
    NEED(pos(a) == 4);
    NEED(IN_CHILD(ok_ = read(a, &c, 1) == 1 && c == '4'));
    NEED(pos(a) == 5);
    pid_t p = (pid_t)syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);
    if (p == 0) _exit(lseek(a, 2, SEEK_SET) != 2);
    NEED(ended_ok(p) && pos(a) == 2);
    /* and across exec: the new program reads one byte from standard input */
    p = fork();
    if (p == 0) {
        dup2(a, 0);
        execl(self, self, "--read-one", "2", (char *)NULL);
        _exit(9);
    }
    NEED(ended_ok(p) && pos(a) == 3);
    /* posix_spawn: a vfork child, clone(CLONE_VM|CLONE_VFORK) */
    char *args[] = { (char *)self, "--read-one", "3", NULL };
    posix_spawn_file_actions_t acts;
    posix_spawn_file_actions_init(&acts);
    posix_spawn_file_actions_adddup2(&acts, a, 0);
    NEED(posix_spawn(&p, self, &acts, NULL, args, args + 3) == 0);
    posix_spawn_file_actions_destroy(&acts);
    NEED(ended_ok(p) && pos(a) == 4);
    close(a);
    return NULL;
}

static const char *passed_descriptor_shares(void) {
    int sv[2], a = digits(), b;
    NEED(a >= 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    NEED(lseek(a, 3, SEEK_SET) == 3 && pass_fd(sv[0], a) == 0);
    /* moved while the descriptor is in flight */
    NEED(lseek(a, 6, SEEK_SET) == 6);
    NEED((b = take_fd(sv[1])) >= 0 && pos(b) == 6);
    NEED(lseek(b, 1, SEEK_SET) == 1 && pos(a) == 1);
    NEED(fcntl(b, F_SETFL, O_APPEND) == 0 && (fcntl(a, F_GETFL) & O_APPEND));
    close(b);
    NEED(pass_fd(sv[0], a) == 0);
    close(a);
    NEED(IN_CHILD(int d_ = take_fd(sv[1]); ok_ = d_ >= 0 && lseek(d_, 5, SEEK_CUR) == 6));
    close(sv[0]);
    close(sv[1]);
    return NULL;
}

static const char *every_call_uses_it(void) {
    char x[3], y[3], buf[2048];
    struct iovec io[2] = { { x, 2 }, { y, 2 } };
    int a = digits(), b = dup(a), p[2];
    NEED(a >= 0 && b >= 0 && pipe(p) == 0);
    NEED(readv(a, io, 2) == 4 && memcmp(y, "23", 2) == 0 && pos(b) == 4);
    NEED(writev(b, io, 2) == 4 && pos(a) == 8 && holds("0123012389"));
    NEED(pread(a, x, 2, 1) == 2 && x[0] == '1' && pos(a) == 8 && pos(b) == 8);
    NEED(pwrite(b, "zz", 2, 0) == 2 && pos(a) == 8 && pos(b) == 8);
    NEED(preadv(a, io, 2, 0) == 4 && pwritev(a, io, 2, 0) == 4 && pos(a) == 8);
    NEED(lseek(a, 2, SEEK_SET) == 2);
    NEED(sendfile(p[1], b, NULL, 3) == 3 && pos(a) == 5);
    off_t at = 1;
    NEED(sendfile(p[1], b, &at, 3) == 3 && at == 4 && pos(a) == 5);
    NEED(read(p[0], buf, 6) == 6 && memcmp(buf, "230z23", 6) == 0);
    FAILS(lseek(p[0], 0, SEEK_CUR), ESPIPE);
    close(a);
    close(b);
    close(p[0]);
    close(p[1]);

    /* a directory: the second descriptor goes on where the first one stopped */
    a = open(base, O_RDONLY | O_DIRECTORY);
    NEED(a >= 0 && (b = dup(a)) >= 0);
    NEED(syscall(SYS_getdents64, a, buf, sizeof buf) > 0);
    NEED(syscall(SYS_getdents64, b, buf, sizeof buf) == 0);
    NEED(lseek(b, 0, SEEK_SET) == 0);
    NEED(syscall(SYS_getdents64, a, buf, sizeof buf) > 0);
    close(a);
    close(b);
    return NULL;
}

/* Pipes, sockets and terminals have no offset. */
static const char *no_offset(void) {
    char c, name[32];
    int p[2], sv[2], unlock = 0;
    unsigned n;
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY | O_NONBLOCK);
    NEED(pipe(p) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    NEED(master >= 0 && ioctl(master, TIOCSPTLCK, &unlock) == 0 && ioctl(master, TIOCGPTN, &n) == 0);
    snprintf(name, sizeof name, "/dev/pts/%u", n);
    int slave = open(name, O_RDWR | O_NOCTTY | O_NONBLOCK), inet = socket(AF_INET, SOCK_DGRAM, 0);
    NEED(slave >= 0 && inet >= 0);
    int fds[] = { p[0], sv[0], inet, master, slave };
    for (size_t i = 0; i < sizeof fds / sizeof *fds; i++) {
        FAILS(lseek(fds[i], 0, SEEK_CUR), ESPIPE);
        FAILS(lseek(fds[i], 5, SEEK_SET), ESPIPE);
        FAILS(pread(fds[i], &c, 1, 0), ESPIPE);
    }
    /* open, but not an input that sendfile can use */
    int out = digits(), null = open("/dev/null", O_RDONLY);
    NEED(out >= 0 && null >= 0);
    FAILS(sendfile(out, null, NULL, 1), EINVAL);
    FAILS(sendfile(out, sv[0], NULL, 1), EINVAL);
    FAILS(sendfile(out, 63, NULL, 1), EBADF);
    return NULL; /* main closes them all */
}

/* sendfile to a file: at the output's own offset; O_APPEND is not supported. */
static const char *sendfile_output(void) {
    int in = open(other, O_RDWR | O_CREAT | O_TRUNC, 0644), out = digits(), twin = dup(out);
    NEED(in >= 0 && out >= 0 && write(in, "abcdef", 6) == 6 && lseek(in, 0, SEEK_SET) == 0);
    NEED(lseek(out, 2, SEEK_SET) == 2 && sendfile(out, in, NULL, 3) == 3);
    NEED(pos(twin) == 5 && holds("01abc56789"));
    NEED(fcntl(twin, F_SETFL, O_APPEND) == 0);
    FAILS(sendfile(out, in, NULL, 3), EINVAL);
    NEED(pos(in) == 3 && pos(out) == 5);
    close(in);
    close(out);
    close(twin);
    return NULL;
}

/* ── Writers at the same time ───────────────────────────────────────────── */

enum { LINES = 10000, WIDTH = 8 };

static int write_lines(int fd, char who, int use_writev) {
    char line[WIDTH + 1];
    for (int i = 0; i < LINES; i++) {
        snprintf(line, sizeof line, "%c%06d\n", who, i);
        struct iovec io[2] = { { line, 3 }, { line + 3, WIDTH - 3 } };
        ssize_t n = use_writev ? writev(fd, io, 2) : write(fd, line, WIDTH);
        if (n != WIDTH) return 0;
    }
    return 1;
}

/* Every line of both writers is there once, whole, and in its writer's order. */
static const char *all_lines_present(void) {
    static char data[2 * LINES * WIDTH + 1];
    int next[2] = { 0, 0 }, fd = open(path, O_RDONLY);
    size_t have = 0;
    ssize_t n;
    while (have < sizeof data && (n = read(fd, data + have, sizeof data - have)) > 0) have += (size_t)n;
    close(fd);
    errno = 0;
    NEED(have == 2 * LINES * WIDTH);
    for (size_t i = 0; i < have; i += WIDTH) {
        char want[WIDTH + 1];
        int who = data[i] - 'a';
        NEED(who == 0 || who == 1);
        snprintf(want, sizeof want, "%c%06d\n", data[i], next[who]++);
        NEED(memcmp(data + i, want, WIDTH) == 0);
    }
    NEED(next[0] == LINES && next[1] == LINES);
    return NULL;
}

static const char *two_writers(int separate_opens, int use_writev) {
    int flags = O_WRONLY | (separate_opens ? O_APPEND : 0);
    int fd = open(path, flags | O_CREAT | O_TRUNC, 0644);
    pid_t p[2];
    NEED(fd >= 0);
    for (int i = 0; i < 2; i++)
        if ((p[i] = fork()) == 0) {
            if (separate_opens) fd = open(path, flags);
            _exit(!write_lines(fd, (char)('a' + i), use_writev));
        }
    int first = ended_ok(p[0]), second = ended_ok(p[1]);
    NEED(first && second);
    NEED(separate_opens || pos(fd) == 2 * LINES * WIDTH);
    close(fd);
    return all_lines_present();
}

static const char *inherited_writers(void) { return two_writers(0, 0); }
static const char *inherited_vector_writers(void) { return two_writers(0, 1); }
static const char *append_writers(void) { return two_writers(1, 0); }

/* A process that writes all the time does not keep another one waiting: each of
 * its small writes is over within a second.  Two processors show it best. */
static const char *writer_gets_its_turn(void) {
    enum { WRITES = 50 };
    volatile int *stop = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    static char slow[96];
    NEED(stop != MAP_FAILED);
    for (int shared = 0; shared < 2; shared++) {
        int flags = O_WRONLY | (shared ? 0 : O_APPEND), done = 0;
        int fd = open(path, flags | O_CREAT | O_TRUNC, 0644);
        double worst = 0;
        NEED(fd >= 0);
        *stop = 0;
        pid_t p = fork();
        if (p == 0) {
            if (!shared) fd = open(path, flags);
            int ok = 1;
            *stop = -1; /* it is running */
            while (ok && *stop != 1) ok = write(fd, "another\n", 8) == 8;
            _exit(!ok);
        }
        for (double end = seconds() + 10; p > 0 && *stop == 0 && seconds() < end; ) usleep(1000);
        int runs = *stop == -1;
        while (done < WRITES && worst < 1) {
            double began = seconds();
            if (write(fd, "B", 1) != 1) break;
            began = seconds() - began;
            if (began > worst) worst = began;
            done++;
            usleep(1000);
        }
        *stop = 1;
        int ended = ended_ok(p);
        close(fd);
        snprintf(slow, sizeof slow, "%s: write %d of %d took %d ms",
                 shared ? "one description" : "two O_APPEND opens", done, WRITES, (int)(worst * 1000));
        if (worst >= 1) return slow;
        NEED(runs && ended && done == WRITES);
    }
    munmap((void *)stop, 4096);
    return NULL;
}

/* ── Descriptors that change during a transfer ──────────────────────────── */

/* A program that opens its log again: one thread puts other opens at descriptor
 * 60 while others write there.  Each writev goes to one file as a whole, and
 * nobody waits for ever. */
static const char record[] = "abcdefghijklmnop";
enum { PARTS = sizeof record - 1 };
static int opens[3];
static volatile int over, bad_count;

static void *vector_writer(void *arg) {
    struct iovec io[PARTS];
    (void)arg;
    for (int i = 0; i < PARTS; i++) io[i] = (struct iovec){ (char *)record + i, 1 };
    while (!over) bad_count |= writev(60, io, PARTS) != PARTS;
    return NULL;
}

static void *plain_writer(void *arg) {
    (void)arg;
    for (int i = 0; !over; i++) bad_count |= write(opens[i % 2], record, PARTS) != PARTS;
    return NULL;
}

static int only_records(const char *name) {
    char buf[PARTS];
    ssize_t n;
    FILE *f = fopen(name, "r");
    if (!f) return 0;
    while ((n = (ssize_t)fread(buf, 1, PARTS, f)) == PARTS && memcmp(buf, record, PARTS) == 0) {}
    fclose(f);
    return n == 0;
}

static const char *replaced_while_writing(void) {
    pid_t p = fork();
    if (p == 0) {
        pthread_t t[2];
        for (int i = 0; i < 3; i++)
            opens[i] = open(i < 2 ? path : other, O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (dup2(opens[0], 60) != 60) _exit(1);
        pthread_create(&t[0], NULL, vector_writer, NULL);
        pthread_create(&t[1], NULL, plain_writer, NULL);
        for (double end = seconds() + 2; seconds() < end; )
            for (int i = 0; i < 3; i++) {
                if (dup2(opens[i], 60) != 60) _exit(2);
                sched_yield();
            }
        over = 1;
        pthread_join(t[0], NULL);
        pthread_join(t[1], NULL);
        _exit(bad_count);
    }
    NEED(ended_in_time(p, 30));
    NEED(only_records(path) && only_records(other));
    return NULL;
}

/* A write that is under way or waits for the offset when the last descriptor of
 * a file without a name is closed does not end up in the next file. */
static void *write_until_closed(void *arg) {
    static const char block[16384] = "x";
    (void)arg;
    while (write(61, block, sizeof block) > 0) lseek(61, 0, SEEK_SET);
    return NULL;
}

static const char *closed_while_writing(void) {
    for (int round = 0; round < 20; round++) {
        pthread_t t[2];
        int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0644);
        NEED(fd >= 0 && dup2(fd, 61) == 61 && close(fd) == 0 && unlink(path) == 0);
        for (int i = 0; i < 2; i++) NEED(pthread_create(&t[i], NULL, write_until_closed, NULL) == 0);
        usleep(20000 + round * 1000);
        NEED(close(61) == 0);
        NEED((fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0644)) >= 0 && write(fd, "mine", 4) == 4);
        for (int i = 0; i < 2; i++) pthread_join(t[i], NULL);
        NEED(close(fd) == 0 && holds("mine") && unlink(path) == 0);
    }
    return NULL;
}

/* The same for a child that is being made while its parent closes the file. */
static void *forker(void *arg) {
    char buf[10];
    pid_t p = fork();
    if (p == 0) {
        ssize_t n = pread(61, buf, 10, 0);
        _exit(!(n == -1 ? errno == EBADF : n == 10 && memcmp(buf, "0123456789", 10) == 0));
    }
    *(int *)arg = ended_ok(p);
    return NULL;
}

static const char *closed_while_forking(void) {
    for (int round = 0; round < 20; round++) {
        pthread_t t;
        int ok = 0, fd = digits();
        NEED(fd >= 0 && dup2(fd, 61) == 61 && close(fd) == 0);
        if (round % 2) unlink(path);
        NEED(pthread_create(&t, NULL, forker, &ok) == 0);
        usleep(round * 100);
        close(61);
        if (round % 2 == 0) unlink(path);
        NEED((fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0644)) >= 0 && write(fd, "mine", 4) == 4);
        pthread_join(t, NULL);
        NEED(ok && close(fd) == 0 && holds("mine"));
    }
    return NULL;
}

/* A log that is emptied while it is open for append never gets a hole. */
static void *append_lines(void *arg) {
    char line[64];
    memset(line, 'r', sizeof line);
    while (!over) bad_count |= write(*(int *)arg, line, sizeof line) != sizeof line;
    return NULL;
}

static const char *append_and_truncate(void) {
    pthread_t t;
    char c;
    int log = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644), fd = open(path, O_RDWR), holes = 0;
    NEED(log >= 0 && fd >= 0);
    over = bad_count = 0;
    NEED(pthread_create(&t, NULL, append_lines, &log) == 0);
    int i = 0;
    for (double end = seconds() + 2; seconds() < end; i++) {
        switch (i % 3) {
        case 0: bad_count |= ftruncate(fd, 0) != 0; break;
        case 1: bad_count |= truncate(path, 0) != 0; break;
        case 2: bad_count |= close(open(path, O_WRONLY | O_TRUNC)) != 0; break;
        }
        ssize_t n;
        while ((n = pread(fd, &c, 1, 0)) == 0) sched_yield();
        holes += n != 1 || c != 'r';
    }
    over = 1;
    pthread_join(t, NULL);
    over = 0;
    NEED(i > 0 && holes == 0 && bad_count == 0);
    return NULL;
}

/* ── Flags ──────────────────────────────────────────────────────────────── */

static const char *status_flags_are_shared(void) {
    int a = digits(), b = dup(a), p[2], sv[2], on = 1, off = 0;
    char c;
    NEED(a >= 0 && b >= 0);
    NEED(fcntl(a, F_SETFL, O_APPEND) == 0 && (fcntl(b, F_GETFL) & O_APPEND));
    NEED((fcntl(b, F_GETFL) & O_ACCMODE) == O_RDWR);
    NEED(write(b, "end", 3) == 3 && holds("0123456789end") && pos(a) == 13);
    NEED(IN_CHILD(ok_ = fcntl(b, F_SETFL, 0) == 0));
    NEED(!(fcntl(a, F_GETFL) & O_APPEND));
    NEED(lseek(a, 0, SEEK_SET) == 0 && write(a, "X", 1) == 1 && holds("X123456789end"));
    close(a);
    close(b);

    NEED(pipe(p) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    NEED((a = dup(p[0])) >= 0 && (b = dup(sv[0])) >= 0);
    NEED(IN_CHILD(ok_ = fcntl(p[0], F_SETFL, O_NONBLOCK) == 0 && fcntl(sv[0], F_SETFL, O_NONBLOCK) == 0));
    NEED((fcntl(a, F_GETFL) & O_NONBLOCK) && !(fcntl(p[1], F_GETFL) & O_NONBLOCK));
    FAILS(read(a, &c, 1), EAGAIN);
    FAILS(read(b, &c, 1), EAGAIN);

    /* ioctl(FIONBIO) sets the same flag */
    NEED(IN_CHILD(ok_ = ioctl(p[0], FIONBIO, &off) == 0));
    NEED(!(fcntl(a, F_GETFL) & O_NONBLOCK));
    NEED(ioctl(a, FIONBIO, &on) == 0 && (fcntl(p[0], F_GETFL) & O_NONBLOCK));
    close(a), close(b), close(p[0]), close(p[1]), close(sv[0]), close(sv[1]);
    return NULL;
}

static const char *close_on_exec_is_private(void) {
    int a = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0644), b = dup(a);
    char na[12], nb[12];
    NEED(a >= 0 && b >= 0);
    NEED(fcntl(a, F_GETFD) == FD_CLOEXEC && fcntl(b, F_GETFD) == 0);
    int c = dup2(a, 52), d = dup3(a, 53, O_CLOEXEC), e = fcntl(a, F_DUPFD_CLOEXEC, 0);
    NEED(fcntl(c, F_GETFD) == 0 && fcntl(d, F_GETFD) == FD_CLOEXEC && fcntl(e, F_GETFD) == FD_CLOEXEC);
    NEED(fcntl(b, F_SETFD, FD_CLOEXEC) == 0 && fcntl(b, F_SETFD, 0) == 0);
    NEED(fcntl(a, F_GETFD) == FD_CLOEXEC);
    /* in the new program a is closed and b is open */
    snprintf(na, sizeof na, "%d", a);
    snprintf(nb, sizeof nb, "%d", b);
    pid_t p = fork();
    if (p == 0) {
        execl(self, self, "--open-closed", nb, na, (char *)NULL);
        _exit(9);
    }
    NEED(ended_ok(p));
    NEED(fcntl(a, F_GETFD) == FD_CLOEXEC); /* the parent's is untouched */
    close(c), close(d), close(e);
    /* the receiver of a descriptor chooses, whatever the sender's flag is */
    int sv[2];
    NEED(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    NEED(pass_fd(sv[0], a) == 0 && (c = take_fd(sv[1])) >= 0 && fcntl(c, F_GETFD) == 0);
    NEED(pass_fd(sv[0], b) == 0 && (d = take_fd_flags(sv[1], MSG_CMSG_CLOEXEC)) >= 0);
    NEED(fcntl(d, F_GETFD) == FD_CLOEXEC);
    NEED(fcntl(a, F_GETFD) == FD_CLOEXEC && fcntl(b, F_GETFD) == 0);
    close(a), close(b), close(c), close(d), close(sv[0]), close(sv[1]);
    return NULL;
}

/* ── The last close ─────────────────────────────────────────────────────── */

/* Close one of two descriptors in each way there is; the other must still work. */
static const char *dropped_in_every_way(int fd, int (*works)(int)) {
    NEED(works(fd));
    int d = dup(fd);
    NEED(d >= 0 && close(d) == 0 && works(fd));
    d = dup(fd);
    NEED(dup2(0, d) == d && works(fd) && close(d) == 0);
    NEED(IN_CHILD(ok_ = close(fd) == 0) && works(fd));  /* close in a child */
    NEED(IN_CHILD(ok_ = 1) && works(fd));               /* exit of a child */
    pid_t p = fork();                                    /* close-on-exec */
    if (p == 0) {
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        execl(self, self, "--exit", (char *)NULL);
        _exit(9);
    }
    NEED(ended_ok(p) && works(fd));
    d = dup(fd);                                         /* the original goes first */
    NEED(close(fd) == 0 && works(d));
    NEED(dup2(d, fd) == fd && close(d) == 0 && works(fd));
    return NULL;
}

static int pipe_twin;
static int still_open(int fd) { /* the other end sees no end of file */
    char c;
    (void)fd;
    return read(pipe_twin, &c, 1) == -1 && errno == EAGAIN;
}

static const char *end_of_file_at_last_close(void) {
    char c;
    for (int kind = 0; kind < 2; kind++) {
        int p[2];
        NEED((kind == 0 ? pipe(p) : socketpair(AF_UNIX, SOCK_STREAM, 0, p)) == 0);
        pipe_twin = p[0];
        NEED(fcntl(p[0], F_SETFL, O_NONBLOCK) == 0);
        const char *bad = dropped_in_every_way(p[1], still_open);
        if (bad) return bad;
        NEED(close(p[1]) == 0 && read(p[0], &c, 1) == 0);
        close(p[0]);
    }
    return NULL;
}

static int timer_works(int fd) {
    struct itimerspec set = { .it_value.tv_sec = 1000 }, now;
    return timerfd_settime(fd, 0, &set, NULL) == 0 && timerfd_gettime(fd, &now) == 0
        && now.it_value.tv_sec > 900;
}

static int signalfd_works(int fd) {
    struct signalfd_siginfo si;
    raise(SIGUSR1);
    return read(fd, &si, sizeof si) == sizeof si && si.ssi_signo == SIGUSR1;
}

static int inet_works(int fd) {
    struct sockaddr_in me;
    socklen_t len = sizeof me;
    return getsockname(fd, (struct sockaddr *)&me, &len) == 0 && me.sin_port == htons(47123);
}

static int inotify_works(int fd) { /* no event yet, but still there */
    char event[512];
    return read(fd, event, sizeof event) == -1 && errno == EAGAIN;
}

static const char *objects_live_until_last_close(void) {
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    NEED(fd >= 0);
    const char *bad = dropped_in_every_way(fd, timer_works);
    if (bad) return bad;
    close(fd);

    sigset_t usr1;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    sigprocmask(SIG_BLOCK, &usr1, NULL);
    NEED((fd = signalfd(-1, &usr1, SFD_NONBLOCK)) >= 0);
    if ((bad = dropped_in_every_way(fd, signalfd_works))) return bad;
    close(fd);

    NEED((fd = inotify_init1(IN_NONBLOCK)) >= 0);
    if ((bad = dropped_in_every_way(fd, inotify_works))) return bad;
    close(fd);

    struct sockaddr_in any = { .sin_family = AF_INET, .sin_port = htons(47123) };
    for (int round = 0; round < 2; round++) { /* the port is free again after the last close */
        NEED((fd = socket(AF_INET, SOCK_DGRAM, 0)) >= 0);
        NEED(bind(fd, (struct sockaddr *)&any, sizeof any) == 0);
        if ((bad = dropped_in_every_way(fd, inet_works))) return bad;
        close(fd);
    }
    return NULL;
}

/* A connected socket, a timer, a signalfd and an inotify instance at once. */
static int all_four[4], far_end;

static int all_four_opened(void) {
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_port = htons(47124),
                              .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int on = 1, l = socket(AF_INET, SOCK_STREAM, 0);
    sigset_t usr1;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    sigprocmask(SIG_BLOCK, &usr1, NULL);
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    all_four[0] = socket(AF_INET, SOCK_STREAM, 0);
    if (bind(l, (struct sockaddr *)&at, sizeof at) || listen(l, 1)
        || connect(all_four[0], (struct sockaddr *)&at, sizeof at)) return 0;
    far_end = accept(l, NULL, NULL);
    close(l);
    all_four[1] = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    all_four[2] = signalfd(-1, &usr1, SFD_NONBLOCK);
    all_four[3] = inotify_init1(IN_NONBLOCK);
    return far_end >= 0 && all_four[1] >= 0 && all_four[2] >= 0 && all_four[3] >= 0;
}

static const char *all_four_work(void) {
    char c = 0;
    NEED(send(all_four[0], "a", 1, MSG_NOSIGNAL) == 1 && recv(far_end, &c, 1, 0) == 1 && c == 'a');
    NEED(send(far_end, "b", 1, MSG_NOSIGNAL) == 1 && recv(all_four[0], &c, 1, 0) == 1 && c == 'b');
    NEED(timer_works(all_four[1]));
    NEED(signalfd_works(all_four[2]));
    NEED(inotify_add_watch(all_four[3], base, IN_CREATE) > 0 && inotify_works(all_four[3]));
    return NULL;
}

static const char *childs_close_is_its_own(void) {
    const char *bad;
    char c;
    NEED(all_four_opened());
    if ((bad = all_four_work())) return bad;
    NEED(IN_CHILD(ok_ = 1; for (int i = 0; i < 4; i++) ok_ &= close(all_four[i]) == 0));
    if ((bad = all_four_work())) return bad;
    /* and the connection does end with the parent's */
    NEED(close(all_four[0]) == 0 && recv(far_end, &c, 1, 0) == 0);
    return NULL;
}

/* Several times more children than there is room for objects of a kind.  Each
 * inherits four and opens four more, and leaves some of them to its exit.  No
 * file takes part, so once is enough. */
static const char *children_use_up_nothing(void) {
    const char *bad;
    NEED(all_four_opened());
    for (int i = 0; i < 300; i++) {
        pid_t p = fork();
        if (p == 0) {
            sigset_t none;
            sigemptyset(&none);
            if (socket(AF_INET, SOCK_STREAM, 0) < 0) _exit(1);
            if (timerfd_create(CLOCK_MONOTONIC, 0) < 0) _exit(2);
            if (signalfd(-1, &none, 0) < 0) _exit(3);
            if (inotify_init1(0) < 0) _exit(4);
            for (int k = 0; k < i % 5; k++) close(all_four[k]);
            _exit(0);
        }
        NEED(ended_ok(p));
    }
    if ((bad = all_four_work())) return bad;
    return NULL;
}

/* The text of a /proc file is made when it is read, and a reader that takes it in
 * pieces gets one text.  Here it changes between the pieces: its first line is
 * the name of the thread. */
static const char *proc_text_goes_on(void) {
    char text[4096], fresh[64];
    for (int way = 0; way < 2; way++) {
        prctl(PR_SET_NAME, "before");
        int fd = open("/proc/thread-self/status", O_RDONLY), p[2];
        ssize_t n = read(fd, text, 8), more = 0;
        NEED(n == 8 && pipe(p) == 0);
        prctl(PR_SET_NAME, "a_longer_name");
        if (way == 0) {
            int d = dup(fd);
            NEED(d >= 0 && close(fd) == 0);
            fd = d;
        } else {                       /* a child takes the next piece */
            NEED(IN_CHILD(char piece[8]; ok_ = read(fd, piece, 8) == 8 && write(p[1], piece, 8) == 8));
            NEED(read(p[0], text + n, 8) == 8);
            n += 8;
        }
        while ((more = read(fd, text + n, sizeof text - 1 - (size_t)n)) > 0) n += more;
        text[n] = 0;
        NEED(more == 0 && strncmp(text, "Name:\tbefore\n", 13) == 0);
        char *second = text + 13;
        NEED(strchr("ABCDEFGHIJKLMNOPQRSTUVWXYZ", second[0]) && strchr(second, ':') < strchr(second, '\n'));
        NEED(pread(fd, fresh, 19, 0) == 19 && memcmp(fresh, "Name:\ta_longer_name", 19) == 0);
        close(fd); close(p[0]); close(p[1]);
    }
    return NULL;
}

/* More objects than the kernel has room for, each one given up differently. */
static const char *nothing_is_leaked(void) {
    for (int i = 0; i < 600; i++) {
        int t = i & 1 ? timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC) : inotify_init1(0), d;
        NEED(t >= 0);
        switch (i % 3) {
        case 0: NEED((d = dup(t)) >= 0 && close(t) == 0 && close(d) == 0); break;
        case 1: NEED(dup2(0, t) == t && close(t) == 0); break;
        case 2: NEED(close(t) == 0); break;
        }
    }
    for (int i = 0; i < 150; i++) { /* held at exit and at exec */
        pid_t p = fork();
        if (p == 0) {
            if (timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC) < 0) _exit(8);
            if (inotify_init1(IN_CLOEXEC) < 0) _exit(7);
            if (i % 5 == 0) execl(self, self, "--exit", (char *)NULL);
            _exit(0);
        }
        NEED(ended_ok(p));
    }
    return NULL;
}

/* ── Locks ──────────────────────────────────────────────────────────────── */

static const char *flock_belongs_to_the_description(void) {
    int a = digits(), b = dup(a), c = open(path, O_RDWR);
    NEED(a >= 0 && b >= 0 && c >= 0);
    NEED(flock(a, LOCK_EX | LOCK_NB) == 0);
    NEED(flock(b, LOCK_EX | LOCK_NB) == 0);         /* the same lock */
    FAILS(flock(c, LOCK_SH | LOCK_NB), EWOULDBLOCK); /* same process, another open */
    NEED(IN_CHILD(ok_ = flock(a, LOCK_EX | LOCK_NB) == 0));
    FAILS(flock(c, LOCK_EX | LOCK_NB), EWOULDBLOCK); /* the child's end kept it */
    close(a);
    FAILS(flock(c, LOCK_EX | LOCK_NB), EWOULDBLOCK);
    NEED(flock(b, LOCK_SH | LOCK_NB) == 0 && flock(c, LOCK_SH | LOCK_NB) == 0);
    FAILS(flock(b, LOCK_EX | LOCK_NB), EWOULDBLOCK);
    NEED(flock(c, LOCK_UN) == 0 && flock(b, LOCK_EX | LOCK_NB) == 0);
    NEED(close(b) == 0 && flock(c, LOCK_EX | LOCK_NB) == 0); /* last close */
    NEED(IN_CHILD(ok_ = flock(c, LOCK_UN) == 0));    /* undone through the child's */
    NEED((a = open(path, O_RDWR)) >= 0 && flock(a, LOCK_EX | LOCK_NB) == 0);
    close(a);
    /* held by a child that exits */
    NEED(IN_CHILD(int d_ = open(path, O_RDWR); ok_ = flock(d_, LOCK_EX | LOCK_NB) == 0));
    NEED(flock(c, LOCK_EX | LOCK_NB) == 0);
    close(c);
    return NULL;
}

static const char *record_locks_belong_to_the_process(void) {
    struct flock l = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    int a = digits(), b = open(path, O_RDWR);
    NEED(a >= 0 && b >= 0 && fcntl(a, F_SETLK, &l) == 0);
    NEED(fcntl(b, F_SETLK, &l) == 0);                /* same process: no conflict */
    NEED(IN_CHILD(ok_ = fcntl(a, F_SETLK, &l) == -1 && (errno == EAGAIN || errno == EACCES)));
    NEED(flock(b, LOCK_EX | LOCK_NB) == 0);          /* another kind of lock */
    NEED(close(b) == 0);                             /* any close drops the process's */
    NEED(IN_CHILD(ok_ = fcntl(a, F_SETLK, &l) == 0));
    close(a);
    return NULL;
}

/* ── As a shell uses them ───────────────────────────────────────────────── */

/* { first; second; } > out, with the shell writing before and after */
static const char *redirected_group(void) {
    int out = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    NEED(out >= 0 && write(out, "head\n", 5) == 5);
    for (int i = 0; i < 2; i++) {
        pid_t p = fork();
        if (p == 0) {
            dup2(out, 1);
            close(out);
            execl(self, self, "--say", i ? "second" : "first", (char *)NULL);
            _exit(9);
        }
        NEED(ended_ok(p));
    }
    NEED(write(out, "tail\n", 5) == 5);
    close(out);
    NEED(holds("head\nfirst\nsecond\ntail\n"));
    return NULL;
}

/* exec 3<file; while read x <&3; do (read y <&3); done */
static const char *reader_loop_with_child(void) {
    char seen[6] = "";
    int n = 0, a = digits(), in = fcntl(a, F_DUPFD, 10);
    NEED(a >= 0 && in >= 0 && close(a) == 0);
    for (char c; read(in, &c, 1) == 1 && n < 5; seen[n++] = c)
        NEED(IN_CHILD(char d_; ok_ = read(in, &d_, 1) == 1 && d_ == c + 1));
    errno = 0;
    NEED(n == 5 && memcmp(seen, "02468", 5) == 0);
    close(in);
    return NULL;
}

static const struct { const char *name; const char *(*run)(void); } checks[] = {
    { "dup, dup2, dup3, F_DUPFD share the offset", dup_shares_offset },
    { "a second open is independent", open_is_independent },
    { "fork, clone, exec, posix_spawn share the offset", fork_shares_offset },
    { "a passed descriptor shares", passed_descriptor_shares },
    { "every call uses the shared offset", every_call_uses_it },
    { "no offset in pipes, sockets, terminals", no_offset },
    { "sendfile to a file", sendfile_output },
    { "two processes write 10000 lines each", inherited_writers },
    { "the same with writev", inherited_vector_writers },
    { "two O_APPEND opens, 10000 lines each", append_writers },
    { "a busy writer does not keep others waiting", writer_gets_its_turn },
    { "a descriptor replaced during writev", replaced_while_writing },
    { "a file closed during a write", closed_while_writing },
    { "a file closed during a fork", closed_while_forking },
    { "append while the file is emptied", append_and_truncate },
    { "status flags are shared", status_flags_are_shared },
    { "close-on-exec is private", close_on_exec_is_private },
    { "end of file at the last close", end_of_file_at_last_close },
    { "timers, signals, inotify, sockets until the last close", objects_live_until_last_close },
    { "a child's close leaves the parent's objects", childs_close_is_its_own },
    { "300 children use up no object", children_use_up_nothing },
    { "nothing is leaked", nothing_is_leaked },
    { "a /proc file goes on through a dup and in a child", proc_text_goes_on },
    { "flock belongs to the description", flock_belongs_to_the_description },
    { "record locks belong to the process", record_locks_belong_to_the_process },
    { "two commands with one redirection", redirected_group },
    { "a reader loop that runs a child", reader_loop_with_child },
};

/* The programs that the checks above start. */
static int helper(int argc, char **argv) {
    char c;
    if (strcmp(argv[1], "--read-one") == 0) return !(read(0, &c, 1) == 1 && c == argv[2][0]);
    if (strcmp(argv[1], "--say") == 0) return dprintf(1, "%s\n", argv[2]) < 0;
    if (strcmp(argv[1], "--open-closed") == 0)
        return argc != 4 || fcntl(atoi(argv[2]), F_GETFD) != 0 || fcntl(atoi(argv[3]), F_GETFD) != -1;
    return 0; /* --exit */
}

int main(int argc, char **argv) {
    if (argc > 1 && argv[1][0] == '-') return helper(argc, argv);
    if (argc != 3) return 125;
    self = argv[0];
    for (int r = 0; r < 2; r++) {
        fs = r == 0 ? "ram" : "disk";
        snprintf(base, sizeof base, "%s/open_file_test", argv[r + 1]);
        snprintf(path, sizeof path, "%s/f", base);
        snprintf(other, sizeof other, "%s/other", base);
        mkdir(base, 0755);
        for (size_t i = 0; i < sizeof checks / sizeof *checks; i++) {
            /* no files in this one: once is enough */
            if (r > 0 && checks[i].run == children_use_up_nothing) continue;
            const char *bad = checks[i].run();
            char line[512];
            int n = snprintf(line, sizeof line, "[OFD] %s %s %s%s%s\n", bad ? "FAIL" : "PASS",
                             fs, checks[i].name, bad ? " : " : "", bad ? bad : "");
            write(1, line, (size_t)n);
            failures += bad != NULL;
            /* a failed check may leave descriptors behind; keep only the standard ones */
            for (int fd = 3; fd < 64; fd++) close(fd);
            unlink(path);
            unlink(other);
        }
        rmdir(base);
    }
    return failures;
}
