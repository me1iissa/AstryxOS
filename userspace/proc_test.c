/* proc_test.c — /proc as ps, top, shells and C libraries read it.
 *
 * Compiled by scripts/create-data-disk.sh (static musl) and run by the kernel
 * test runner ("/proc describes the running processes (userspace)") as
 *     /disk/bin/proc_test
 * It starts children whose state it knows and reads what /proc says of them.
 * It runs unchanged on any system with the documented /proc:
 *     /absolute/path/of/proc_test
 * Started as `... hold WORDS`, it is one of those children after an execve(2).
 *
 * One "[PROC] PASS|FAIL <check>" line per check; the exit status is the number
 * of failed checks.
 *
 * Specifications: proc(5) and the proc_* pages, getdents64(2), prctl(2)
 * PR_SET_NAME, execve(2), readlink(2) of the Linux man-pages.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char *self; /* the name it was started by */
static int failures;

static const char *why(const char *what) {
    static char buf[256];
    snprintf(buf, sizeof buf, "%s (errno %d)", what, errno);
    return buf;
}
/* Each check is a function that returns NULL, or what went wrong. */
#define NEED(cond) do { if (!(cond)) return why(#cond); } while (0)

/* ── Reading ─────────────────────────────────────────────────────────────── */

/* Read all of `path`, `step` bytes at a time, into buf (NUL-terminated).
 * Returns the length, or -1. */
static long slurp(const char *path, char *buf, size_t cap, size_t step) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t len = 0;
    ssize_t n;
    while ((n = read(fd, buf + len, len + step < cap ? step : cap - 1 - len)) > 0) len += (size_t)n;
    close(fd);
    buf[len] = 0;
    return n < 0 ? -1 : (long)len;
}

static char text[1 << 17], other[1 << 17];

static const char *pidpath(pid_t pid, const char *leaf) {
    static char ring[4][64];
    static int i;
    i = (i + 1) & 3;
    snprintf(ring[i], sizeof ring[i], "/proc/%d/%s", (int)pid, leaf);
    return ring[i];
}

/* The fields of a stat file: f[3] is field 3, as proc_pid_stat(5) numbers them. */
struct stat_line { char comm[64], state; long long f[53]; int count; };

static int read_stat(const char *path, struct stat_line *s) {
    char b[1024], *open_, *close_;
    memset(s, 0, sizeof *s);
    if (slurp(path, b, sizeof b, sizeof b) <= 0) return -1;
    if (!(open_ = strchr(b, '(')) || !(close_ = strrchr(b, ')'))) return -1;
    s->f[1] = atoll(b);
    snprintf(s->comm, sizeof s->comm, "%.*s", (int)(close_ - open_ - 1), open_ + 1);
    s->count = 2;
    for (char *t = strtok(close_ + 1, " \n"); t && s->count < 52; t = strtok(NULL, " \n")) {
        if (++s->count == 3) s->state = *t;
        else s->f[s->count] = (long long)strtoull(t, NULL, 10);
        if (*t == '-') s->f[s->count] = atoll(t);
    }
    return 0;
}

/* The value after "key" at the start of a line of `t`, or NULL. */
static const char *field(const char *t, const char *key) {
    for (size_t n = strlen(key); t; t = strchr(t, '\n'), t = t ? t + 1 : t)
        if (!strncmp(t, key, n)) return t + n + strspn(t + n, " \t");
    return NULL;
}
static long long number(const char *t, const char *key, int base) {
    const char *v = field(t, key);
    return v ? (long long)strtoull(v, NULL, base) : -1;
}

/* How often `name` is listed in `dir`; `type` gets its d_type. */
static int listed(const char *dir, const char *name, int *type) {
    DIR *d = opendir(dir);
    int n = 0;
    if (!d) return -1;
    for (struct dirent *e; (e = readdir(d));)
        if (!strcmp(e->d_name, name)) { n++; if (type) *type = e->d_type; }
    closedir(d);
    return n;
}
static int listed_id(const char *dir, long id) {
    char name[24];
    snprintf(name, sizeof name, "%ld", id);
    return listed(dir, name, NULL);
}

static const char *link_of(const char *path) {
    static char ring[4][512];
    static int i;
    i = (i + 1) & 3;
    ssize_t n = readlink(path, ring[i], sizeof ring[i] - 1);
    ring[i][n < 0 ? 0 : n] = 0;
    return ring[i];
}
static const char *fd_link(int fd) {
    char p[64];
    snprintf(p, sizeof p, "/proc/self/fd/%d", fd);
    return link_of(p);
}

/* ── Children ────────────────────────────────────────────────────────────── */

/* A child that has run `prepare` and now waits in read(2) until released. */
struct child { pid_t pid; int hold; };

static struct child start(void (*prepare)(void)) {
    int hold[2], ready[2];
    char c;
    struct child k = { -1, -1 };
    if (pipe2(hold, O_CLOEXEC) || pipe2(ready, O_CLOEXEC)) return k;
    if (!(k.pid = fork())) {
        close(hold[1]);
        if (prepare) prepare();
        close(ready[1]);
        while (read(hold[0], &c, 1) < 0 && errno == EINTR) { }
        _exit(0);
    }
    close(hold[0]);
    close(ready[1]);
    while (read(ready[0], &c, 1) < 0 && errno == EINTR) { }
    close(ready[0]);
    k.hold = hold[1];
    return k;
}
static int finish(struct child k) {
    int st;
    /* A byte, not the end of the pipe: later children have the other end too. */
    if (write(k.hold, "x", 1) != 1 && errno != EPIPE) return -1;
    close(k.hold);
    return waitpid(k.pid, &st, 0) == k.pid ? st : -1;
}
/* Wait up to 10 s for the state letter. */
static int in_state(pid_t pid, char want) {
    struct stat_line s;
    for (int i = 0; i < 1000; i++, usleep(10000))
        if (!read_stat(pidpath(pid, "stat"), &s) && s.state == want) return 1;
    return 0;
}

/* ── The checks ──────────────────────────────────────────────────────────── */

static const char *lists_processes(void) {
    int type = -1;
    char name[24];
    struct child k = start(NULL);
    NEED(k.pid > 0);
    snprintf(name, sizeof name, "%d", (int)k.pid);
    NEED(listed("/proc", name, &type) == 1 && type == DT_DIR);
    NEED(listed_id("/proc", getpid()) == 1);
    NEED(listed("/proc", ".", NULL) == 1 && listed("/proc", "..", NULL) == 1);
    NEED(listed("/proc", "self", &type) == 1 && type == DT_LNK);
    NEED(listed("/proc", "stat", &type) == 1 && type == DT_REG);
    NEED(listed("/proc", "loadavg", NULL) == 1);
    NEED(write(k.hold, "x", 1) == 1);
    NEED(in_state(k.pid, 'Z')); /* until it is waited for */
    NEED(listed_id("/proc", k.pid) == 1);
    NEED(slurp(pidpath(k.pid, "cmdline"), text, sizeof text, 4096) == 0);
    finish(k);
    NEED(listed_id("/proc", k.pid) == 0);
    NEED(open(pidpath(k.pid, "stat"), O_RDONLY) == -1 && errno == ENOENT);
    return NULL;
}

/* Children come and go while the directory is read in small pieces. */
static const char *listing_is_stable(void) {
    struct child stay[2], go[12];
    int seen[2] = { 0, 0 }, step = 0;
    char buf[512];
    stay[0] = start(NULL);
    for (int i = 0; i < 12; i++) go[i] = start(NULL);
    stay[1] = start(NULL);
    int fd = open("/proc", O_RDONLY | O_DIRECTORY);
    long n;
    NEED(fd >= 0);
    while ((n = syscall(SYS_getdents64, fd, buf, 80)) > 0) {
        for (long at = 0; at < n;) {
            struct dirent *e = (void *)(buf + at);
            for (int i = 0; i < 2; i++) seen[i] += atoi(e->d_name) == stay[i].pid;
            at += e->d_reclen;
        }
        if (step < 12) finish(go[step++]);
    }
    NEED(n == 0);
    close(fd);
    while (step < 12) finish(go[step++]);
    finish(stay[0]);
    finish(stay[1]);
    NEED(seen[0] == 1 && seen[1] == 1);
    return NULL;
}

static const char *self_links(void) {
    char want[64];
    struct stat_line s;
    struct stat st;
    snprintf(want, sizeof want, "%d", (int)getpid());
    NEED(!strcmp(link_of("/proc/self"), want));
    NEED(lstat("/proc/self", &st) == 0 && S_ISLNK(st.st_mode));
    snprintf(want, sizeof want, "%d/task/%ld", (int)getpid(), syscall(SYS_gettid));
    NEED(!strcmp(link_of("/proc/thread-self"), want));
    NEED(!read_stat("/proc/thread-self/stat", &s) && s.f[1] == syscall(SYS_gettid));
    /* "self" is whoever opens it; an open file stays the file of its process. */
    int fd = open("/proc/self/stat", O_RDONLY), st_;
    pid_t me = getpid(), pid = fork();
    if (!pid) {
        char b[32] = "";
        int bad = read_stat("/proc/self/stat", &s) || s.f[1] != getpid() || s.f[4] != me;
        if (read(fd, b, sizeof b - 1) <= 0 || atoi(b) != me) bad |= 2;
        _exit(bad);
    }
    NEED(waitpid(pid, &st_, 0) == pid && st_ == 0);
    close(fd);
    return NULL;
}

#define BLOCK (4 << 20)
static void own_group_and_memory(void) {
    char *p = mmap(NULL, BLOCK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) memset(p, 1, BLOCK);
    setpgid(0, 0);
}

static const char *stat_fields(void) {
    struct stat_line me, s;
    double up;
    struct child k = start(own_group_and_memory);
    NEED(in_state(k.pid, 'S'));
    NEED(!read_stat("/proc/self/stat", &me) && !read_stat(pidpath(k.pid, "stat"), &s));
    NEED(s.count == 52 && s.f[1] == k.pid);
    NEED(!strcmp(s.comm, "proc_test") && !strcmp(me.comm, "proc_test") && me.state == 'R');
    NEED(s.f[4] == getpid() && s.f[5] == k.pid && s.f[6] == me.f[6] && me.f[5] == getpgrp());
    NEED(s.f[20] == 1);
    NEED(slurp("/proc/uptime", text, sizeof text, 4096) > 0 && (up = atof(text)) > 0);
    NEED(s.f[22] >= me.f[22] && s.f[22] <= (long long)(up * 100) + 1);
    NEED(s.f[23] >= BLOCK && s.f[23] % 4096 == 0 && s.f[24] * 4096 >= BLOCK * 3 / 4);
    NEED(s.f[38] == SIGCHLD);
    finish(k);
    return NULL;
}

static void burn(void) {
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    do clock_gettime(CLOCK_MONOTONIC, &b);
    while ((b.tv_sec - a.tv_sec) * 10 + (b.tv_nsec - a.tv_nsec) / 100000000 < 10);
}

static const char *cpu_time(void) {
    struct stat_line busy, idle;
    struct child i = start(NULL), b = start(burn);
    NEED(!read_stat(pidpath(b.pid, "stat"), &busy) && !read_stat(pidpath(i.pid, "stat"), &idle));
    /* One second of work.  Another guest or program may take part of it. */
    NEED(busy.f[14] + busy.f[15] >= 20 && busy.f[14] + busy.f[15] <= 130);
    NEED(idle.f[14] + idle.f[15] <= 10);
    finish(b);
    finish(i);
    return NULL;
}

static void on_signal(int sig) { (void)sig; }
static void signals_and_name(void) {
    sigset_t set;
    signal(SIGUSR1, on_signal);
    signal(SIGHUP, SIG_IGN);
    sigemptyset(&set);
    sigaddset(&set, SIGUSR2);
    sigprocmask(SIG_BLOCK, &set, NULL);
    raise(SIGUSR2);
    prctl(PR_SET_NAME, "a name) longer than it may be");
}

static const char *status_fields(void) {
    struct stat_line s;
    char pages[128];
    long long size, rss, mine = 1LL << (SIGHUP - 1) | 1LL << (SIGUSR1 - 1) | 1LL << (SIGUSR2 - 1);
    struct child k = start(signals_and_name);
    NEED(in_state(k.pid, 'S'));
    NEED(!read_stat(pidpath(k.pid, "stat"), &s) && !strcmp(s.comm, "a name) longer "));
    NEED(slurp(pidpath(k.pid, "status"), text, sizeof text, 4096) > 0);
    NEED(!strncmp(text, "Name:\ta name) longer \n", 22));
    NEED(field(text, "State:") && *field(text, "State:") == 'S');
    NEED(number(text, "Tgid:", 10) == k.pid && number(text, "Pid:", 10) == k.pid);
    NEED(number(text, "PPid:", 10) == getpid() && number(text, "Threads:", 10) == 1);
    NEED(number(text, "Uid:", 10) == getuid() && number(text, "Gid:", 10) == getgid());
    NEED(number(text, "SigPnd:", 16) == 1LL << (SIGUSR2 - 1));
    NEED(number(text, "SigBlk:", 16) == 1LL << (SIGUSR2 - 1));
    NEED((number(text, "SigIgn:", 16) & mine) == 1LL << (SIGHUP - 1));
    NEED((number(text, "SigCgt:", 16) & mine) == 1LL << (SIGUSR1 - 1));
    NEED(number(text, "VmSize:", 10) * 1024 == s.f[23]);
    rss = number(text, "VmRSS:", 10);
    NEED(rss > 0);
    NEED(slurp(pidpath(k.pid, "statm"), pages, sizeof pages, 128) > 0);
    NEED(sscanf(pages, "%lld %lld", &size, &rss) == 2 && size * 4096 == s.f[23] && rss > 0);
    NEED(slurp(pidpath(k.pid, "comm"), text, sizeof text, 64) == 16);
    NEED(!strcmp(text, "a name) longer \n"));
    finish(k);
    return NULL;
}

/* A name is bytes, and only status, which is read line by line, escapes any. */
static const char *odd_names(void) {
    static const struct { const char *set, *raw, *in_status; } names[] = {
        { "x\nUid:\t77\\", "x\nUid:\t77\\", "x\\nUid:\t77\\\\" },
        { "\xff\xfe" "ab", "\xff\xfe" "ab", "\xff\xfe" "ab" },
        /* 15 bytes at most, though that cuts a character of two in half */
        { "fourteen bytes\xc3\xa9", "fourteen bytes\xc3", "fourteen bytes\xc3" },
    };
    char want[64], got[16];
    for (int i = 0; i < 3; i++) {
        NEED(!prctl(PR_SET_NAME, names[i].set));
        NEED(!prctl(PR_GET_NAME, got) && !strcmp(got, names[i].raw));
        int n = snprintf(want, sizeof want, "%s\n", names[i].raw);
        NEED(slurp("/proc/self/comm", text, sizeof text, 64) == n && !strcmp(text, want));
        n = snprintf(want, sizeof want, "%d (%s) R ", (int)getpid(), names[i].raw);
        NEED(slurp("/proc/self/stat", text, sizeof text, 4096) > n && !strncmp(text, want, (size_t)n));
        n = snprintf(want, sizeof want, "Name:\t%s\nUmask:", names[i].in_status);
        NEED(slurp("/proc/self/status", text, sizeof text, 4096) > n && !strncmp(text, want, (size_t)n));
        NEED(number(text, "Uid:", 10) == getuid());
    }
    return NULL;
}

/* A program started by execve(2) with known arguments and environment. */
static const char *program_image(void) {
    static const char args[] = "odd name\0hold\0\0two words", env[] = "A=1\0B=x y";
    int hold[2], ready[2], st;
    char c;
    struct stat_line s;
    NEED(slurp("/proc/self/cmdline", text, sizeof text, 4096) == (long)strlen(self) + 1);
    NEED(!strcmp(text, self));
    NEED(!pipe(hold) && !pipe(ready));
    pid_t pid = fork();
    if (!pid) {
        /* Until execve(2) the child runs the program of its parent. */
        if (slurp("/proc/self/cmdline", text, sizeof text, 4096) <= 0 || strcmp(text, self)) _exit(9);
        dup2(hold[0], 0);
        dup2(ready[1], 1);
        for (int fd = 3; fd < 32; fd++) close(fd);
        char *av[] = { "odd name", "hold", "", "two words", NULL }, *ev[] = { "A=1", "B=x y", NULL };
        execve(self, av, ev);
        _exit(8);
    }
    close(hold[0]);
    close(ready[1]);
    NEED(read(ready[0], &c, 1) == 1);
    NEED(slurp(pidpath(pid, "cmdline"), text, sizeof text, 4096) == sizeof args);
    NEED(!memcmp(text, args, sizeof args));
    NEED(slurp(pidpath(pid, "environ"), text, sizeof text, 4096) == sizeof env);
    NEED(!memcmp(text, env, sizeof env));
    NEED(slurp(pidpath(pid, "comm"), text, sizeof text, 64) > 0 && !strcmp(text, "proc_test\n"));
    NEED(!read_stat(pidpath(pid, "stat"), &s) && !strcmp(s.comm, "proc_test"));
    NEED(!strcmp(link_of(pidpath(pid, "exe")), self));
    NEED(slurp(pidpath(pid, "auxv"), text, sizeof text, 4096) >= 32);
    close(hold[1]);
    close(ready[0]);
    NEED(waitpid(pid, &st, 0) == pid && st == 0);
    return NULL;
}

static const char *links_and_descriptors(void) {
    int p[2], sv[2], type = -1, n = 0;
    sigset_t set;
    char name[24], want[64];
    struct stat st;
    sigemptyset(&set);
    NEED(!chdir("/tmp") && !strcmp(link_of("/proc/self/cwd"), "/tmp"));
    NEED(!strcmp(link_of("/proc/self/root"), "/") && !strcmp(link_of("/proc/self/exe"), self));
    NEED(!lstat("/proc/self/exe", &st) && S_ISLNK(st.st_mode));
    int file = open("proc_test.tmp", O_RDWR | O_CREAT, 0600), ev = eventfd(0, 0);
    int ep = epoll_create1(0), tm = timerfd_create(CLOCK_MONOTONIC, 0), sig = signalfd(-1, &set, 0);
    NEED(file >= 0 && ev >= 0 && ep >= 0 && tm >= 0 && sig >= 0);
    NEED(!pipe(p) && !socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
    NEED(!strcmp(fd_link(file), "/tmp/proc_test.tmp"));
    NEED(!strncmp(fd_link(p[0]), "pipe:[", 6) && !strcmp(fd_link(p[0]), fd_link(p[1])));
    NEED(!strncmp(fd_link(sv[0]), "socket:[", 8) && strcmp(fd_link(sv[0]), fd_link(sv[1])));
    /* Sockets of every kind, and no two with the same number. */
    int socks[] = { sv[0], sv[1], socket(AF_INET, SOCK_STREAM, 0), socket(AF_INET, SOCK_DGRAM, 0) };
    for (int i = 0; i < 4; i++) {
        unsigned long long id;
        char end = 0;
        NEED(socks[i] >= 0 && sscanf(fd_link(socks[i]), "socket:[%llu%c", &id, &end) == 2 && end == ']');
        for (int j = 0; j < i; j++) NEED(strcmp(fd_link(socks[i]), fd_link(socks[j])));
    }
    close(socks[2]);
    close(socks[3]);
    NEED(!strcmp(fd_link(ev), "anon_inode:[eventfd]"));
    NEED(!strcmp(fd_link(ep), "anon_inode:[eventpoll]"));
    NEED(!strcmp(fd_link(tm), "anon_inode:[timerfd]"));
    NEED(!strcmp(fd_link(sig), "anon_inode:[signalfd]"));
    NEED(dup2(ev, 40) == 40 && !strcmp(fd_link(40), fd_link(ev)));
    snprintf(name, sizeof name, "%d", 40); /* not a number that opendir may reuse */
    NEED(listed("/proc/self/fd", name, &type) == 1 && type == DT_LNK);
    /* Another process sees the same. */
    snprintf(want, sizeof want, "/proc/%d/fd/%d", (int)getpid(), file);
    pid_t pid = fork();
    if (!pid) { close(file); _exit(strcmp(link_of(want), "/tmp/proc_test.tmp") != 0); }
    NEED(waitpid(pid, &n, 0) == pid && n == 0);
    close(40);
    NEED(listed("/proc/self/fd", name, NULL) == 0);
    NEED(!*fd_link(40) && errno == ENOENT);
    int all[] = { file, ev, ep, tm, sig, p[0], p[1], sv[0], sv[1] };
    for (int i = 0; i < 9; i++) close(all[i]);
    unlink("proc_test.tmp");
    return NULL;
}

static pthread_barrier_t barrier;
static long tids[2];
static void *thread_main(void *i) {
    char name[] = "worker 0";
    name[7] += (char)(long)i;
    tids[(long)i] = syscall(SYS_gettid);
    prctl(PR_SET_NAME, name);
    pthread_barrier_wait(&barrier);
    pthread_barrier_wait(&barrier);
    return NULL;
}

static const char *threads(void) {
    pthread_t t[2];
    struct stat_line s;
    char name[16], path[64];
    pthread_barrier_init(&barrier, NULL, 3);
    for (long i = 0; i < 2; i++) NEED(!pthread_create(&t[i], NULL, thread_main, (void *)i));
    pthread_barrier_wait(&barrier);
    NEED(!read_stat("/proc/self/stat", &s) && s.f[20] == 3 && !strcmp(s.comm, "proc_test"));
    NEED(!prctl(PR_GET_NAME, name) && !strcmp(name, "proc_test"));
    NEED(slurp("/proc/self/status", text, sizeof text, 4096) > 0 && number(text, "Threads:", 10) == 3);
    NEED(listed_id("/proc/self/task", syscall(SYS_gettid)) == 1);
    for (int i = 0; i < 2; i++) {
        NEED(listed_id("/proc/self/task", tids[i]) == 1);
        NEED(listed_id("/proc", tids[i]) == 0); /* a thread is not a process */
        snprintf(path, sizeof path, "/proc/self/task/%ld/stat", tids[i]);
        NEED(!read_stat(path, &s) && s.f[1] == tids[i] && s.f[4] == getppid());
        snprintf(name, sizeof name, "worker %d", i);
        NEED(!strcmp(s.comm, name));
        snprintf(path, sizeof path, "/proc/self/task/%ld/status", tids[i]);
        NEED(slurp(path, text, sizeof text, 4096) > 0);
        NEED(number(text, "Tgid:", 10) == getpid() && number(text, "Pid:", 10) == tids[i]);
    }
    /* The ID of the process names its first thread. */
    snprintf(path, sizeof path, "/proc/self/task/%d/stat", (int)getpid());
    NEED(!read_stat(path, &s) && s.f[1] == syscall(SYS_gettid) && !strcmp(s.comm, "proc_test"));
    int fd = open("/proc/self/comm", O_WRONLY | O_TRUNC);
    NEED(fd >= 0 && write(fd, "renamed", 7) == 7 && !close(fd));
    NEED(!prctl(PR_GET_NAME, name) && !strcmp(name, "renamed"));
    prctl(PR_SET_NAME, "proc_test");
    pthread_barrier_wait(&barrier);
    for (int i = 0; i < 2; i++) pthread_join(t[i], NULL);
    for (int i = 0; i < 1000 && listed_id("/proc/self/task", tids[0]); i++) usleep(10000);
    for (int i = 0; i < 1000 && listed_id("/proc/self/task", tids[1]); i++) usleep(10000);
    NEED(listed_id("/proc/self/task", tids[0]) == 0 && listed_id("/proc/self/task", tids[1]) == 0);
    NEED(open("/proc/self/task/1000000000/stat", O_RDONLY) == -1 && errno == ENOENT);
    return NULL;
}

static int count_lines(const char *t, const char *prefix, int digit) {
    int n = 0;
    for (; t && *t; t = strchr(t, '\n'), t = t ? t + 1 : t)
        n += !strncmp(t, prefix, strlen(prefix))
            && (!digit || (t[strlen(prefix)] >= '0' && t[strlen(prefix)] <= '9'));
    return n;
}

static const char *system_stat(void) {
    long long processes, ctxt, idle, user, sum = 0, total[10] = { 0 };
    int running, threads_, last;
    double up, idle_up;
    struct timespec now;
    NEED(slurp("/proc/stat", text, sizeof text, 4096) > 0);
    processes = number(text, "processes ", 10);
    ctxt = number(text, "ctxt ", 10);
    NEED(processes > 0 && ctxt > 0 && number(text, "intr ", 10) > 0);
    NEED(number(text, "procs_running ", 10) >= 1 && number(text, "procs_blocked ", 10) >= 0);
    int cpus = count_lines(text, "cpu", 1);
    NEED(cpus >= 1 && count_lines(text, "cpu ", 0) == 1);
    NEED(slurp("/proc/uptime", other, sizeof other, 4096) > 0);
    NEED(sscanf(other, "%lf %lf", &up, &idle_up) == 2 && idle_up >= 0 && idle_up <= up * cpus + 1);
    clock_gettime(CLOCK_BOOTTIME, &now);
    NEED(up <= (double)now.tv_sec + 2 && up >= (double)now.tv_sec - 2);
    NEED(llabs(number(text, "btime ", 10) - (time(NULL) - now.tv_sec)) <= 2);
    NEED(sscanf(text, "cpu %lld %lld %lld %lld", &user, &total[1], &total[2], &idle) == 4);
    for (const char *t = text; (t = strstr(t, "\ncpu")); t++) {
        long long u;
        NEED(sscanf(t, "\ncpu%*d %lld", &u) == 1);
        sum += u;
    }
    NEED(llabs(sum - user) <= cpus);
    struct child k = start(burn);
    NEED(slurp("/proc/loadavg", other, sizeof other, 4096) > 0);
    NEED(sscanf(other, "%*f %*f %*f %d/%d %d", &running, &threads_, &last) == 3);
    NEED(running >= 1 && threads_ >= running && last >= k.pid);
    NEED(slurp("/proc/stat", text, sizeof text, 4096) > 0);
    NEED(number(text, "processes ", 10) > processes && number(text, "ctxt ", 10) > ctxt);
    NEED(sscanf(text, "cpu %lld", &sum) == 1 && sum >= user + 20);
    /* A second in which everything here sleeps. */
    sscanf(text, "cpu %*d %*d %*d %lld", &idle);
    sleep(1);
    NEED(slurp("/proc/stat", text, sizeof text, 4096) > 0);
    NEED(sscanf(text, "cpu %*d %*d %*d %lld", &sum) == 1 && sum > idle);
    finish(k);
    NEED(slurp("/proc/cpuinfo", text, sizeof text, 4096) > 0);
    NEED(count_lines(text, "processor", 0) == cpus && count_lines(text, "flags", 0) == cpus);
    return NULL;
}

static const char *memory_and_mounts(void) {
    static const char *keys[] = { "MemTotal:", "MemFree:", "MemAvailable:", "Buffers:", "Cached:",
                                  "SwapTotal:", "SwapFree:" };
    char point[256], type[64], line[600];
    int n = 0;
    NEED(slurp("/proc/meminfo", text, sizeof text, 4096) > 0);
    for (int i = 0; i < 7; i++) NEED(number(text, keys[i], 10) >= 0);
    NEED(number(text, "MemFree:", 10) <= number(text, "MemTotal:", 10));
    NEED(number(text, "Cached:", 10) > 0); /* this program came from a disk */
    NEED(slurp("/proc/version", text, sizeof text, 4096) > 0 && !strncmp(text, "Linux version ", 14));
    NEED(slurp("/proc/mounts", text, sizeof text, 4096) > 0);
    NEED(slurp("/proc/self/mounts", other, sizeof other, 4096) > 0 && !strcmp(text, other));
    NEED(slurp("/proc/self/mountinfo", other, sizeof other, 4096) > 0);
    static char kinds[1 << 14];
    NEED(slurp("/proc/filesystems", kinds, sizeof kinds, 4096) > 0);
    for (const char *t = text; *t; t = strchr(t, '\n') + 1, n++) {
        NEED(sscanf(t, "%*s %255s %63s", point, type) == 2);
        snprintf(line, sizeof line, " / %s ", point);
        NEED(strstr(other, line) || strstr(other, point));
        strcat(type, "\n");
        /* nsfs: kept by the kernel for itself, not for mount(2) */
        if (!strstr(kinds, type) && strcmp(type, "nsfs\n")) return why(type);
    }
    NEED(n > 1 && count_lines(other, "", 0) == n);
    return NULL;
}

/* cat, head and a reader that takes one byte at a time see the same. */
static const char *reads_agree(void) {
    static const char *files[] = { "stat", "status", "statm", "cmdline", "environ", "comm", "maps",
                                   "mounts", "mountinfo", "auxv" };
    struct stat st;
    char part[8];
    struct child k = start(NULL);
    NEED(in_state(k.pid, 'S'));
    for (int i = 0; i < 10; i++) {
        const char *p = pidpath(k.pid, files[i]);
        long n = slurp(p, text, sizeof text, 65536);
        if (n <= 0) return why(files[i]);
        if (slurp(p, other, sizeof other, 1) != n || memcmp(text, other, (size_t)n)) return why(files[i]);
        if (slurp(p, other, sizeof other, 7) != n || memcmp(text, other, (size_t)n)) return why(files[i]);
        if (stat(p, &st) || st.st_size != 0 || !S_ISREG(st.st_mode)) return why(files[i]);
        int fd = open(p, O_RDONLY);
        if (pread(fd, part, 4, 2) != (n < 6 ? n - 2 : 4) || memcmp(part, text + 2, n < 6 ? (size_t)n - 2 : 4))
            return why(files[i]);
        if (read(fd, part, 2) != 2 || memcmp(part, text, 2) || pread(fd, part, 4, n) != 0)
            return why(files[i]);
        close(fd);
    }
    finish(k);
    /* A file that changes all the time is one snapshot for each reader. */
    for (int i = 0; i < 20; i++) {
        NEED(slurp("/proc/uptime", other, sizeof other, 1) > 0);
        NEED(strspn(other, "0123456789.") == strcspn(other, " ") && other[strlen(other) - 1] == '\n');
        NEED(strchr(other, '.')[3] == ' ');
    }
    NEED(!stat("/proc/meminfo", &st) && st.st_size == 0);
    return NULL;
}

/* The text a reader goes on in is that of its own open file.  The name is a text
 * that changes when it is told to. */
static const char *open_files_are_apart(void) {
    char a[16] = "", b[16] = "";
    prctl(PR_SET_NAME, "aaaaaaaa");
    int one = open("/proc/self/comm", O_RDONLY);
    NEED(one >= 0 && read(one, a, 3) == 3);
    prctl(PR_SET_NAME, "bbbbbbbb");
    int two = open("/proc/self/comm", O_RDONLY);
    NEED(two >= 0 && read(two, b, sizeof b - 1) == 9 && !strcmp(b, "bbbbbbbb\n"));
    NEED(read(one, a + 3, sizeof a - 4) == 6 && !strcmp(a, "aaaaaaaa\n"));
    /* A new open file, also one with the number of an old, has no old text. */
    close(two);
    prctl(PR_SET_NAME, "cccccccc");
    memset(b, 0, sizeof b);
    NEED(open("/proc/self/comm", O_RDONLY) == two);
    NEED(pread(two, b, sizeof b - 1, 1) == 8 && !strcmp(b, "ccccccc\n"));
    close(one);
    close(two);
    return NULL;
}

static const char *process_ends_while_read(void) {
    static const char *files[] = { "stat", "status", "maps", "cmdline", "statm" };
    int fd[5][2];
    char b[16];
    struct child k = start(NULL);
    for (int i = 0; i < 5; i++) {
        fd[i][0] = open(pidpath(k.pid, files[i]), O_RDONLY);
        fd[i][1] = open(pidpath(k.pid, files[i]), O_RDONLY);
        NEED(fd[i][0] >= 0 && fd[i][1] >= 0 && read(fd[i][1], b, 3) == 3);
    }
    int dir = open(pidpath(k.pid, "fd"), O_RDONLY | O_DIRECTORY);
    finish(k);
    for (int i = 0; i < 5; i++) {
        ssize_t n = read(fd[i][0], b, sizeof b);
        if (n > 0 || (n < 0 && errno != ESRCH)) return why(files[i]);
        n = read(fd[i][1], b, sizeof b);
        if (n < 0 && errno != ESRCH) return why(files[i]);
        close(fd[i][0]);
        close(fd[i][1]);
    }
    NEED(syscall(SYS_getdents64, dir, b, sizeof b) <= 0);
    close(dir);
    /* A bad buffer is reported, and the file is still there afterwards. */
    int f = open("/proc/self/stat", O_RDONLY);
    NEED(read(f, (void *)16, 100) == -1 && errno == EFAULT);
    NEED(read(f, b, 4) == 4 && atoi(b) > 0);
    close(f);
    return NULL;
}

int main(int argc, char **argv) {
    static const struct { const char *name; const char *(*run)(void); } checks[] = {
        { "one entry per live process", lists_processes },
        { "listing while processes come and go", listing_is_stable },
        { "self and thread-self", self_links },
        { "stat", stat_fields },
        { "cpu time", cpu_time },
        { "status, statm, comm and the signal sets", status_fields },
        { "names that are not plain text", odd_names },
        { "cmdline, environ, comm and exe of a program", program_image },
        { "cwd, root, exe and fd links", links_and_descriptors },
        { "task: one entry per thread", threads },
        { "stat, uptime, loadavg and cpuinfo of the system", system_stat },
        { "meminfo, version, filesystems and the mount files", memory_and_mounts },
        { "every way of reading gives the same bytes", reads_agree },
        { "each open file has its own text", open_files_are_apart },
        { "a process that ends while it is read", process_ends_while_read },
    };
    char c = 'r';
    if (argc > 1 && !strcmp(argv[1], "hold")) {
        if (write(1, &c, 1) != 1) return 1;
        return read(0, &c, 1) != 0;
    }
    self = argv[0];
    signal(SIGPIPE, SIG_IGN); /* to a child that is dead already */
    for (size_t i = 0; i < sizeof checks / sizeof *checks; i++) {
        errno = 0;
        const char *bad = checks[i].run();
        prctl(PR_SET_NAME, "proc_test"); /* which some of them change */
        char line[400];
        int n = snprintf(line, sizeof line, "[PROC] %s %s%s%s\n", bad ? "FAIL" : "PASS",
                         checks[i].name, bad ? " : " : "", bad ? bad : "");
        if (write(1, line, (size_t)n) != n) return 99;
        failures += bad != NULL;
        while (bad && waitpid(-1, NULL, WNOHANG) > 0) { }
    }
    return failures;
}
