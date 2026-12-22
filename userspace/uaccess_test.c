/* uaccess_test.c — system calls given bad user pointers must return EFAULT.
 *
 * Compiled by scripts/create-data-disk.sh (static, musl) and run by the kernel
 * test runner (Test 18g, "bad user pointers").
 *
 * One table row per (system call, pointer argument).  Every row is tried with
 *   good      a writable page already in use
 *   cow       a page shared with the parent since fork (results only): the
 *             kernel's own store takes the copy-on-write fault, and must not
 *             show in the parent
 *   fresh     a writable page nobody has touched: the kernel's own access takes
 *             the first fault
 *             (cow and fresh hang if a lock the fault needs is held)
 *   null      a null pointer; the rows where it means "not wanted" say so
 *   unmapped  an address with no mapping
 *   protnone  a PROT_NONE page
 *   readonly  a read-only private page (results only); its content must survive
 *   straddle  an object that starts on a good page and ends on an unmapped one
 *   kernel    the first address of the kernel half
 *   noncanon  an address that is not canonical
 * The first three must work and return sane values; they run last.  The others
 * must fail with EFAULT (POSIX.1-2017 XSH 2.3; the ERRORS section of each call's
 * man page), leave the process alive, and leave no side effect where the row has
 * a `state` function to look for one.
 *
 * To add a call, add a row; nothing else needs to change.  An object may have at
 * most 2 pages, and an input at most OBJ_MAX bytes; bad_row() checks this before
 * the first call is made.
 *
 * Containment.  The calls are made by a forked child, which is replaced after
 * any failure: a process the kernel kills, or a system call that blocks for ever,
 * costs one FAIL line and the run goes on.  (One child serves many cases to
 * keep the number of process IDs small: some kernel tests that run later need
 * theirs to be below 256.)  Two kernel defects are not contained:
 *   - an unprotected kernel-mode access to a bad user address stops the machine;
 *   - a user access that faults while the kernel holds its process-table lock
 *     hangs the machine.  The test runner needs that lock too, so neither
 *     PROBE_SECONDS nor the runner's own limit ends the test; only the time
 *     limit on the whole guest does.
 * Hence:
 *   - the row's name is printed, and the test runner given time to log it,
 *     before the row starts, so the last "row" line in the log names the call;
 *   - the kernel-half and non-canonical addresses are tried only if every other
 *     bad address of the row gave EFAULT: a call with no range check would
 *     write to kernel memory there, silently.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/times.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGE 4096u
#define REGION (4 * PAGE)
#define FILL 0xA5
#define PROBE_SECONDS 10
#define OBJ_MAX 256u                    /* largest input structure */

enum { OUT, IN };                       /* result the kernel writes / input it reads */
/* The bad addresses, then the good ones, from GOOD on. */
enum { NULLPTR, UNMAPPED, PROTNONE, READONLY, STRADDLE, KERNEL, NONCANON, GOOD, COW, FRESH, NCASES };
static const char *const case_name[NCASES] = {
    "null", "unmapped", "protnone", "readonly", "straddle", "kernel", "noncanon",
    "good", "cow", "fresh",
};

struct row {
    const char *call, *arg;
    int dir;
    unsigned size;                      /* bytes the call transfers */
    long (*fn)(void *p);                /* issue the raw system call */
    int (*sane)(long ret, const void *p);  /* OUT: is a good result believable? */
    void (*fill)(void *p);              /* IN: build a valid object; one that
                                           would change `state`, if there is one */
    long (*state)(void);                /* must not change when the call fails */
    int may_be_short;                   /* a byte stream: straddle may return a
                                           count, but only of bytes delivered */
    int null_ok;                        /* NULL means "not wanted": it succeeds */
};

/* ---- system calls ---------------------------------------------------- */

static uint64_t robust[3] = { 0 };      /* an empty robust list, set up in main */
static uint64_t other[8];               /* a good place for the arguments not under test */
#define CALL(name, ...) static long name(void *p) { return syscall(__VA_ARGS__); }

/* capget(2): { version, pid }, version 3. */
static struct { uint32_t version; int pid; } cap_hdr = { 0x20080522, 0 };

CALL(c_name, SYS_prctl, PR_GET_NAME, p, 0, 0, 0)
static long c_pdeath(void *p) {
    syscall(SYS_prctl, PR_SET_PDEATHSIG, SIGUSR1, 0, 0, 0);
    return syscall(SYS_prctl, PR_GET_PDEATHSIG, p, 0, 0, 0);
}
CALL(c_reaper, SYS_prctl, PR_GET_CHILD_SUBREAPER, p, 0, 0, 0)
CALL(c_affinity, SYS_sched_getaffinity, 0, 128, p)
static long c_rl_head(void *p) {
    syscall(SYS_set_robust_list, robust, sizeof robust);
    return syscall(SYS_get_robust_list, 0, p, &other[1]);
}
static long c_rl_len(void *p) {
    syscall(SYS_set_robust_list, robust, sizeof robust);
    return syscall(SYS_get_robust_list, 0, &other[1], p);
}
CALL(c_cpu, SYS_getcpu, p, &other[1], NULL)
CALL(c_node, SYS_getcpu, &other[1], p, NULL)
CALL(c_capget, SYS_capget, &cap_hdr, p)
CALL(c_capset, SYS_capset, &cap_hdr, p)
CALL(c_setrlimit, SYS_setrlimit, RLIMIT_NOFILE, p)
CALL(c_prlimit_new, SYS_prlimit64, 0, RLIMIT_NOFILE, p, &other[0])
static void f_rlimit(void *p);
static long c_prlimit_old(void *p) {    /* also sets, to see a half-done call */
    struct rlimit new;
    f_rlimit(&new);
    return syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, &new, p);
}
CALL(c_getrlimit, SYS_getrlimit, RLIMIT_NOFILE, p)
CALL(c_getrusage, SYS_getrusage, RUSAGE_SELF, p)
CALL(c_sysinfo, SYS_sysinfo, p)
CALL(c_times, SYS_times, p)
CALL(c_ruid, SYS_getresuid, p, &other[0], &other[1])
CALL(c_euid, SYS_getresuid, &other[0], p, &other[1])
CALL(c_suid, SYS_getresuid, &other[0], &other[1], p)
CALL(c_rgid, SYS_getresgid, p, &other[0], &other[1])
CALL(c_egid, SYS_getresgid, &other[0], p, &other[1])
CALL(c_sgid, SYS_getresgid, &other[0], &other[1], p)
CALL(c_time, SYS_time, p)
CALL(c_nanosleep, SYS_nanosleep, p, NULL)
CALL(c_clock_nanosleep, SYS_clock_nanosleep, CLOCK_MONOTONIC, 0, p, NULL)
CALL(c_clock_gettime, SYS_clock_gettime, CLOCK_REALTIME, p)
CALL(c_gettimeofday, SYS_gettimeofday, p, NULL)
CALL(c_setitimer_new, SYS_setitimer, ITIMER_REAL, p, &other[0])
static long c_setitimer_old(void *p) {
    struct itimerval new = { { 0, 0 }, { 1000, 0 } };
    return syscall(SYS_setitimer, ITIMER_REAL, &new, p);
}
CALL(c_getitimer, SYS_getitimer, ITIMER_REAL, p)
CALL(c_pipe, SYS_pipe, p)
CALL(c_pipe2, SYS_pipe2, p, O_CLOEXEC)
CALL(c_uname, SYS_uname, p)
CALL(c_random, SYS_getrandom, p, 16, 0)
CALL(c_random_long, SYS_getrandom, p, 2 * PAGE, 0)

/* ---- valid inputs ---------------------------------------------------- */

static long st_caps(void);
static void f_caps(void *p) {
    uint32_t v[3] = { (uint32_t)(st_caps() >> 32) ^ 0x100, 0xff, 0 };
    memcpy(p, v, sizeof v);
}
static void f_rlimit(void *p) {
    struct rlimit r;
    getrlimit(RLIMIT_NOFILE, &r);
    r.rlim_cur -= 1;
    memcpy(p, &r, sizeof r);
}
static void f_nap(void *p)    { struct timespec t = { 0, 1000000 }; memcpy(p, &t, sizeof t); }
static void f_timer(void *p)  { struct itimerval t = { { 0, 0 }, { 1000, 0 } }; memcpy(p, &t, sizeof t); }

/* ---- believable results ---------------------------------------------- */

#define SANE(name, expr) static int name(long ret, const void *p) \
    { (void)p; const uint32_t *w = p; const uint64_t *q = p; (void)w; (void)q; return expr; }

SANE(s_zero, ret == 0)
SANE(s_name, ret == 0 && w[0] != 0xA5A5A5A5u && memchr(p, 0, 16))
SANE(s_usr1, ret == 0 && w[0] == SIGUSR1)
SANE(s_u32_zero, ret == 0 && w[0] == 0)
SANE(s_affinity, ret > 0 && ret <= 128 && (w[0] & 1) && w[0] != 0xA5A5A5A5u)
SANE(s_rl_head, ret == 0 && q[0] == (uint64_t)(uintptr_t)robust)
SANE(s_rl_len, ret == 0 && q[0] == 24)
SANE(s_small, ret == 0 && w[0] < 1024)
SANE(s_caps, ret == 0 && w[0] != 0xA5A5A5A5u && w[3] != 0xA5A5A5A5u)
SANE(s_rlimit, ret == 0 && q[0] != 0 && q[0] <= q[1] && q[0] != 0xA5A5A5A5A5A5A5A5u)
SANE(s_rusage, ret == 0 && q[1] < 1000000 && q[3] < 1000000 && q[17] >> 48 == 0)
static int s_sysinfo(long ret, const void *p) {
    const struct sysinfo *s = p;
    return ret == 0 && s->totalram > 0 && s->freeram <= s->totalram && s->mem_unit >= 1
        && s->mem_unit <= PAGE;
}
SANE(s_times, ret != -1 && q[0] >> 40 == 0 && q[3] >> 40 == 0)
SANE(s_uid, ret == 0 && w[0] == getuid())
SANE(s_gid, ret == 0 && w[0] == getgid())
SANE(s_time, ret > 1000000000 && q[0] == (uint64_t)ret)
SANE(s_timespec, ret == 0 && q[0] > 1000000000 && q[0] >> 40 == 0 && q[1] < 1000000000)
SANE(s_timeval, ret == 0 && q[0] > 1000000000 && q[0] >> 40 == 0 && q[1] < 1000000)
SANE(s_itimer, ret == 0 && !q[0] && !q[1] && !q[2] && !q[3])
SANE(s_uname, ret == 0 && w[0] != 0xA5A5A5A5u && !strcmp((const char *)p + 4 * 65, "x86_64"))
SANE(s_random, ret == 16 && (q[0] != 0xA5A5A5A5A5A5A5A5u || q[1] != 0xA5A5A5A5A5A5A5A5u))
SANE(s_random_long, ret == 2 * PAGE && q[1023] != 0xA5A5A5A5A5A5A5A5u && q[1023] != q[0])
static int s_pipe(long ret, const void *p) {
    int fd[2], ok;
    char c = 0;
    if (ret != 0) return 0;
    memcpy(fd, p, sizeof fd);
    ok = fd[0] != fd[1] && write(fd[1], "x", 1) == 1 && read(fd[0], &c, 1) == 1 && c == 'x';
    close(fd[0]);
    close(fd[1]);
    return ok;
}

/* ---- side effects a failed call must not leave ------------------------ */

static long st_fds(void) {
    uint64_t open = 0;
    for (int fd = 0; fd < 64; fd++)
        if (fcntl(fd, F_GETFD) != -1) open |= 1ULL << fd;
    return (long)open;
}
static long st_caps(void) {
    uint32_t d[6] = { 0 };
    syscall(SYS_capget, &cap_hdr, d);
    return (long)((uint64_t)d[0] << 32 | d[1]);
}
static long st_nofile(void) {
    struct rlimit r = { 0, 0 };
    syscall(SYS_getrlimit, RLIMIT_NOFILE, &r);
    return (long)r.rlim_cur;
}
static long st_timer(void) {
    struct itimerval t = { { 0, 0 }, { 0, 0 } };
    syscall(SYS_getitimer, ITIMER_REAL, &t);
    return t.it_value.tv_sec != 0 || t.it_value.tv_usec != 0;
}

/* ---- the table -------------------------------------------------------- */

static const struct row rows[] = {
    { "prctl(PR_GET_NAME)", "arg2", OUT, 16, c_name, s_name },
    { "prctl(PR_GET_PDEATHSIG)", "arg2", OUT, 4, c_pdeath, s_usr1 },
    { "prctl(PR_GET_CHILD_SUBREAPER)", "arg2", OUT, 4, c_reaper, s_u32_zero },
    { "sched_getaffinity", "mask", OUT, 128, c_affinity, s_affinity },
    /* null_ok for get_robust_list records what the kernel does, a known deviation:
     * the ERRORS of get_robust_list(2) give NULL no special meaning. */
    { "get_robust_list", "head_ptr", OUT, 8, c_rl_head, s_rl_head, .null_ok = 1 },
    { "get_robust_list", "len_ptr", OUT, 8, c_rl_len, s_rl_len, .null_ok = 1 },
    { "getcpu", "cpu", OUT, 4, c_cpu, s_small, .null_ok = 1 },
    { "getcpu", "node", OUT, 4, c_node, s_small, .null_ok = 1 },
    { "capget", "datap", OUT, 24, c_capget, s_caps, .null_ok = 1 },
    /* Version 3 has a second 12-byte structure, which the kernel does not read. */
    { "capset", "datap", IN, 12, c_capset, s_zero, f_caps, st_caps },
    { "setrlimit", "rlim", IN, 16, c_setrlimit, s_zero, f_rlimit, st_nofile },
    { "prlimit64", "new_limit", IN, 16, c_prlimit_new, s_zero, f_rlimit, st_nofile, .null_ok = 1 },
    { "prlimit64", "old_limit", OUT, 16, c_prlimit_old, s_rlimit, NULL, st_nofile, .null_ok = 1 },
    { "getrlimit", "rlim", OUT, 16, c_getrlimit, s_rlimit },
    { "getrusage", "usage", OUT, 144, c_getrusage, s_rusage },
    { "sysinfo", "info", OUT, 112, c_sysinfo, s_sysinfo },
    { "times", "buf", OUT, 32, c_times, s_times, .null_ok = 1 },
    { "getresuid", "ruid", OUT, 4, c_ruid, s_uid },
    { "getresuid", "euid", OUT, 4, c_euid, s_uid },
    { "getresuid", "suid", OUT, 4, c_suid, s_uid },
    { "getresgid", "rgid", OUT, 4, c_rgid, s_gid },
    { "getresgid", "egid", OUT, 4, c_egid, s_gid },
    { "getresgid", "sgid", OUT, 4, c_sgid, s_gid },
    { "time", "tloc", OUT, 8, c_time, s_time, .null_ok = 1 },
    { "nanosleep", "req", IN, 16, c_nanosleep, s_zero, f_nap },
    { "clock_nanosleep", "request", IN, 16, c_clock_nanosleep, s_zero, f_nap },
    { "clock_gettime", "tp", OUT, 16, c_clock_gettime, s_timespec },
    { "gettimeofday", "tv", OUT, 16, c_gettimeofday, s_timeval, .null_ok = 1 },
    { "setitimer", "new_value", IN, 32, c_setitimer_new, s_zero, f_timer, st_timer },
    { "setitimer", "old_value", OUT, 32, c_setitimer_old, s_itimer, NULL, st_timer, .null_ok = 1 },
    { "getitimer", "curr_value", OUT, 32, c_getitimer, s_itimer },
    { "pipe", "pipefd", OUT, 8, c_pipe, s_pipe, NULL, st_fds },
    { "pipe2", "pipefd", OUT, 8, c_pipe2, s_pipe, NULL, st_fds },
    { "uname", "buf", OUT, 325, c_uname, s_uname },
    { "getrandom(16)", "buf", OUT, 16, c_random, s_random },
    { "getrandom(8192)", "buf", OUT, 2 * PAGE, c_random_long, s_random_long, NULL, NULL, 1 },
};
#define NROWS ((int)(sizeof rows / sizeof rows[0]))

/* ---- the probe -------------------------------------------------------- */

static unsigned char *good, *unmapped, *protnone, *readonly, *edge, *shared;
static int failures;

static unsigned char *map(size_t len, int prot) {
    void *p = mmap(NULL, len, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}
static unsigned char *region(int prot) { return map(REGION, prot); }

/* The `cow` case: SLOT bytes for each row, which the parent fills before the
 * first fork.  The child must not touch a slot before the system call does: its
 * own store would take the fault that the kernel is meant to take. */
#define SLOT (2 * PAGE)
static unsigned char *slot(int row) { return shared + (size_t)row * SLOT; }

static int all_fill(const unsigned char *p, size_t len) {
    while (len > 0 && p[len - 1] == FILL) len--;
    return len == 0;
}

/* Does the row break a limit of this program?  A larger object would start below
 * the region that `straddle` prepares, or overrun its buffer. */
static int bad_row(const struct row *r) {
    return r->size < 2 || r->size > SLOT || !r->sane
        || (r->dir == IN && (!r->fill || r->size > OBJ_MAX));
}

/* The unmapped addresses lie inside regions that stay mapped or reserved on
 * both sides, so that the page `fresh` maps later cannot land on them. */
static int make_regions(void) {
    good = region(PROT_READ | PROT_WRITE);
    protnone = region(PROT_NONE);
    readonly = region(PROT_READ | PROT_WRITE);
    unmapped = region(PROT_NONE);
    edge = region(PROT_READ | PROT_WRITE);
    shared = map(NROWS * SLOT, PROT_READ | PROT_WRITE);
    if (!good || !unmapped || !protnone || !readonly || !edge || !shared) return -1;
    memset(good, FILL, REGION);
    memset(readonly, FILL, REGION);
    memset(edge, FILL, REGION);
    memset(shared, FILL, NROWS * SLOT);
    /* Holes of 2 pages; a new REGION of 4 does not fit. */
    return mprotect(readonly, REGION, PROT_READ)
         | munmap(unmapped + PAGE, 2 * PAGE) | munmap(edge + PAGE, 2 * PAGE);
}

/* Bytes of the object that lie on the good page in the straddle case. */
static unsigned straddle_head(const struct row *r) {
    return r->size > 8 ? (r->size / 2) & ~3u : r->size / 2;
}

static void *address(const struct row *r, int c) {
    switch (c) {
    case NULLPTR:  return NULL;
    case UNMAPPED: return unmapped + PAGE;
    case PROTNONE: return protnone;
    case READONLY: return readonly;
    case STRADDLE: return edge + PAGE - straddle_head(r);
    case KERNEL:   return (void *)0xffff800000000000ul;
    case NONCANON: return (void *)0x0000900000000000ul;
    case GOOD:     return memset(good, FILL, REGION);
    case COW:      return slot((int)(r - rows));    /* untouched, see slot() */
    default:       return region(PROT_READ | PROT_WRITE);
    }
}

struct order { int row, c; };
struct outcome { long ret; int err, sane, intact, side_effect; };

static struct outcome probe(const struct row *r, int c) {
    static const struct itimerval off;
    struct outcome o = { 0 };
    void *p = address(r, c);
    long before = 0;

    syscall(SYS_setitimer, ITIMER_REAL, &off, NULL);
    if (r->fill && (c == GOOD || c == STRADDLE)) {
        unsigned char obj[OBJ_MAX];
        r->fill(obj);
        memcpy(p, obj, c == GOOD ? r->size : straddle_head(r));
    }
    if (r->state) before = r->state();
    errno = 0;
    o.ret = r->fn(p);
    o.err = o.ret == -1 ? errno : 0;
    if (c < GOOD) {
        o.sane = 1;
        o.side_effect = r->state && r->state() != before && !(c == NULLPTR && r->null_ok);
    } else {
        o.sane = r->sane(o.ret, p);
    }
    o.intact = all_fill(readonly, REGION);
    if (c == FRESH) munmap(p, REGION);
    return o;
}

/* ---- the child that makes the calls ----------------------------------- */

static pid_t worker = -1;
static int to_worker, from_worker;

static int start_worker(void) {
    int ask[2], tell[2];
    if (pipe(ask) != 0 || pipe(tell) != 0) return -1;
    worker = fork();
    if (worker == 0) {
        struct order q;
        close(ask[1]);
        close(tell[0]);
        while (read(ask[0], &q, sizeof q) == (ssize_t)sizeof q) {
            struct outcome o = probe(&rows[q.row], q.c);
            if (write(tell[1], &o, sizeof o) != (ssize_t)sizeof o) break;
        }
        _exit(0);
    }
    close(ask[0]);
    close(tell[1]);
    to_worker = ask[1];
    from_worker = tell[0];
    return worker < 0 ? -1 : 0;
}

/* End the child and return its wait status, or -1 if it would not die. */
static int stop_worker(void) {
    const struct timespec tick = { 0, 10000000 };
    int status = -1;
    close(to_worker);
    for (int i = 0; i < 200 && waitpid(worker, &status, WNOHANG) != worker; i++) {
        if (i == 10) kill(worker, SIGKILL);
        nanosleep(&tick, NULL);
        status = -1;
    }
    close(from_worker);
    worker = -1;
    return status;
}

/* Run one case; returns whether it passed. */
static int run_case(int row, int c) {
    const struct row *r = &rows[row];
    const struct order q = { row, c };
    char what[200], line[320];
    struct outcome o;
    int ok = 0;

    if (worker < 0 && start_worker() != 0) {
        snprintf(what, sizeof what, "no child, errno %d", errno);
    } else {
        struct pollfd pfd = { from_worker, POLLIN, 0 };
        ssize_t n = write(to_worker, &q, sizeof q);
        int ready = poll(&pfd, 1, PROBE_SECONDS * 1000);
        if (ready > 0) n = read(from_worker, &o, sizeof o);
        if (ready <= 0) {
            snprintf(what, sizeof what, "the call did not return within %d s", PROBE_SECONDS);
        } else if (n != (ssize_t)sizeof o) {
            int status = stop_worker();
            snprintf(what, sizeof what, "process killed by signal %d (status %#x)",
                     WIFSIGNALED(status) ? WTERMSIG(status) : 0, status);
        } else {
            int leaked = c == COW && !all_fill(slot(row), SLOT);
            snprintf(what, sizeof what, "ret=%ld errno=%d%s%s%s%s", o.ret, o.err,
                     o.sane ? "" : " implausible result",
                     o.intact ? "" : " READ-ONLY PAGE WRITTEN",
                     o.side_effect ? " side effect left behind" : "",
                     leaked ? " STORED IN THE PARENT'S PAGE" : "");
            if (c >= GOOD)
                ok = o.sane && !leaked;
            else if (c == NULLPTR && r->null_ok)
                ok = o.ret != -1;
            else if (c == STRADDLE && r->may_be_short && o.ret > 0)
                ok = o.ret <= (long)straddle_head(r);
            else
                ok = o.ret == -1 && o.err == EFAULT && !o.side_effect;
            ok = ok && o.intact;
        }
    }
    snprintf(line, sizeof line, "[UACCESS] %s %s %s %s %s\n",
             ok ? "PASS" : "FAIL", r->call, r->arg, case_name[c], what);
    write(1, line, strlen(line));
    if (!ok) {
        failures++;
        if (worker > 0) stop_worker();
    }
    return ok;
}

int main(void) {
    const struct timespec pause = { 0, 20000000 };
    char line[160];
    int n;

    signal(SIGPIPE, SIG_IGN);           /* a dead child is reported, not fatal */
    robust[0] = (uint64_t)(uintptr_t)robust;
    for (int i = 0; i < NROWS; i++) {
        if (!bad_row(&rows[i])) continue;
        n = snprintf(line, sizeof line, "[UACCESS] FAIL set-up %s %s breaks a limit of the table\n",
                     rows[i].call, rows[i].arg);
        write(1, line, (size_t)n);
        return 1;
    }
    if (make_regions() != 0) {
        n = snprintf(line, sizeof line, "[UACCESS] FAIL set-up errno %d\n", errno);
        write(1, line, (size_t)n);
        return 1;
    }
    for (int i = 0; i < NROWS; i++) {
        const struct row *r = &rows[i];
        int clean = 1;

        n = snprintf(line, sizeof line, "[UACCESS] row %d/%d %s %s\n", i + 1, NROWS, r->call, r->arg);
        write(1, line, (size_t)n);
        nanosleep(&pause, NULL);        /* let the runner log it; see Containment */

        for (int c = 0; c < NCASES; c++) {
            if ((c == READONLY || c == COW) && r->dir == IN) continue;
            if ((c == KERNEL || c == NONCANON) && !clean) {
                n = snprintf(line, sizeof line, "[UACCESS] FAIL %s %s %s not tried: "
                             "an earlier case failed\n", r->call, r->arg, case_name[c]);
                write(1, line, (size_t)n);
                failures++;
                continue;
            }
            clean &= run_case(i, c);
        }
        /* The fresh page made an all-zero input; later rows start without it. */
        if (r->dir == IN && r->state && worker > 0) stop_worker();
    }
    if (worker > 0) stop_worker();
    n = snprintf(line, sizeof line, "[UACCESS] done rows=%d failures=%d\n", NROWS, failures);
    write(1, line, (size_t)n);
    return failures != 0;
}
