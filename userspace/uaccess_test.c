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
 * a `state` or `seen` function to look for one.
 *
 * The files that some rows need are made in DIR and removed at the end.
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
#include <sys/shm.h>
#include <sys/stat.h>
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
    long (*seen)(void);                 /* the same, asked by the parent, which sees
                                           what the caller itself cannot */
    int may_be_short;                   /* a byte stream or whole records: straddle
                                           may return a count, but only of bytes
                                           delivered */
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

/* ---- files, directories, locks and mappings --------------------------- */

#define DIR "/tmp/uaccess.d"
#define DATA "hello"                    /* contents of the file "held" */
#define SHM_KEY 0x75616363
#define SHM_SIZE (2 * PAGE + 100)       /* not whole pages: IPC_STAT must not round it */
#define LISTING 2048u                   /* room for any of the directory listings */
#define MAPPED (96 * PAGE)              /* what mincore is asked about */
#define NENTRIES 8
static int dir_fd = -1, proc_fd = -1, held_fd = -1, free_fd = -1, shm_id = -1;
static unsigned char *shared, *target;

struct how { uint64_t flags, mode, resolve; };  /* struct open_how, openat2(2) */

/* EINVAL, whatever `p` is, for what is no segment (shmctl(2)) and for a buffer
 * size of 0 (readlink(2)); then the call under test. */
static int invalid(long ret) { return ret == -1 && errno == EINVAL; }
static long c_shmctl(void *p) {
    if (!invalid(syscall(SYS_shmctl, -1, IPC_STAT, p))) return -2;
    return syscall(SYS_shmctl, shm_id, IPC_STAT, p);
}
static long c_readlink(void *p) {
    if (!invalid(syscall(SYS_readlink, "/proc/self/cwd", p, 0))) return -2;
    return syscall(SYS_readlink, "/proc/self/cwd", p, 64);
}
static long c_readlinkat(void *p) {
    if (!invalid(syscall(SYS_readlinkat, AT_FDCWD, "/proc/self/cwd", p, 0))) return -2;
    return syscall(SYS_readlinkat, AT_FDCWD, "/proc/self/cwd", p, 8);
}
CALL(c_statx, SYS_statx, AT_FDCWD, DIR "/held", 0, 0x7ff, p)
CALL(c_stat, SYS_stat, DIR "/held", p)
CALL(c_lstat, SYS_lstat, DIR "/held", p)
CALL(c_fstat, SYS_fstat, held_fd, p)
CALL(c_fstat_tty, SYS_fstat, 0, p)
CALL(c_newfstatat, SYS_newfstatat, AT_FDCWD, DIR "/held", p, 0)
CALL(c_newfstatat_dir, SYS_newfstatat, dir_fd, "held", p, 0)
CALL(c_statfs, SYS_statfs, DIR, p)
CALL(c_fstatfs, SYS_fstatfs, held_fd, p)
CALL(c_mincore, SYS_mincore, shared, MAPPED, p)
CALL(c_getcwd, SYS_getcwd, p, PAGE)
CALL(c_getlk_held, SYS_fcntl, held_fd, F_GETLK, p)
CALL(c_getlk_free, SYS_fcntl, free_fd, F_GETLK, p)
CALL(c_setlk, SYS_fcntl, free_fd, F_SETLK, p)
CALL(c_setlkw, SYS_fcntl, free_fd, F_SETLKW, p)

/* Open DIR as `p` says: 0 if that worked and O_CLOEXEC was honoured. */
static long open_as(const void *p, size_t size) {
    int fd = (int)syscall(SYS_openat2, AT_FDCWD, DIR, p, size), cloexec;
    if (fd < 0) return fd;
    cloexec = fcntl(fd, F_GETFD) & FD_CLOEXEC;
    close(fd);
    return !cloexec == !(((const struct how *)p)->flags & O_CLOEXEC) ? 0 : -2;
}
static long c_openat2(void *p) { return open_as(p, sizeof(struct how)); }
/* A longer structure is accepted if what the kernel does not know is zero.
 * Then the size rules of openat2(2): EINVAL below the first version, E2BIG for a
 * tail that is not zero. */
static long c_openat2_long(void *p) {
    unsigned char big[sizeof(struct how) + 200] = { 0 };
    long r = open_as(p, sizeof(struct how) + 8);
    if (r != 0) return r;
    if (open_as(big, sizeof big) != 0) return -3;
    big[sizeof big - 1] = 1;
    if (open_as(big, sizeof big) != -1 || errno != E2BIG) return -4;
    if (open_as(big, sizeof(struct how) - 1) != -1 || errno != EINVAL) return -5;
    return 0;
}

/* List a directory with the first buffer at `p`.  Returns what that first call
 * returned, or -2 if the calls after it do not deliver exactly the rest: an
 * entry was lost, repeated or torn.  A buffer too small for the next record is
 * EINVAL (getdents64(2)): the result 0 would mean the end of the directory. */
static long list(long nr, int fd, void *p) {
    static unsigned char whole[LISTING], rest[LISTING];
    long first, r, n = 0;
    lseek(fd, 0, SEEK_SET);
    first = syscall(nr, fd, p, LISTING);
    if (first == -1) return first;
    lseek(fd, 0, SEEK_SET);
    if (!invalid(syscall(nr, fd, rest, 0)) || !invalid(syscall(nr, fd, rest, 8))) return -3;
    first = syscall(nr, fd, p, LISTING);
    while ((r = syscall(nr, fd, rest + n, sizeof rest - (size_t)n)) > 0) n += r;
    lseek(fd, 0, SEEK_SET);
    r = syscall(nr, fd, whole, sizeof whole);
    lseek(fd, 0, SEEK_SET);
    return first + n == r && !memcmp(whole, p, (size_t)first)
        && !memcmp(whole + first, rest, (size_t)n) ? first : -2;
}
static long c_getdents64(void *p) { return list(SYS_getdents64, dir_fd, p); }
static long c_getdents64_proc(void *p) { return list(SYS_getdents64, proc_fd, p); }
static long c_getdents(void *p) { return list(SYS_getdents, dir_fd, p); }

/* Grow the two pages at `p` to four.  Pages three and four are in use, so the
 * mapping has to move: to a place the kernel picks, or to `target`. */
static int filled;                      /* `p` holds what f_move or f_range built */
/* Did the failed call leave one of the pages it had mapped at `target`? */
static int target_in_use(void) {
    for (unsigned i = 0; i < 4; i++)
        if (syscall(SYS_getrandom, target + i * PAGE, 1, 0) == 1) return 1;
    return 0;
}
/* mremap(2): EINVAL if the new range overlaps the old one, from below or from
 * above, but not if the two only touch (then EFAULT, as `target` is PROT_NONE). */
static int overlap_refused(void) {
    const int flags = MREMAP_MAYMOVE | MREMAP_FIXED;
    return invalid(syscall(SYS_mremap, target + PAGE, PAGE, 2 * PAGE, flags, target))
        && invalid(syscall(SYS_mremap, target, 2 * PAGE, 3 * PAGE, flags, target + PAGE))
        && syscall(SYS_mremap, target, PAGE, 2 * PAGE, flags, target + PAGE) == -1
        && errno == EFAULT;
}
static long move(void *p, int fixed) {
    unsigned char *q = (unsigned char *)((uintptr_t)p & ~(uintptr_t)(PAGE - 1));
    void *stop = MAP_FAILED;
    long r;
    int err;
    if (!q)                             /* nothing is mapped after a null pointer */
        stop = mmap(q + 2 * PAGE, PAGE, PROT_NONE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    r = syscall(SYS_mremap, q, 2 * PAGE, 4 * PAGE, MREMAP_MAYMOVE | (fixed ? MREMAP_FIXED : 0), target);
    err = errno;
    if (r != -1) {                      /* put the pages back where they were */
        if (r == (long)(uintptr_t)q) return -2;
        mmap(q, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        memcpy(q, (void *)r, 2 * PAGE);
        munmap((void *)r, 4 * PAGE);
        r = 0;
    } else if (fixed && target_in_use()) {
        r = -3;
    }
    if (fixed) {                        /* gone even if the call failed, mremap(2) */
        mmap(target, 4 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (r == 0 && !overlap_refused()) r = -4;
        mmap(target, 4 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    }
    if (stop != MAP_FAILED) munmap(stop, PAGE);
    errno = err;
    return r;
}
static long c_mremap(void *p) { return move(p, 0); }
static long c_mremap_fixed(void *p) { return move(p, 1); }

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
static void f_how(void *p)    { struct how h[2] = { { O_RDONLY | O_CLOEXEC, 0, 0 } }; memcpy(p, h, 32); }
static void f_lock(void *p) {
    struct flock l = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    memcpy(p, &l, sizeof l);
}
/* struct flock as four words: type and whence, l_start, l_len, l_pid. */
static void f_range(void *p)  { uint64_t l[4] = { F_WRLCK, 3, 2, 7 }; memcpy(p, l, 32); filled = 1; }
static void f_move(void *p)   { memset(p, 0x3C, OBJ_MAX); filled = 1; }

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
/* shmctl(2) and the psABI: shm_perm is 48 bytes, then shm_segsz; shm_nattch is
 * at 88.  The last two words are reserved. */
SANE(s_shmid, ret == 0 && w[0] == SHM_KEY && q[6] == SHM_SIZE && q[11] == 0 && q[13] == 0)
/* readlink(2): no null byte is added, and a long target is cut off. */
#define SAME(p, n) (((const char *)(p))[n] == ((const char *)(p))[(n) + 1])
SANE(s_link, ret == strlen(DIR) && !memcmp(p, DIR, strlen(DIR)) && SAME(p, strlen(DIR)))
SANE(s_link8, ret == 8 && !memcmp(p, DIR, 8) && SAME(p, 8))
SANE(s_statx, ret == 0 && (w[0] & 0x7ff) == 0x7ff && (w[7] & S_IFMT) == S_IFREG
     && q[5] == strlen(DATA) && q[31] == 0)
SANE(s_stat, ret == 0 && (w[6] & S_IFMT) == S_IFREG && q[6] == strlen(DATA) && q[17] == 0)
SANE(s_stat_tty, ret == 0 && (w[6] & S_IFMT) == S_IFCHR && q[6] == 0 && q[17] == 0)
SANE(s_statfs, ret == 0 && q[1] == PAGE && q[8] == 255 && q[14] == 0)
SANE(s_cwd, ret > 0 && !strcmp(p, DIR))
static int s_mincore(long ret, const void *p) {
    const unsigned char *v = p;
    for (unsigned i = 0; i < MAPPED / PAGE; i++) if (v[i] & 0xFE) return 0;
    return ret == 0;
}
/* The lock the parent took on "held": bytes 3 and 4, see make_files(). */
SANE(s_held, ret == 0 && (int16_t)w[0] == F_WRLCK && q[1] == 3 && q[2] == 2
     && w[6] == (uint32_t)getppid())
/* fcntl(2): with no conflicting lock, F_GETLK changes l_type and nothing else. */
static int s_free(long ret, const void *p) {
    const int16_t unlocked = F_UNLCK;
    unsigned char want[32];
    memset(want, ((const unsigned char *)p)[31], sizeof want);   /* cow, fresh */
    if (filled) f_range(want);
    filled = 0;
    memcpy(want, &unlocked, sizeof unlocked);
    return ret == 0 && !memcmp(p, want, sizeof want);
}
SANE(s_dir, ret > 0 && memmem(p, (size_t)ret, "entry7", 7))
SANE(s_fds, ret > 0 && memmem(p, (size_t)ret, "..", 3))
static int s_moved(long ret, const void *p) {
    const unsigned char *b = p;
    int was = filled;
    filled = 0;
    return ret == 0 && b[0] == (was ? 0x3C : 0) && b[OBJ_MAX - 1] == b[0]
        && b[2 * PAGE - 1] == (was ? FILL : 0);
}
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
static long st_dirpos(void) { return lseek(dir_fd, 0, SEEK_CUR); }
static long st_procpos(void) { return lseek(proc_fd, 0, SEEK_CUR); }
/* Bytes of address space in use, from proc(5) /proc/PID/maps. */
static long st_mapped(void) {
    static char text[4 * PAGE];
    int fd = open("/proc/self/maps", O_RDONLY);
    ssize_t n = 0, r;
    unsigned long lo, hi, sum = 0;
    while ((r = read(fd, text + n, sizeof text - 1 - (size_t)n)) > 0) n += r;
    close(fd);
    text[n] = 0;
    for (char *l = text; l && *l; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : NULL)
        if (sscanf(l, "%lx-%lx", &lo, &hi) == 2) sum += hi - lo;
    return (long)sum;
}
/* A process does not see its own locks with F_GETLK; another one does. */
static long seen_lock(void) {
    struct flock l;
    f_lock(&l);
    if (fcntl(free_fd, F_GETLK, &l) != 0) return -1;
    return l.l_type != F_UNLCK;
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
    { "getrandom(8192)", "buf", OUT, 2 * PAGE, c_random_long, s_random_long, .may_be_short = 1 },
    { "shmctl(IPC_STAT)", "buf", OUT, 112, c_shmctl, s_shmid },
    { "readlink", "buf", OUT, sizeof DIR - 1, c_readlink, s_link },
    { "readlinkat(8)", "buf", OUT, 8, c_readlinkat, s_link8 },
    { "statx", "statxbuf", OUT, 256, c_statx, s_statx },
    { "stat", "statbuf", OUT, 144, c_stat, s_stat },
    { "lstat", "statbuf", OUT, 144, c_lstat, s_stat },
    { "fstat", "statbuf", OUT, 144, c_fstat, s_stat },
    { "fstat(terminal)", "statbuf", OUT, 144, c_fstat_tty, s_stat_tty },
    { "newfstatat", "statbuf", OUT, 144, c_newfstatat, s_stat },
    { "newfstatat(dirfd)", "statbuf", OUT, 144, c_newfstatat_dir, s_stat },
    { "statfs", "buf", OUT, 120, c_statfs, s_statfs },
    { "fstatfs", "buf", OUT, 120, c_fstatfs, s_statfs },
    { "mincore", "vec", OUT, MAPPED / PAGE, c_mincore, s_mincore },
    { "getcwd", "buf", OUT, sizeof DIR, c_getcwd, s_cwd },
    { "openat2", "how", IN, 24, c_openat2, s_zero, f_how, st_fds },
    { "openat2(long)", "how", IN, 32, c_openat2_long, s_zero, f_how, st_fds },
    /* The kernel both reads and writes this one.  For `readonly` and `cow` it reads
     * a structure of FILL bytes; it does not check l_type of an F_GETLK. */
    { "fcntl(F_GETLK), held", "lock", OUT, 32, c_getlk_held, s_held, f_lock },
    { "fcntl(F_GETLK), free", "lock", OUT, 32, c_getlk_free, s_free, f_range },
    { "fcntl(F_SETLK)", "lock", IN, 32, c_setlk, s_zero, f_lock, .seen = seen_lock },
    { "fcntl(F_SETLKW)", "lock", IN, 32, c_setlkw, s_zero, f_lock, .seen = seen_lock },
    { "getdents64", "dirp", OUT, 256, c_getdents64, s_dir, NULL, st_dirpos, .may_be_short = 1 },
    { "getdents64(/proc/self/fd)", "dirp", OUT, 256, c_getdents64_proc, s_fds, NULL, st_procpos, .may_be_short = 1 },
    { "getdents", "dirp", OUT, 128, c_getdents, s_dir, NULL, st_dirpos, .may_be_short = 1 },
    /* EFAULT for `protnone` records what the kernel does, a known deviation: it
     * copies the pages, and mremap(2) moves a mapping whatever its protection. */
    { "mremap", "old_address", IN, OBJ_MAX, c_mremap, s_moved, f_move, st_mapped },
    { "mremap(MREMAP_FIXED)", "old_address", IN, OBJ_MAX, c_mremap_fixed, s_moved, f_move, st_mapped },
};
#define NROWS ((int)(sizeof rows / sizeof rows[0]))

/* ---- the probe -------------------------------------------------------- */

static unsigned char *good, *unmapped, *protnone, *readonly, *edge;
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
    target = region(PROT_NONE);
    shared = map(NROWS * SLOT, PROT_READ | PROT_WRITE);
    if (!good || !unmapped || !protnone || !readonly || !edge || !target || !shared) return -1;
    memset(good, FILL, REGION);
    memset(readonly, FILL, REGION);
    memset(edge, FILL, REGION);
    memset(shared, FILL, NROWS * SLOT);
    /* Holes of 2 pages; a new REGION of 4 does not fit. */
    return mprotect(readonly, REGION, PROT_READ)
         | munmap(unmapped + PAGE, 2 * PAGE) | munmap(edge + PAGE, 2 * PAGE);
}

/* The directory, its files, the shared memory segment, and a write lock on the
 * file "held" that belongs to this process, not to the child. */
static const char *make_files(void) {   /* returns the step that failed */
#define NEED(step) if (!(step)) return #step
    char name[] = DIR "/entry0";
    struct flock l;
    mkdir("/tmp", 0777);
    NEED(mkdir(DIR, 0700) == 0);
    NEED(chdir(DIR) == 0);
    for (int i = 0; i < NENTRIES; i++, name[sizeof name - 2]++)
        NEED(close(open(name, O_CREAT | O_WRONLY, 0600)) == 0);
    NEED((held_fd = open(DIR "/held", O_CREAT | O_RDWR, 0600)) >= 0);
    NEED((free_fd = open(DIR "/free", O_CREAT | O_RDWR, 0600)) >= 0);
    NEED((dir_fd = open(DIR, O_RDONLY | O_DIRECTORY)) >= 0);
    NEED((proc_fd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY)) >= 0);
    NEED(write(held_fd, DATA, strlen(DATA)) == (ssize_t)strlen(DATA));
    f_lock(&l);
    l.l_start = 3;
    l.l_len = 2;
    NEED(fcntl(held_fd, F_SETLK, &l) == 0);
    NEED((shm_id = shmget(SHM_KEY, SHM_SIZE, IPC_CREAT | 0600)) >= 0);
    return NULL;
}

static void remove_files(void) {
    char name[] = DIR "/entry0";
    for (int i = 0; i < NENTRIES; i++, name[sizeof name - 2]++) unlink(name);
    unlink(DIR "/held");
    unlink(DIR "/free");
    if (chdir("/") != 0 || rmdir(DIR) != 0) write(1, "[UACCESS] note: " DIR " not removed\n", 44);
    if (shm_id >= 0) shmctl(shm_id, IPC_RMID, NULL);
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
    long before = r->seen ? r->seen() : 0;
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
            if (r->seen) {              /* a good call must show, a failed one not */
                long now = r->seen();
                if (c < GOOD) o.side_effect |= now != before;
                else o.sane &= now != 0;
            }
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
    const char *step;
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
    if ((step = make_regions() ? "make_regions()" : make_files())) {
        n = snprintf(line, sizeof line, "[UACCESS] FAIL set-up errno %d: %.100s\n", errno, step);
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
        if (r->dir == IN && (r->state || r->seen) && worker > 0) stop_worker();
    }
    if (worker > 0) stop_worker();
    remove_files();
    n = snprintf(line, sizeof line, "[UACCESS] done rows=%d failures=%d\n", NROWS, failures);
    write(1, line, (size_t)n);
    return failures != 0;
}
