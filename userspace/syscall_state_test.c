/* syscall_state_test.c — per-thread ownership of system-call state.
 *
 * Compiled by scripts/create-data-disk.sh:
 *   musl-gcc -static -no-pie -O2 -pthread -o build/syscall_state_test \
 *            userspace/syscall_state_test.c
 * and run by the kernel test runner ("syscall state per thread").
 *
 * The state a system call works from must belong to the thread making the
 * call for as long as the call uses it, even when the thread sleeps in the
 * middle and another thread runs system calls on the same CPU meanwhile:
 *
 *   - rename-park: rename(2) is parked by the test kernel between copying
 *     its two pathnames in and resolving the second one, while a sibling
 *     thread issues stat(2) calls on other names.  The rename must act on
 *     its own names (POSIX.1-2017 rename()).
 *   - execve-argv: execve(2) with nine argument strings delivers every one
 *     of them intact to the new image (POSIX.1-2017 exec).
 *   - execveat-argv: the same through execveat(2) with an absolute path.
 *   - path-length: a pathname longer than a short inline buffer and one of
 *     PATH_MAX-1 bytes resolve; one of PATH_MAX bytes or more fails with
 *     ENAMETOOLONG instead of being silently truncated (POSIX.1-2017 §4.13
 *     pathname resolution; <limits.h> PATH_MAX = 4096 including the NUL).
 *   - clone3-park: clone3(2) is parked by the test kernel after reading its
 *     clone_args, while a sibling thread makes system calls from another
 *     stack and instruction address.  The child must resume at the
 *     caller's return address with the caller's callee-saved registers
 *     (psABI §3.2.1).
 *   - path-efault: a pathname pointer into an unmapped page fails with
 *     EFAULT (POSIX.1-2017 errno definitions) instead of faulting the
 *     kernel.  Run last: on a kernel without the recoverable copy-in it
 *     stops the machine.
 *
 * The test kernel parks the calling thread (sleeps it for a few ticks) at
 * the two points named above only for this process and only for paths
 * under PARK_DIR.  One "[SYSCALL_STATE] PASS|FAIL <case>" line per case;
 * exit status is the number of failed cases.  "--bench" (not used by the
 * suite; the kernel passes it only when built with the `syscall-bench`
 * feature) first times system-call loops with the TSC (informational).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PARK_DIR   "/tmp/.cstr-park"
#define PARK_SRC   PARK_DIR "/src"
#define RENAME_DST "/tmp/cstr-dst"
#define B_PATHS    8
#define SELF_PATH  "/disk/bin/syscall_state_test"

static int failures;

static void report(const char *name, int ok, const char *detail) {
    char buf[320];
    int n = snprintf(buf, sizeof buf, "[SYSCALL_STATE] %s %s%s%s\n",
                     ok ? "PASS" : "FAIL", name,
                     detail && *detail ? " : " : "", detail ? detail : "");
    if (n > 0) write(1, buf, (size_t)n);
    if (!ok) failures++;
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* ── sibling thread: path-taking or plain system calls in a loop ─────── */

static volatile int sib_mode;         /* 0 = stat paths, 1 = getppid */
static volatile int sib_ready, sib_stop;
static volatile unsigned long sib_calls;

static void b_path(char *out, int i) {
    snprintf(out, 64, "/tmp/cstr-b-%02d", i);
}

static void *sibling(void *arg) {
    (void)arg;
    char p[64];
    struct stat st;
    sib_ready = 1;
    for (unsigned i = 0; !sib_stop; i++) {
        if (sib_mode == 0) {
            b_path(p, (int)(i % B_PATHS));
            stat(p, &st);
        } else {
            syscall(SYS_getppid);
        }
        sib_calls++;
    }
    return 0;
}

static int start_sibling(pthread_t *t, int mode) {
    sib_mode = mode;
    sib_ready = sib_stop = 0;
    sib_calls = 0;
    if (pthread_create(t, 0, sibling, 0) != 0) return -1;
    long deadline = now_ms() + 10000;
    while ((!sib_ready || sib_calls < 16) && now_ms() < deadline) sched_yield();
    return sib_calls >= 16 ? 0 : -1;
}

static void stop_sibling(pthread_t t) {
    sib_stop = 1;
    pthread_join(t, 0);
}

/* ── rename-park ─────────────────────────────────────────────────────── */

static void case_rename_park(void) {
    char detail[256];
    struct stat st;
    mkdir(PARK_DIR, 0755);
    unlink(RENAME_DST);
    int fd = open(PARK_SRC, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) { report("rename-park", 0, "cannot create source"); return; }
    close(fd);

    pthread_t t;
    if (start_sibling(&t, 0) != 0) {
        report("rename-park", 0, "sibling thread did not start");
        return;
    }
    unsigned long before = sib_calls;
    int rc = rename(PARK_SRC, RENAME_DST);
    int err = errno;
    unsigned long during = sib_calls - before;
    stop_sibling(t);

    int dst_ok = stat(RENAME_DST, &st) == 0;
    int src_gone = stat(PARK_SRC, &st) != 0;
    int strays = 0;
    char p[64];
    for (int i = 0; i < B_PATHS; i++) {
        b_path(p, i);
        if (stat(p, &st) == 0) { strays++; unlink(p); }
    }
    snprintf(detail, sizeof detail,
             "rc=%d errno=%d dst=%d src_gone=%d stray=%d sibling_calls=%lu",
             rc, rc ? err : 0, dst_ok, src_gone, strays, during);
    if (during < 4) {
        report("rename-park", 0, "sibling made fewer than 4 calls while parked");
    } else {
        report("rename-park", rc == 0 && dst_ok && src_gone && strays == 0, detail);
    }
    unlink(RENAME_DST);
    unlink(PARK_SRC);
}

/* ── execve-argv ─────────────────────────────────────────────────────── */

static const char *const ARGV9[] = {
    "syscall_state_test", "--argv-check", "alpha-1", "bravo-22", "charlie-333",
    "delta-4444", "echo-55555", "foxtrot-666666", "golf-7777777", 0,
};

static int argv_check(int argc, char **argv) {
    if (argc != 9) return 3;
    for (int i = 0; i < 9; i++)
        if (strcmp(argv[i], ARGV9[i]) != 0) return 4;
    return 0;
}

static void case_execve_argv(const char *name, int use_execveat) {
    static char *const envp[] = { "X=1", 0 };
    pid_t c = fork();
    if (c == 0) {
        if (use_execveat)
            syscall(SYS_execveat, AT_FDCWD, SELF_PATH, ARGV9, envp, 0);
        else
            execve(SELF_PATH, (char *const *)ARGV9, envp);
        _exit(2);
    }
    int status = 0;
    char detail[64];
    if (c < 0 || waitpid(c, &status, 0) != c) {
        report(name, 0, "fork/waitpid failed");
        return;
    }
    snprintf(detail, sizeof detail, "status=%#x", status);
    report(name, WIFEXITED(status) && WEXITSTATUS(status) == 0, detail);
}

/* ── path-length ─────────────────────────────────────────────────────── */

/* "/tmp" + "/." * k + "/cstr-len" padded to exactly `len` bytes by
 * choosing k, plus one extra "/" when the parity is off.  "." components
 * are no-ops, so every such path names /tmp/cstr-len. */
static char *dot_path(size_t len) {
    static char buf[6000];
    const char *tail = "/cstr-len";
    size_t fixed = 4 + strlen(tail);
    if (len < fixed || len >= sizeof buf) return 0;
    size_t pad = len - fixed;
    char *p = buf;
    memcpy(p, "/tmp", 4); p += 4;
    if (pad & 1) { *p++ = '/'; pad--; }
    for (size_t i = 0; i < pad / 2; i++) { *p++ = '/'; *p++ = '.'; }
    memcpy(p, tail, strlen(tail)); p += strlen(tail);
    *p = 0;
    return buf;
}

static void expect_stat(const char *name, size_t len, int want_errno) {
    char detail[96];
    struct stat st;
    char *p = dot_path(len);
    if (!p || strlen(p) != len) { report(name, 0, "path build failed"); return; }
    errno = 0;
    int rc = stat(p, &st);
    int err = rc ? errno : 0;
    snprintf(detail, sizeof detail, "len=%zu rc=%d errno=%d want=%d", len, rc, err, want_errno);
    if (want_errno == 0)
        report(name, rc == 0 && S_ISREG(st.st_mode), detail);
    else
        report(name, rc == -1 && err == want_errno, detail);
}

static void case_path_length(void) {
    int fd = open("/tmp/cstr-len", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) { report("path-length", 0, "cannot create /tmp/cstr-len"); return; }
    close(fd);
    expect_stat("path-length 300 (beyond inline)", 300, 0);
    expect_stat("path-length 4095 (PATH_MAX-1)", 4095, 0);
    expect_stat("path-length 4096 (PATH_MAX)", 4096, ENAMETOOLONG);
    expect_stat("path-length 5000", 5000, ENAMETOOLONG);
    unlink("/tmp/cstr-len");
}

/* ── clone3-park ─────────────────────────────────────────────────────── */

struct clone_args_v0 {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls;
};

#define MAGIC_RBX 0x5ca1ab1e0000b0b0UL
#define MAGIC_R12 0x0123456789abcdefUL
#define MAGIC_R15 0x7eed5eed7eed5eedUL

static char child_stack[16384] __attribute__((aligned(16)));
static volatile uint64_t child_seen, child_rbx, child_r12, child_r15;
static struct clone_args_v0 cargs __attribute__((aligned(64)));

static long clone3_marked(struct clone_args_v0 *a) {
    long ret;
    /* The child resumes after `syscall` on its own stack with rax = 0; it
     * records what it finds in the callee-saved registers and exits the
     * thread.  rbx/r12/r15 are loaded with markers just before the call and
     * declared clobbered so the compiler does not keep anything in them. */
    __asm__ volatile(
        "movabs %[m_rbx], %%rbx\n\t"
        "movabs %[m_r12], %%r12\n\t"
        "movabs %[m_r15], %%r15\n\t"
        "mov $435, %%eax\n\t"
        "syscall\n\t"
        "test %%rax, %%rax\n\t"
        "jnz 1f\n\t"
        "mov %%rbx, child_rbx(%%rip)\n\t"
        "mov %%r12, child_r12(%%rip)\n\t"
        "mov %%r15, child_r15(%%rip)\n\t"
        "movq $1, child_seen(%%rip)\n\t"
        "mov $60, %%eax\n\t"
        "xor %%edi, %%edi\n\t"
        "syscall\n\t"
        "ud2\n\t"
        "1:\n\t"
        : "=a"(ret)
        : "D"(a), "S"((uint64_t)sizeof *a),
          [m_rbx] "i"(MAGIC_RBX), [m_r12] "i"(MAGIC_R12), [m_r15] "i"(MAGIC_R15)
        : "rbx", "r12", "r15", "rcx", "r11", "rdx", "r8", "r9", "r10", "memory");
    return ret;
}

static void case_clone3_park(void) {
    char detail[200];
    pthread_t t;
    if (start_sibling(&t, 1) != 0) {
        report("clone3-park", 0, "sibling thread did not start");
        return;
    }
    memset(&cargs, 0, sizeof cargs);
    cargs.flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    cargs.stack = (uint64_t)(uintptr_t)child_stack;
    cargs.stack_size = sizeof child_stack;
    unsigned long before = sib_calls;
    long tid = clone3_marked(&cargs);
    unsigned long during = sib_calls - before;
    long deadline = now_ms() + 5000;
    while (!child_seen && now_ms() < deadline) sched_yield();
    int seen = (int)child_seen;
    stop_sibling(t);
    snprintf(detail, sizeof detail,
             "tid=%ld seen=%d rbx=%#lx r12=%#lx r15=%#lx sibling_calls=%lu",
             tid, seen, (unsigned long)child_rbx, (unsigned long)child_r12,
             (unsigned long)child_r15, during);
    if (tid <= 0) {
        report("clone3-park", 0, detail);
    } else if (during < 1) {
        report("clone3-park", 0, "sibling made no call while clone3 was parked");
    } else {
        report("clone3-park", seen && child_rbx == MAGIC_RBX && child_r12 == MAGIC_R12
                              && child_r15 == MAGIC_R15, detail);
    }
}

/* ── path-efault ─────────────────────────────────────────────────────── */

static void case_path_efault(void) {
    char detail[64];
    struct stat st;
    char *p = mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { report("path-efault", 0, "mmap failed"); return; }
    munmap(p, 4096);
    errno = 0;
    int rc = stat(p, &st);
    int err = rc ? errno : 0;
    int rc2 = open(p, O_RDONLY);
    int err2 = rc2 < 0 ? errno : 0;
    if (rc2 >= 0) close(rc2);
    snprintf(detail, sizeof detail, "stat rc=%d errno=%d open rc=%d errno=%d", rc, err, rc2, err2);
    report("path-efault", rc == -1 && err == EFAULT && rc2 == -1 && err2 == EFAULT, detail);
}

/* ── --bench ─────────────────────────────────────────────────────────── */

static inline uint64_t rdtsc(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

#define BENCH_CALLS 100000
#define BENCH_REPS  6   /* rep 0 is warm-up and is not used */

static char long_path[320];

static void bench_one(const char *name, int kind, const char *p) {
    struct stat st;
    for (int rep = 0; rep < BENCH_REPS; rep++) {
        uint64_t c0 = rdtsc();
        for (int i = 0; i < BENCH_CALLS; i++) {
            if (kind == 0) stat(p, &st);
            else if (kind == 1) close(openat(AT_FDCWD, p, O_RDONLY));
            else syscall(SYS_getppid);
        }
        uint64_t c1 = rdtsc();
        printf("[SYSCALL_STATE] BENCH %s rep=%d calls=%d tsc_per_call=%lu\n",
               name, rep, BENCH_CALLS, (unsigned long)((c1 - c0) / BENCH_CALLS));
    }
}

static void bench(void) {
    const char *p = "/tmp/cstr-bench";
    int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd >= 0) close(fd);
    /* "/tmp" + "/." * 145 + "/cstr-bench" = 305 bytes: past the inline buffer. */
    char *q = long_path;
    memcpy(q, "/tmp", 4); q += 4;
    for (int i = 0; i < 145; i++) { *q++ = '/'; *q++ = '.'; }
    strcpy(q, "/cstr-bench");
    bench_one("getppid", 2, 0);
    bench_one("stat-short", 0, p);
    bench_one("openat-close", 1, p);
    bench_one("stat-305", 0, long_path);
    unlink(p);
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--argv-check") == 0)
        return argv_check(argc, argv);
    setvbuf(stdout, 0, _IONBF, 0);
    if (argc >= 2 && strcmp(argv[1], "--bench") == 0) bench();
    case_rename_park();
    case_execve_argv("execve-argv", 0);
    case_execve_argv("execveat-argv", 1);
    case_path_length();
    case_clone3_park();
    case_path_efault();
    char line[64];
    int n = snprintf(line, sizeof line, "[SYSCALL_STATE] DONE failures=%d\n", failures);
    write(1, line, (size_t)n);
    return failures;
}
