/*
 * mprotect_test.c — mprotect(2) must not let a store reach a frame that
 * another mapping or process still owns.
 *
 * Run by the kernel test runner as /disk/bin/mprotect_test.  Prints one
 * "[MPROTECT_TEST] PASS|FAIL <case>" line per case; the exit status is the
 * number of failed cases.
 *
 * POSIX mprotect(): "If mprotect() fails for reasons other than [EINVAL], the
 * protections on some of the pages in the range [addr,addr+len) may have been
 * changed."  [ENOMEM]: "Addresses in the range [addr,addr+len) are invalid
 * for the address space of a process, or specify one or more pages which are
 * not mapped."  POSIX mmap(): stores through a MAP_PRIVATE mapping change only
 * the caller's copy; stores through a MAP_SHARED mapping are visible to every
 * other mapping of the object.  fork(): the child gets a copy of the parent's
 * address space.
 *
 * Compile: musl-gcc -static -no-pie -O2 -o mprotect_test mprotect_test.c
 */
#define _GNU_SOURCE /* mremap */
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define PG 4096UL
#define SELF "/disk/bin/mprotect_test"

static int failures;

static void report(int ok, const char *name, const char *why)
{
    if (ok) {
        printf("[MPROTECT_TEST] PASS %s\n", name);
    } else {
        printf("[MPROTECT_TEST] FAIL %s: %s\n", name, why);
        failures++;
    }
    fflush(stdout);
}

/* ── store probe: returns 1 when the store landed, 0 when it raised SIGSEGV ── */
static sigjmp_buf jb;
static volatile sig_atomic_t in_probe;

static void on_segv(int sig)
{
    (void)sig;
    if (in_probe)
        siglongjmp(jb, 1);
    _exit(120);
}

static int try_store(volatile unsigned char *p, unsigned char v)
{
    if (sigsetjmp(jb, 1)) {
        in_probe = 0;
        return 0;
    }
    in_probe = 1;
    *p = v;
    in_probe = 0;
    return 1;
}

static void *anon(size_t len, int prot, int flags)
{
    void *p = mmap(NULL, len, prot, flags | MAP_ANONYMOUS, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}

/* 1. Private read-only file mapping, read-faulted, then made writable: the
 *    store must land in a private copy, never in the cached file page. */
static void case_file_private(void)
{
    const char *name = "private file mapping R -> RW -> store stays private";
    int fd = open(SELF, O_RDONLY);
    if (fd < 0)
        fd = open("/proc/self/exe", O_RDONLY); /* when run outside the test disk */
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0 || st.st_size < (off_t)(2 * PG)) {
        report(0, name, "cannot open/stat the test's own image");
        if (fd >= 0) close(fd);
        return;
    }
    off_t off = PG; /* second page of the file */
    size_t k = 123;
    volatile unsigned char *p = mmap(NULL, PG, PROT_READ, MAP_PRIVATE, fd, off);
    if (p == MAP_FAILED) { report(0, name, "mmap failed"); close(fd); return; }
    unsigned char orig = p[k]; /* read fault: maps the cached page */
    unsigned char mark = (unsigned char)(orig ^ 0xA5);
    int ok = 1;
    const char *why = "";
    if (mprotect((void *)p, PG, PROT_READ | PROT_WRITE) != 0) { ok = 0; why = "mprotect(RW) failed"; }
    if (ok && !try_store(p + k, mark)) { ok = 0; why = "store after mprotect(RW) faulted"; }
    if (ok && p[k] != mark) { ok = 0; why = "mapping does not see its own store"; }
    if (ok && mprotect((void *)p, PG, PROT_READ) != 0) { ok = 0; why = "mprotect back to R failed"; }
    if (ok && p[k] != mark) { ok = 0; why = "private copy lost after mprotect(R)"; }
    unsigned char viaread = 0;
    if (ok && pread(fd, &viaread, 1, off + (off_t)k) != 1) { ok = 0; why = "pread failed"; }
    if (ok && viaread != orig) { ok = 0; why = "read() of the file sees the private store (page cache written)"; }
    volatile unsigned char *q = mmap(NULL, PG, PROT_READ, MAP_PRIVATE, fd, off);
    if (ok && q == MAP_FAILED) { ok = 0; why = "second mmap failed"; }
    if (ok && q[k] != orig) { ok = 0; why = "second mapping sees the private store (page cache written)"; }
    if (!ok && (viaread == mark || (q != MAP_FAILED && q[k] == mark))) {
        /* The cached page itself was written: put the byte back so the
         * corruption does not outlive this case. */
        mprotect((void *)p, PG, PROT_READ | PROT_WRITE);
        p[k] = orig;
    }
    if (q != MAP_FAILED) munmap((void *)q, PG);
    munmap((void *)p, PG);
    close(fd);
    report(ok, name, why);
}

/* 2. fork: one side re-protects a copy-on-write page R -> RW and stores; the
 *    other side must not see it.  dir 0: the child stores; dir 1: the parent. */
static void case_fork(int dir)
{
    const char *name = dir == 0 ? "fork: child mprotect R->RW store invisible to parent"
                                : "fork: parent mprotect R->RW store invisible to child";
    volatile unsigned char *p = anon(PG, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    int pfd[2];
    if (!p || pipe(pfd) != 0) { report(0, name, "setup failed"); return; }
    p[0] = 0x11;
    pid_t pid = fork();
    if (pid < 0) { report(0, name, "fork failed"); return; }
    if (pid == 0) {
        if (dir == 0) {
            if (mprotect((void *)p, PG, PROT_READ) != 0) _exit(2);
            if (mprotect((void *)p, PG, PROT_READ | PROT_WRITE) != 0) _exit(3);
            p[0] = 0x22;
            _exit(p[0] == 0x22 ? 0 : 4);
        }
        char c;
        if (read(pfd[0], &c, 1) != 1) _exit(5);
        _exit(p[0] == 0x11 ? 0 : 6);
    }
    int ok = 1;
    const char *why = "";
    if (dir == 1) {
        if (mprotect((void *)p, PG, PROT_READ) != 0
            || mprotect((void *)p, PG, PROT_READ | PROT_WRITE) != 0) { ok = 0; why = "parent mprotect failed"; }
        p[0] = 0x44;
        if (ok && p[0] != 0x44) { ok = 0; why = "parent does not see its own store"; }
        (void)!write(pfd[1], "x", 1);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) { ok = 0; why = "waitpid failed"; }
    else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        ok = 0;
        why = dir == 0 ? "child failed its own steps" : "child saw the parent's store";
    }
    if (ok && dir == 0 && p[0] != 0x11) { ok = 0; why = "parent saw the child's store"; }
    close(pfd[0]);
    close(pfd[1]);
    munmap((void *)p, PG);
    report(ok, name, why);
}

/* 3. Exclusively owned anonymous page: R -> RW -> store works; RW -> R ->
 *    store is refused. */
static void case_exclusive_anon(void)
{
    const char *name = "exclusive anon: RW->R store refused, R->RW store lands";
    volatile unsigned char *p = anon(PG, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    if (!p) { report(0, name, "mmap failed"); return; }
    p[0] = 0x31;
    int ok = 1;
    const char *why = "";
    if (mprotect((void *)p, PG, PROT_READ) != 0) { ok = 0; why = "mprotect(R) failed"; }
    if (ok && try_store(p, 0x32)) { ok = 0; why = "store to a PROT_READ page landed"; }
    if (ok && p[0] != 0x31) { ok = 0; why = "refused store changed the page"; }
    if (ok && mprotect((void *)p, PG, PROT_READ | PROT_WRITE) != 0) { ok = 0; why = "mprotect(RW) failed"; }
    if (ok && !try_store(p, 0x33)) { ok = 0; why = "store after mprotect(RW) faulted"; }
    if (ok && p[0] != 0x33) { ok = 0; why = "store after mprotect(RW) lost"; }
    munmap((void *)p, PG);
    report(ok, name, why);
}

/* 4. Shared mappings: R -> RW -> store reaches the object. */
static void case_shared(void)
{
    const char *name = "shared memfd: R->RW store visible through the other mapping";
    int fd = (int)syscall(SYS_memfd_create, "mprotect_test", 0);
    if (fd < 0 || ftruncate(fd, PG) != 0) { report(0, name, "memfd setup failed"); return; }
    volatile unsigned char *a = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    volatile unsigned char *b = mmap(NULL, PG, PROT_READ, MAP_SHARED, fd, 0);
    if (a == MAP_FAILED || b == MAP_FAILED) { report(0, name, "mmap failed"); close(fd); return; }
    a[0] = 0x51;
    int ok = 1;
    const char *why = "";
    if (b[0] != 0x51) { ok = 0; why = "shared mapping does not see a store (before mprotect)"; }
    if (ok && (mprotect((void *)a, PG, PROT_READ) != 0
               || mprotect((void *)a, PG, PROT_READ | PROT_WRITE) != 0)) { ok = 0; why = "mprotect failed"; }
    if (ok && !try_store(a, 0x52)) { ok = 0; why = "store after mprotect(RW) faulted"; }
    if (ok && b[0] != 0x52) { ok = 0; why = "store after mprotect(RW) not visible through the other mapping"; }
    munmap((void *)a, PG);
    munmap((void *)b, PG);
    close(fd);
    report(ok, name, why);

    name = "shared anon across fork: child R->RW store visible to parent";
    volatile unsigned char *s = anon(PG, PROT_READ | PROT_WRITE, MAP_SHARED);
    if (!s) { report(0, name, "mmap failed"); return; }
    s[0] = 0x61;
    pid_t pid = fork();
    if (pid == 0) {
        if (mprotect((void *)s, PG, PROT_READ) != 0
            || mprotect((void *)s, PG, PROT_READ | PROT_WRITE) != 0) _exit(2);
        s[0] = 0x62;
        _exit(0);
    }
    int status = 0;
    ok = pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    why = ok ? "" : "fork/child failed";
    if (ok && s[0] != 0x62) { ok = 0; why = "parent does not see the child's shared store"; }
    munmap((void *)s, PG);
    report(ok, name, why);
}

/* 5. A range with an unmapped page fails with ENOMEM.  The pages before the
 *    first unmapped page take the new protection (the partial change POSIX
 *    describes for a failure other than EINVAL); nothing after it changes. */
static void case_hole(void)
{
    const char *name = "range with a hole: ENOMEM, applied up to the hole only";
    volatile unsigned char *p = anon(3 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    if (!p) { report(0, name, "mmap failed"); return; }
    p[0] = 1; p[PG] = 1; p[2 * PG] = 1;
    munmap((void *)(p + PG), PG);
    int ok = 1;
    const char *why = "";
    errno = 0;
    int r = mprotect((void *)p, 3 * PG, PROT_READ);
    if (r != -1 || errno != ENOMEM) { ok = 0; why = "mprotect over a hole did not fail with ENOMEM"; }
    if (ok && try_store(p, 2)) { ok = 0; why = "page before the hole did not take the new protection"; }
    if (ok && !try_store(p + 2 * PG, 2)) { ok = 0; why = "page after the hole was write-protected by a failed call"; }
    errno = 0;
    r = mprotect((void *)(p + PG), PG, PROT_READ);
    if (ok && (r != -1 || errno != ENOMEM)) { ok = 0; why = "mprotect of an unmapped page did not fail with ENOMEM"; }
    munmap((void *)p, PG);
    munmap((void *)(p + 2 * PG), PG);
    report(ok, name, why);

    /* The signal-return trampoline the kernel maps in the page above
     * the highest one a program can map is no mapping of this process: it is one
     * frame shared by every process.  R|X leaves its entry as it was on a kernel that retags it. */
    name = "kernel-installed page with no mapping: ENOMEM";
    errno = 0;
    r = mprotect((void *)0x7fffffffe000UL, PG, PROT_READ | PROT_EXEC);
    report(r == -1 && errno == ENOMEM, name, "mprotect of the trampoline page did not fail with ENOMEM");

    /* Nor can a mapping grow over it. */
    name = "mremap does not grow into the kernel-installed page";
    void *top = mmap((void *)0x7fffffffd000UL, PG, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    errno = 0;
    void *q = mremap(top, PG, 2 * PG, 0);
    report(top != MAP_FAILED && q == MAP_FAILED && errno == ENOMEM, name, "it did, or the page below cannot be mapped");
    munmap(top, PG);
}

int main(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_segv;
    sa.sa_flags = SA_NODEFER;
    sigaction(SIGSEGV, &sa, NULL);

    case_file_private();
    case_fork(0);
    case_fork(1);
    case_exclusive_anon();
    case_shared();
    case_hole();

    printf("[MPROTECT_TEST] done failures=%d\n", failures);
    fflush(stdout);
    return failures;
}
