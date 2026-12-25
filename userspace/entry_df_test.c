/*
 * entry_df_test.c — enter the kernel with the direction flag set.
 *
 * Run by the kernel test runner as /disk/bin/entry_df_test CASE.  Prints one
 * "[ENTRY_DF] PASS|FAIL <case>" line; exit status 0 = pass.
 *
 * RFLAGS.DF (bit 10) is not privileged: a program may set it with STD, for
 * example around a backwards REP MOVSB, and an interrupt or exception gate
 * does not clear it (Intel SDM Vol. 3A, "Flag Usage By Exception- or
 * Interrupt-Handler Procedure").  The kernel must clear it for itself, and
 * the interrupted code must get its own value back.  The System V AMD64 psABI
 * (section 3.2.1) requires DF clear on function entry, so every case here
 * sets it and clears it inside one asm statement, with no C code in between.
 */
#define _GNU_SOURCE /* REG_EFL */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#define PG 4096UL
#define DF (1UL << 10)
#define NT "0x4000" /* nested task, bit 14 */

/* Read RFLAGS into operand `out`, stepping over the red zone (psABI 3.2.2). */
#define READ_FLAGS(out) \
    "lea -128(%%rsp), %%rsp\n\tpushfq\n\tpopq " out "\n\tlea 128(%%rsp), %%rsp\n\t"

static const char *why = "";

static int fail(const char *w)
{
    why = w;
    return 1;
}

/* Store one byte with DF=1; returns RFLAGS as seen right after the store. */
static unsigned long store_df(volatile uint8_t *p, uint8_t v)
{
    unsigned long fl;
    __asm__ volatile("std\n\tmovb %2, (%1)\n\t" READ_FLAGS("%0") "cld"
                     : "=&r"(fl) : "r"(p), "q"(v) : "memory", "cc");
    return fl;
}

static uint8_t pat(size_t page, size_t off)
{
    return (uint8_t)(page * 31 + off * 7 + (off >> 8) + 1);
}

static uint8_t *anon(size_t len, int prot, int flags)
{
    void *p = mmap(NULL, len, prot, flags | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        printf("[ENTRY_DF] FAIL setup: mmap\n");
        fflush(stdout);
        _exit(100);
    }
    return p;
}

static void fill(uint8_t *p, size_t pages)
{
    for (size_t i = 0; i < pages; i++)
        for (size_t o = 0; o < PG; o++)
            p[i * PG + o] = pat(i, o);
}

/* Every byte still holds its pattern, except offset `skip` of each page. */
static int intact(const uint8_t *p, size_t pages, size_t skip)
{
    for (size_t i = 0; i < pages; i++)
        for (size_t o = 0; o < PG; o++)
            if (o != skip && p[i * PG + o] != pat(i, o))
                return 0;
    return 1;
}

/* A call through int $0x80 with DF=1: the numbers and argument registers of the
 * syscall instruction, the result in RAX, and every other register, RCX and R11
 * among them, and DF as they were. */
static const char *changed;
static long int80(long nr, long a, long b, long c, long d, long e, long f)
{
    long ret = nr, di = a, si = b, dx = c, cx = 0x1111, r11 = 0x2222;
    unsigned long fl;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("movq %[r11], %%r11\n\tstd\n\tint $0x80\n\tmovq %%r11, %[r11]\n\t" READ_FLAGS("%[fl]") "cld"
                     : "+a"(ret), "+D"(di), "+S"(si), "+d"(dx), "+c"(cx), "+r"(r10), "+r"(r8), "+r"(r9),
                       [r11] "+b"(r11), [fl] "=&r"(fl) : : "r11", "memory", "cc");
    if (di != a || si != b || dx != c || r10 != d || r8 != e || r9 != f) changed = "an argument register changed";
    if (cx != 0x1111 || r11 != 0x2222) changed = "RCX or R11 changed";
    if (!(fl & DF)) changed = "DF lost across int 0x80";
    return ret;
}

static int case_int80(void)
{
    enum { THREAD = 0x10f00 };          /* CLONE_VM|FS|FILES|SIGHAND|THREAD */
    static char stack[4096] __attribute__((aligned(16)));
    static uint64_t fork3[8] = { [4] = SIGCHLD };   /* struct clone_args: exit_signal */
    char *argv[] = { "true", NULL };
    int fd, st;
    uint8_t *p;
    if (int80(SYS_getpid, 0, 0, 0, 0, 0, 0) != getpid()) return fail("getpid");
    if (int80(SYS_read, -1, 0, 0, 0, 0, 0) != -EBADF) return fail("read(-1)");
    if (int80(9999, 0, 0, 0, 0, 0, 0) != -ENOSYS) return fail("unknown call");
    /* Six arguments: the second page of a file. */
    if ((fd = open("/tmp/int80", O_RDWR | O_CREAT | O_TRUNC, 0600)) < 0
        || pwrite(fd, "first", 5, 0) != 5 || pwrite(fd, "second", 6, PG) != 6) return fail("file");
    p = (uint8_t *)int80(SYS_mmap, 0, PG, PROT_READ, MAP_PRIVATE, fd, PG);
    if ((unsigned long)p >= -4095ul || memcmp(p, "second", 6)) return fail("mmap with an offset");
    /* These start a process, a thread or an image from the frame of the syscall
     * instruction.  Refused, and this process goes on. */
    if (int80(SYS_fork, 0, 0, 0, 0, 0, 0) != -EAGAIN) return fail("fork not refused");
    if (int80(SYS_vfork, 0, 0, 0, 0, 0, 0) != -EAGAIN) return fail("vfork not refused");
    if (int80(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0) != -EAGAIN) return fail("clone not refused");
    if (int80(SYS_clone, THREAD, (long)(stack + sizeof stack), 0, 0, 0, 0) >= 0) return fail("thread not refused");
    if (int80(SYS_clone3, (long)&fork3, sizeof fork3, 0, 0, 0, 0) >= 0) return fail("clone3 not refused");
    if (int80(SYS_execve, (long)"/disk/bin/entry_df_test", (long)argv, 0, 0, 0, 0) != -ENOSYS)
        return fail("execve not refused");
    if (int80(SYS_execveat, AT_FDCWD, (long)"/disk/bin/entry_df_test", (long)argv, 0, 0, 0) != -ENOSYS)
        return fail("execveat not refused");
    /* sigreturn has no frame to resume from either. */
    pid_t c = fork();
    if (c == 0) { int80(SYS_rt_sigreturn, 0, 0, 0, 0, 0, 0); _exit(0); }
    if (waitpid(c, &st, 0) != c || !WIFSIGNALED(st) || WTERMSIG(st) != SIGSEGV) return fail("sigreturn");
    c = fork();
    if (c == 0) { int80(SYS_exit_group, 7, 0, 0, 0, 0, 0); _exit(0); }
    if (waitpid(c, &st, 0) != c || st != 7 << 8) return fail("exit_group");
    return changed ? fail(changed) : 0;
}

/* The NT gate refuses this caller with SIGSEGV, DF=1 or not. */
static int case_int2e(void)
{
    int st = 0;
    pid_t c = fork();
    if (c == 0) {
        __asm__ volatile("std\n\tint $0x2e\n\tcld" : : "a"(0) : "memory", "cc");
        _exit(0);
    }
    if (c < 0 || waitpid(c, &st, 0) != c) return fail("fork/waitpid");
    if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGSEGV) return fail("not refused with SIGSEGV");
    return 0;
}

/* First touch with DF=1 of fresh anonymous pages.  Each must read as zeros
 * (POSIX mmap(), MAP_ANONYMOUS); it is then dirtied and given back.  A frame
 * comes round again only after the allocator's cursor has passed over the
 * whole of memory, one frame per 32 KiB, so the loop makes enough faults for
 * more than one pass over 1 GiB.  From then on a page that was not cleared
 * shows this program's own old bytes, and a clear that runs downwards from
 * the frame can land in `data`. */
static int case_zero(void)
{
    enum { ROUNDS = 48, CHUNK = 1024, NDATA = 64 };
    uint8_t *data = anon(NDATA * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    unsigned long all = DF;
    fill(data, NDATA);
    for (int r = 0; r < ROUNDS; r++) {
        uint8_t *p = anon(CHUNK * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE);
        for (size_t i = 0; i < CHUNK; i++) {
            uint64_t *q = (uint64_t *)(p + i * PG), bits = 0;
            all &= store_df((uint8_t *)q, 0);
            for (size_t w = 0; w < PG / 8; w++) bits |= q[w];
            if (bits) return fail("a fresh anonymous page is not all zeros");
            memset(q, 0xD7, PG);
        }
        if (munmap(p, CHUNK * PG)) return fail("munmap");
        if (!intact(data, NDATA, PG)) return fail("another page of this program changed");
    }
    if (!all) return fail("DF lost across a page fault");
    return 0;
}

/* Copy-on-write break in the child with DF=1. */
static int case_cow(void)
{
    enum { N = 16, AT = 100 };
    uint8_t *p = anon(N * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    int st = 0;
    fill(p, N);
    pid_t c = fork();
    if (c == 0) {
        unsigned long all = DF;
        for (size_t i = 0; i < N; i++) all &= store_df(p + i * PG + AT, (uint8_t)~pat(i, AT));
        for (size_t i = 0; i < N; i++)
            if (p[i * PG + AT] != (uint8_t)~pat(i, AT)) _exit(1);
        _exit(!intact(p, N, AT) ? 2 : !all ? 3 : 0);
    }
    if (c < 0 || waitpid(c, &st, 0) != c) return fail("fork/waitpid");
    if (!intact(p, N, PG)) return fail("the parent's page changed");
    if (WIFSIGNALED(st)) return fail("the child was killed");
    switch (WEXITSTATUS(st)) {
    case 0: return 0;
    case 1: return fail("the child's store was lost");
    case 2: return fail("the child's copy differs from the original");
    default: return fail("DF lost across a copy-on-write fault");
    }
}

static uint64_t now_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec;
}

/* Sit in ring 3 with DF=1, without a system call, while the timer ticks and a
 * sibling process competes for the CPU.  A round lasts at least 300 ms and then
 * until the sibling has run: the scheduler's time slice is counted in ticks
 * delivered, and a host that does not run the virtual CPU delivers few.  With
 * more than one CPU the sibling needs no tick at all, so the kernel side of
 * this test checks that the timer did interrupt ring 3 with DF=1. */
static int case_spin(void)
{
    volatile uint64_t *beat = (void *)anon(PG, PROT_READ | PROT_WRITE, MAP_SHARED);
    int st, err = 0;
    uint64_t t0 = now_ns();
    beat[0] = 1; /* present before fork, so that both sides share the frame */
    pid_t c = fork();
    if (c < 0) return fail("fork");
    if (c == 0) {
        while (!beat[1] && now_ns() - t0 < 50000000000ull) ++beat[0];
        _exit(0);
    }

    t0 = now_ns();
    uint64_t c0 = __builtin_ia32_rdtsc();
    while (now_ns() - t0 < 100000000ull) ;
    uint64_t per_100ms = __builtin_ia32_rdtsc() - c0;

    for (int round = 0; round < 3 && !err; round++) {
        uint64_t beat0 = *beat, start = __builtin_ia32_rdtsc();
        uint64_t end = start + 3 * per_100ms, limit = start + 100 * per_100ms;
        unsigned long fl;
        t0 = now_ns();
        __asm__ volatile("std\n"
                         "1:\trdtsc\n\tshlq $32, %%rdx\n\torq %%rdx, %%rax\n\t"
                         "cmpq %1, %%rax\n\tjb 1b\n\t"
                         "cmpq %2, %%rax\n\tjae 2f\n\t"
                         "cmpq %3, (%4)\n\tje 1b\n"
                         "2:\t" READ_FLAGS("%0") "cld"
                         : "=&r"(fl) : "r"(end), "r"(limit), "r"(beat0), "r"(beat)
                         : "rax", "rdx", "memory", "cc");
        if (!(fl & DF)) err = fail("DF lost across timer interrupts");
        else if (now_ns() - t0 < 100000000ull) err = fail("the spin ended early");
        else if (*beat == beat0) err = fail("the sibling did not run within 10 s");
    }
    beat[1] = 1;
    waitpid(c, &st, 0);
    return err;
}

/* Signals raised with DF=1.  A handler is entered as a function, so it must
 * start with DF=0 (psABI 3.2.1), and returning from it must give the
 * interrupted code its own flags back, DF=1 included (sigreturn(2)).
 *
 * The handler's first instructions pass RFLAGS to the C body as a fourth
 * argument and clear DF, so the body is safe on a kernel that gets this wrong.
 * Each signal is raised either by a store to a read-only page (delivered from
 * the page fault) or by kill() to this process as a bare SYSCALL instruction
 * right after STD (delivered on the way out of that call).  The kernel has no
 * third point of delivery: a signal is not delivered on return from an
 * interrupt.  A signal that was not raised with DF=1 cannot pass: the handler
 * then does not run, or DF is clear after it returns. */
enum { FAULT = SIGSEGV, CALL = SIGUSR1, CALL2 = SIGUSR2 };
static struct {
    volatile int runs;
    int siginfo, nested, set_nt;      /* set by the test; nested: signal to raise, or 0 */
    unsigned long entry[2], resumed;  /* RFLAGS: at each entry, after the nested signal */
    int sig[2], bad_context, on_altstack, interrupted;
} h;
static uint8_t *guarded, *altstack;
#define ALTSTACK (16 * PG)

void on_signal(int sig);
__asm__(".text\n.globl on_signal\non_signal:\n\tpushfq\n\tpopq %rcx\n\tcld\n\tjmp on_signal_body\n");

/* Raise `sig` with DF=1; returns RFLAGS as seen right after the handler. */
static unsigned long raise_df(int sig)
{
    if (sig == FAULT) return store_df(guarded + 5, 0xEE);
    unsigned long fl;
    long ret = SYS_kill, pid = getpid();
    __asm__ volatile("std\n\tsyscall\n\t" READ_FLAGS("%1") "cld"
                     : "+a"(ret), "=&r"(fl) : "D"(pid), "S"((long)sig)
                     : "rcx", "r11", "memory", "cc");
    return ret == 0 ? fl : 0;
}

__attribute__((used)) void on_signal_body(int sig, siginfo_t *si, void *uc, unsigned long flags)
{
    int n = h.runs++;
    if (n > 1) _exit(101);
    h.sig[n] = sig;
    h.entry[n] = flags;
    h.on_altstack = (uint8_t *)&n >= altstack && (uint8_t *)&n < altstack + ALTSTACK;
    /* The context handed to the handler is the interrupted one: DF=1. */
    if (h.siginfo && (si->si_signo != sig
                      || !(((ucontext_t *)uc)->uc_mcontext.gregs[REG_EFL] & DF)))
        h.bad_context = 1;
    if (sig == FAULT && mprotect(guarded, PG, PROT_READ | PROT_WRITE)) _exit(101);
    if (n == 0 && h.nested) {
        h.resumed = raise_df(h.nested);
        /* The second handler has already run, not merely been left pending. */
        h.interrupted = h.runs == 2;
    }
    if (h.set_nt)
        __asm__ volatile("lea -128(%%rsp), %%rsp\n\tpushfq\n\torq $" NT ", (%%rsp)\n\tpopfq\n\t"
                         "lea 128(%%rsp), %%rsp" : : : "memory", "cc");
}

/* Reset the record, install the handler for all three signals and make the
 * page read-only. */
static int arm(int flags)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    memset(&h, 0, sizeof h);
    h.siginfo = flags & SA_SIGINFO;
    sa.sa_handler = on_signal;
    sa.sa_flags = flags;
    if (!guarded) guarded = anon(PG, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    if (mprotect(guarded, PG, PROT_READ | PROT_WRITE)) return fail("mprotect");
    fill(guarded, 1);
    if (sigaction(FAULT, &sa, NULL) || sigaction(CALL, &sa, NULL)
        || sigaction(CALL2, &sa, NULL) || mprotect(guarded, PG, PROT_READ))
        return fail("setup");
    return 0;
}

/* Every variant runs and prints what it saw, whether or not one failed. */
static int case_signal(void)
{
    static const struct { const char *name; int sig, flags, nested; } v[] = {
        { "fault", FAULT, 0, 0 },
        { "fault siginfo", FAULT, SA_SIGINFO, 0 },
        { "fault onstack", FAULT, SA_ONSTACK, 0 },
        { "call", CALL, 0, 0 },
        { "call siginfo", CALL, SA_SIGINFO, 0 },
        { "call onstack", CALL, SA_ONSTACK, 0 },
        { "call in call", CALL, SA_SIGINFO, CALL2 },
        { "fault in call", CALL, SA_SIGINFO, FAULT },
        { "call in fault", FAULT, SA_SIGINFO, CALL },
    };
    int bad = 0;
    altstack = anon(ALTSTACK, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    stack_t ss = { .ss_sp = altstack, .ss_size = ALTSTACK };
    if (sigaltstack(&ss, NULL)) return fail("sigaltstack");
    for (size_t i = 0; i < sizeof v / sizeof v[0]; i++) {
        if (arm(v[i].flags)) return 1;
        h.nested = v[i].nested;

        unsigned long after = raise_df(v[i].sig);

        int faulted = v[i].sig == FAULT || v[i].nested == FAULT, ok = 1;
        ok &= h.runs == 1 + !!v[i].nested && h.sig[0] == v[i].sig && h.sig[1] == v[i].nested;
        ok &= !(h.entry[0] & DF) && (after & DF) && !h.bad_context;
        ok &= !v[i].nested || (h.interrupted && !(h.entry[1] & DF) && (h.resumed & DF));
        ok &= guarded[5] == (faulted ? 0xEE : pat(0, 5)) && intact(guarded, 1, 5);
        printf("[ENTRY_DF] %s %s: runs=%d DF entry=%d", ok ? "ok" : "BAD", v[i].name,
               h.runs, !!(h.entry[0] & DF));
        if (v[i].nested)
            printf("/%d nested=%d resumed=%d", !!(h.entry[1] & DF), h.interrupted, !!(h.resumed & DF));
        /* Reported, not required: sigaltstack(2) is a stub in this kernel.  Once
         * it is implemented, h.on_altstack must become part of `ok`. */
        printf(" after=%d%s%s\n", !!(after & DF), h.bad_context ? " bad context" : "",
               v[i].flags & SA_ONSTACK && !h.on_altstack ? " (alternate stack not used)" : "");
        bad += !ok;
    }
    return bad ? fail("wrong direction flag or data, see the BAD lines") : 0;
}

/* A handler for a fault returns with RFLAGS.NT set.  NT is not privileged, and
 * SYSCALL clears only what IA32_FMASK names.  sigreturn(2) from a fault ends in
 * IRETQ, which raises #GP in ring 0 if NT is still set (Intel SDM Vol. 2A,
 * IRET, 64-bit mode exceptions), so a kernel that lets NT in stops here. */
static int case_nt(void)
{
    if (arm(0)) return 1;
    h.set_nt = 1;
    unsigned long after = raise_df(FAULT);
    if (h.runs != 1) return fail("the handler did not run once");
    if (guarded[5] != 0xEE || !intact(guarded, 1, 5)) return fail("wrong data after the handler");
    if (!(after & DF)) return fail("DF not restored by sigreturn");
    return 0;
}

int main(int argc, char **argv)
{
    static const struct { const char *name; int (*run)(void); } cases[] = {
        { "int80", case_int80 }, { "int2e", case_int2e }, { "signal", case_signal },
        { "nt", case_nt },       { "zero", case_zero },   { "cow", case_cow },
        { "spin", case_spin },
    };
    for (size_t i = 0; argc == 2 && i < sizeof cases / sizeof cases[0]; i++) {
        if (strcmp(argv[1], cases[i].name)) continue;
        int bad = cases[i].run();
        printf("[ENTRY_DF] %s %s%s%s\n", bad ? "FAIL" : "PASS", argv[1], bad ? ": " : "", why);
        fflush(stdout);
        return bad;
    }
    printf("[ENTRY_DF] FAIL: unknown case\n");
    fflush(stdout);
    return 102;
}
