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
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PG 4096UL
#define DF (1UL << 10)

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

/* int $0x80 with DF=1: the registers and DF come back as they were.  The call
 * is number 0, read(-1, NULL, 0), harmless whatever it returns.  No other call
 * is possible and no result can be checked while the gate has a defect of its
 * own: it takes the call number from the wrong stack slot, so every call is
 * number 0 whatever RAX holds, and it drops the result.  Once that is fixed,
 * this case should make a call with a known result, such as getpid. */
static int case_int80(void)
{
    unsigned long fl, bx = 0x1122334455667788ul, r12;
    long ret = 0, di = -1, si = 0, dx = 0;
    __asm__ volatile("movq %6, %%r12\n\tstd\n\tint $0x80\n\t" READ_FLAGS("%1") "cld\n\tmovq %%r12, %2"
                     : "+a"(ret), "=&r"(fl), "=&r"(r12), "+D"(di), "+S"(si), "+d"(dx)
                     : "b"(bx) : "r12", "memory", "cc");
    if (r12 != bx || di != -1 || si != 0 || dx != 0) return fail("a register changed");
    if (!(fl & DF)) return fail("DF lost across int 0x80");
    return 0;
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

/* A fault with DF=1 delivered to a user handler.  The handler's first
 * instructions record DF and clear it, so this case holds whatever the
 * kernel does with the flag on handler entry; the value is only printed. */
unsigned long handler_flags;
static uint8_t *guarded;
static volatile int handler_runs;
void on_segv(int sig);
__asm__(".text\n.globl on_segv\non_segv:\n\tpushfq\n\tpopq handler_flags(%rip)\n"
        "\tcld\n\tjmp on_segv_body\n");

__attribute__((used)) void on_segv_body(int sig)
{
    (void)sig;
    if (++handler_runs > 1 || mprotect(guarded, PG, PROT_READ | PROT_WRITE)) _exit(101);
}

static int case_signal(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_segv;
    guarded = anon(PG, PROT_READ | PROT_WRITE, MAP_PRIVATE);
    fill(guarded, 1);
    if (sigaction(SIGSEGV, &sa, NULL) || mprotect(guarded, PG, PROT_READ)) return fail("setup");
    unsigned long fl = store_df(guarded + 5, 0xEE);
    printf("[ENTRY_DF] info: signal handler entered with DF=%d\n", !!(handler_flags & DF));
    if (handler_runs != 1) return fail("the handler did not run once");
    if (guarded[5] != 0xEE || !intact(guarded, 1, 5)) return fail("wrong data after the handler");
    if (!(fl & DF)) return fail("DF not restored by sigreturn");
    return 0;
}

int main(int argc, char **argv)
{
    static const struct { const char *name; int (*run)(void); } cases[] = {
        { "int80", case_int80 }, { "int2e", case_int2e }, { "signal", case_signal },
        { "zero", case_zero },   { "cow", case_cow },     { "spin", case_spin },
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
