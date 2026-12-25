/*
 * segment_test.c: selectors that name the local descriptor table.
 *
 * Run by the kernel test runner as /disk/bin/segment_test NCPUS.  This kernel has
 * no LDT, so loading such a selector must raise #GP (Intel SDM Vol. 2A, LLDT and
 * MOV), which a program sees as SIGSEGV, and LAR, LSL, VERR and VERW must
 * report it as not accessible.  Each CPU has its own LDTR, so every CPU has to run
 * every kind of access.
 */
#define _GNU_SOURCE
#include <cpuid.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const unsigned short sel[] = { 0x4, 0x7, 0xf, 0x7ffc, 0x7fff, 0xffff };
enum { NSEL = sizeof sel / sizeof sel[0], LOADS = 5, QUERIES = 4, KINDS = LOADS + QUERIES, MAXCPU = 64 };
static const char *const kind[KINDS] = { "ds", "es", "fs", "gs", "ss", "lar", "lsl", "verr", "verw" };

/* Exit status of a child whose instruction did not fault. */
enum { REFUSED = 0, ACCEPTED = 1 };

static long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void child(int k, unsigned s, volatile unsigned *where)
{
    unsigned a, b, c, d;
    unsigned long out = 0;
    unsigned char zf = 0;
    long t0 = now_ms();
    while (now_ms() - t0 < 5) ;     /* long enough for the children to spread over the CPUs */
    __cpuid(1, a, b, c, d);         /* EBX[31:24]: initial APIC ID of this CPU */
    *where = b >> 24;
    switch (k) {
    case 0: __asm__ volatile("movw %w0, %%ds" : : "r"(s)); break;
    case 1: __asm__ volatile("movw %w0, %%es" : : "r"(s)); break;
    case 2: __asm__ volatile("movw %w0, %%fs" : : "r"(s)); break;
    case 3: __asm__ volatile("movw %w0, %%gs" : : "r"(s)); break;
    case 4: __asm__ volatile("movw %w0, %%ss" : : "r"(s)); break;
    case 5: __asm__ volatile("lar %2, %0\n\tsete %1" : "+r"(out), "=q"(zf) : "r"((unsigned long)s) : "cc"); break;
    case 6: __asm__ volatile("lsl %2, %0\n\tsete %1" : "+r"(out), "=q"(zf) : "r"((unsigned long)s) : "cc"); break;
    case 7: __asm__ volatile("verr %w1\n\tsete %0" : "=q"(zf) : "r"(s) : "cc"); break;
    case 8: __asm__ volatile("verw %w1\n\tsete %0" : "=q"(zf) : "r"(s) : "cc"); break;
    }
    _exit(k < LOADS || zf ? ACCEPTED : REFUSED);
}

int main(int argc, char **argv)
{
    int ncpu = argc == 2 ? atoi(argv[1]) : 0, failures = 0;
    static unsigned char seen[KINDS][MAXCPU];
    unsigned *where = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (ncpu < 1 || ncpu > MAXCPU || where == MAP_FAILED) {
        printf("[SEGMENT] FAIL setup\n[SEGMENT] done failures=1\n");
        return 1;
    }
    memset(where, 0, 4096);     /* present before the first fork, so shared */
    long t0 = now_ms();
    for (int k = 0; k < KINDS; k++) {
        int bad = 0, cpus = 0;
        /* All selectors, then again until every CPU has had this kind. */
        for (int round = 0; !bad && (round == 0 || (cpus < ncpu && now_ms() - t0 < 40000)); round++) {
            pid_t c[2 * MAXCPU];
            int n = 2 * ncpu < NSEL ? NSEL : 2 * ncpu;
            for (int i = 0; i < n; i++) {
                where[i] = MAXCPU;
                if ((c[i] = fork()) == 0) child(k, sel[i % NSEL], &where[i]);
            }
            for (int i = 0; i < n; i++) {
                int st = -1;
                if (c[i] < 0 || waitpid(c[i], &st, 0) != c[i]) { bad++; continue; }
                int ok = k < LOADS ? WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV : st == REFUSED << 8;
                if (!ok) {
                    printf("[SEGMENT] %s %#x: status %#x\n", kind[k], sel[i % NSEL], st);
                    bad++;
                } else if (where[i] < MAXCPU && !seen[k][where[i]]) {
                    seen[k][where[i]] = 1;
                    cpus++;
                }
            }
        }
        if (cpus < ncpu) bad++;
        printf("[SEGMENT] %s %s on %d of %d CPUs\n", bad ? "FAIL" : "PASS", kind[k], cpus, ncpu);
        failures += !!bad;
    }
    printf("[SEGMENT] done failures=%d\n", failures);
    fflush(stdout);
    return failures;
}
