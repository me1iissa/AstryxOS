/* signal_loop_test.c — a fatal signal ends a program that makes no system calls.
 *
 * Compiled by scripts/create-data-disk.sh:
 *   musl-gcc -static -no-pie -O2 -pthread -o build/signal_loop_test \
 *            userspace/signal_loop_test.c
 * and run by the kernel test runner ("fatal signal ends a user-mode loop").
 * With the argument "spin" it writes one byte and loops, for the tests that
 * send the signal from the kernel.
 *
 * POSIX.1-2017 XSH 2.4.1 and signal(7): a signal that is neither blocked nor
 * ignored and has no handler takes its default action whatever the program is
 * doing.  Every loop here ends by itself after a time measured with RDTSC
 * (exit status 99), so a signal that is not acted on is a failure and no hang.
 *
 * The test kernel gives getpid(2) a side channel: getpid(CTL_MAGIC,
 * OP_SIGNAL_AT_FAULT, sig) posts `sig` to the caller while its next page fault
 * is being resolved.  Elsewhere (a Linux host) that case is left out.
 *
 * One "[SIGNAL_LOOP] PASS|FAIL <case>" line per case; the exit status is the
 * number of failed cases, 100 if there is no shared memory, or 101 if fork(2)
 * failed, which ends the test.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CTL_MAGIC          0x45584954524c53UL
#define OP_SIGNAL_AT_FAULT 6
#define ROUNDS   50
#define LIMIT_US 50000L              /* five timer ticks */
#define OUTLIVED 99
#define REGION   (64L << 20)

/* `alive`: RDTSC at the latest pass of a loop, so how long a loop ran on after
 * the signal is known apart from how soon its parent hears of the end. */
static struct { volatile int running, sent, after, handled; volatile unsigned long alive; } *sh;
static unsigned long tsc_per_ms = 1UL << 24;    /* "spin": 17 s at 1 GHz at most */
static int failures;

static unsigned long rdtsc(void) {
    unsigned lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return (unsigned long)hi << 32 | lo;
}

static void spin_ms(unsigned long ms) {
    unsigned long start = rdtsc(), now;
    do {
        now = rdtsc();
        if (sh) sh->alive = now;
    } while (now - start < ms * tsc_per_ms);
}

static long now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000L + ts.tv_nsec / 1000;
}

static void sleep_ms(long ms) {
    struct timespec ts = { 0, ms * 1000000L };
    nanosleep(&ts, NULL);
}

static void report(const char *name, int ok, const char *detail) {
    char buf[256];
    int n = snprintf(buf, sizeof buf, "[SIGNAL_LOOP] %s %s: %s\n", ok ? "PASS" : "FAIL", name, detail);
    if (n > 0) write(1, buf, (size_t)n);
    if (!ok) failures++;
}

/* The loops.  None makes a system call once it has counted itself running. */

static void loop_empty(void) {
    __sync_fetch_and_add(&sh->running, 1);
    spin_ms(1000);
    _exit(OUTLIVED);
}

static void *thread_loop(void *arg) { loop_empty(); return arg; }

static void loop_two_threads(void) {
    pthread_t t;
    if (pthread_create(&t, NULL, thread_loop, NULL) != 0) _exit(98);
    loop_empty();
}

static void loop_faults(void) {
    char *p = mmap(NULL, REGION, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) _exit(98);
    sh->running = 1;
    for (long i = 0; i < REGION; i += 4096) { p[i] = 1; sh->alive = rdtsc(); }
    spin_ms(1000);
    _exit(OUTLIVED);
}

/* The signal is posted inside the fault of the first store to the new page:
 * the store after it must not happen. */
static void loop_signal_at_fault(void) {
    volatile char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) _exit(98);
    sh->running = 1;
    syscall(SYS_getpid, CTL_MAGIC, OP_SIGNAL_AT_FAULT, SIGTERM);
    *p = 1;
    sh->after = 1;
    spin_ms(1000);
    _exit(OUTLIVED);
}

static void on_usr1(int sig) { (void)sig; sh->handled++; }

/* SIGTERM is blocked and SIGUSR1 has a handler: neither ends the loop, and
 * neither is lost. */
static void loop_not_fatal(void) {
    sigset_t term;
    sigemptyset(&term);
    sigaddset(&term, SIGTERM);
    sigprocmask(SIG_BLOCK, &term, NULL);
    signal(SIGUSR1, on_usr1);
    sh->running = 1;
    for (unsigned long start = rdtsc(); !sh->sent;)
        if (rdtsc() - start > 10000 * tsc_per_ms) _exit(98);
    spin_ms(60);
    sh->after = 1;
    getppid();
    sigprocmask(SIG_UNBLOCK, &term, NULL);
    _exit(OUTLIVED);
}

/* Returns the pid of a child that runs `loop`.  Never -1: the callers pass the
 * result to kill(2), where that means every process. */
static pid_t start(void (*loop)(void), int threads) {
    memset((void *)sh, 0, sizeof *sh);
    pid_t p = fork();
    if (p == 0) loop();
    if (p < 0) {
        report("fork", 0, strerror(errno));
        _exit(101);
    }
    while (sh->running < threads && waitpid(p, NULL, WNOHANG) == 0) sched_yield();
    return p;
}

static int by_time(const void *a, const void *b) {
    long x = *(const long *)a, y = *(const long *)b;
    return (x > y) - (x < y);
}

static void rounds(const char *name, void (*loop)(void), int threads, int sig) {
    long us[ROUNDS];
    long waited = 0;
    int ended = 0, in_time = 0, bad = 0, bad_status = 0;
    char d[200];
    for (int i = 0; i < ROUNDS && bad < 3; i++) {
        int st = -1;
        pid_t p = start(loop, threads);
        if (loop != loop_faults) sleep_ms(3);   /* well inside the loop */
        long t0 = now_us();
        unsigned long sent = rdtsc();
        kill(p, sig);
        waitpid(p, &st, 0);
        waited += now_us() - t0;
        unsigned long last = sh->alive;
        long t = last > sent ? (long)((last - sent) * 1000 / tsc_per_ms) : 0;
        if (WIFSIGNALED(st) && WTERMSIG(st) == sig) {
            us[ended++] = t;
            in_time += t <= LIMIT_US;
        } else {
            bad++;
            bad_status = st;
        }
    }
    qsort(us, ended, sizeof us[0], by_time);
    /* One round may be slow because the host does not run the virtual CPU;
     * that half of them are is not chance. */
    int ok = ended == ROUNDS && us[ROUNDS / 2] <= LIMIT_US;
    int n = snprintf(d, sizeof d, "%d/%d ended by the signal, %d within %ld ms: ran on for %ld us (median), "
                     "%ld us at most; wait returned after %ld us (mean)",
                     ended, ROUNDS, in_time, LIMIT_US / 1000, ended ? us[ended / 2] : -1, ended ? us[ended - 1] : -1,
                     ended ? waited / (ended + bad) : -1);
    if (bad) snprintf(d + n, sizeof d - n, "; outlived it: %d, status 0x%x", bad, bad_status);
    report(name, ok, d);
}

int main(int argc, char **argv) {
    char d[96];
    int st = -1;
    if (argc > 1 && strcmp(argv[1], "spin") == 0) {
        write(1, "r", 1);
        spin_ms(1000);
        _exit(OUTLIVED);
    }
    sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) return 100;
    long us = now_us();
    unsigned long tsc = rdtsc();
    sleep_ms(50);
    tsc = rdtsc() - tsc;
    tsc_per_ms = tsc * 1000 / (unsigned long)(now_us() - us);

    rounds("empty loop, SIGKILL", loop_empty, 1, SIGKILL);
    rounds("empty loop, SIGINT", loop_empty, 1, SIGINT);
    rounds("empty loop, SIGTERM", loop_empty, 1, SIGTERM);
    rounds("two looping threads, SIGKILL", loop_two_threads, 2, SIGKILL);
    rounds("loop of page faults, SIGKILL", loop_faults, 1, SIGKILL);

    struct utsname u;
    if (uname(&u) == 0 && strstr(u.version, "Astryx")) {
        pid_t p = start(loop_signal_at_fault, 1);
        waitpid(p, &st, 0);
        snprintf(d, sizeof d, "status 0x%x, ran on after the fault: %d", st, sh->after);
        report("SIGTERM during a page fault", WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM && !sh->after, d);
    }

    pid_t p = start(loop_not_fatal, 1);
    kill(p, SIGUSR1);
    kill(p, SIGTERM);
    sh->sent = 1;
    waitpid(p, &st, 0);
    snprintf(d, sizeof d, "status 0x%x, loop finished: %d, handler ran: %d", st, sh->after, sh->handled);
    report("blocked and handled signals leave the loop alone", WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM
           && sh->after && sh->handled == 1, d);
    return failures;
}
