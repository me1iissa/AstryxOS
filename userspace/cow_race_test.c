/* cow_race_test.c — two threads of a process that has just forked store to the
 * same pages at once.
 *
 * Compiled by scripts/create-data-disk.sh and run by the kernel test runner
 * ("threads that write the same pages right after fork").
 *
 * After fork(2) both processes have their own copy of the address space
 * (POSIX.1-2017 XSH fork), and the threads of the parent still share one: a
 * store by one thread must reach the other, and none may be lost, whichever
 * thread's fault gives the parent its own copy of the page.  The two threads
 * run on two CPUs if there are two; with one CPU they only take turns.
 *
 * One "[COW_RACE] PASS|FAIL <case>" line per case; the exit status is the
 * number of failed cases.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGES      64
#define WORDS      512                  /* 8-byte words in a page */
#define MAX_ROUNDS 400
#define MIN_ROUNDS 10
#define LIMIT_NS   5000000000L
#define COST_PAGES 512
#define COST_RUNS  20

enum { AT_FORK, THREAD0, THREAD1 };     /* the words used in each page */

static volatile unsigned long *mem;
static volatile int go, ready, done;
static long changed;                    /* pages whose AT_FORK word was wrong */
static int failures;

static unsigned long tag(int round, int page, int word) {
    return 0xC0DE000000000000UL | (unsigned long)round << 24 | (unsigned long)page << 4 | word;
}

static long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000000L + ts.tv_nsec;
}

static void write_pages(int round, int word) {
    for (int p = 0; p < PAGES; p++) {
        mem[p * WORDS + word] = tag(round, p, word);
        if (mem[p * WORDS + AT_FORK] != tag(round, p, AT_FORK))
            __atomic_fetch_add(&changed, 1, __ATOMIC_RELAXED);
    }
}

static void *second_thread(void *arg) {
    for (int round = 1;; round++) {
        while (go != round && go >= 0) sched_yield();
        if (go < 0) return arg;
        ready = round;
        write_pages(round, THREAD1);
        done = round;
    }
}

static void report(const char *name, long bad, int rounds) {
    printf("[COW_RACE] %s %s: %ld bad in %d rounds of %d pages\n",
           bad ? "FAIL" : "PASS", name, bad, rounds, PAGES);
    if (bad) failures++;
}

/* The price of one write fault on a page that is read-only since fork() but no
 * longer shared.  Printed for information. */
static void fault_cost(void) {
    long best = 0;
    volatile unsigned long *m = mmap(NULL, COST_PAGES * 4096, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return;
    for (int run = 0; run < COST_RUNS; run++) {
        for (int p = 0; p < COST_PAGES; p++) m[p * WORDS] = run;
        pid_t pid = fork();
        if (pid == 0) _exit(0);
        if (pid < 0 || waitpid(pid, NULL, 0) != pid) return;
        long start = now_ns();
        for (int p = 0; p < COST_PAGES; p++) m[p * WORDS] = p;
        long each = (now_ns() - start) / COST_PAGES;
        if (run == 0 || each < best) best = each;
    }
    printf("[COW_RACE] a write fault on an unshared page takes %ld ns (best of %d)\n",
           best, COST_RUNS);
}

int main(void) {
    pthread_t thread;
    long lost[2] = { 0, 0 }, child_bad = 0;
    int rounds[2] = { 0, 0 }, round = 0;

    setvbuf(stdout, NULL, _IOLBF, 0);
    mem = mmap(NULL, PAGES * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED || pthread_create(&thread, NULL, second_thread, NULL) != 0) {
        printf("[COW_RACE] FAIL set-up\n[COW_RACE] done failures=1\n");
        return 1;
    }
    long start = now_ns();
    while (round < MAX_ROUNDS && (round < MIN_ROUNDS || now_ns() - start < LIMIT_NS)) {
        int fds[2], status = 0, ended = ++round & 1;    /* does the child end first? */
        char c;
        for (int p = 0; p < PAGES; p++)
            for (int w = AT_FORK; w <= THREAD1; w++)
                mem[p * WORDS + w] = w == AT_FORK ? tag(round, p, w) : 0;
        if (pipe(fds) != 0) break;
        pid_t pid = fork();
        if (pid == 0) {
            int bad = 0;
            close(fds[1]);
            if (!ended) (void)!read(fds[0], &c, 1);     /* until the parent has stored */
            for (int p = 0; p < PAGES; p++)
                bad |= mem[p * WORDS] != tag(round, p, AT_FORK)
                    || mem[p * WORDS + THREAD0] || mem[p * WORDS + THREAD1];
            _exit(bad);
        }
        if (pid < 0) { close(fds[0]); close(fds[1]); break; }
        if (ended) waitpid(pid, &status, 0);

        go = round;
        while (ready != round) sched_yield();
        write_pages(round, THREAD0);
        while (done != round) sched_yield();

        for (int p = 0; p < PAGES; p++)
            for (int w = AT_FORK; w <= THREAD1; w++)
                lost[ended] += mem[p * WORDS + w] != tag(round, p, w);
        rounds[ended]++;
        close(fds[1]);
        close(fds[0]);
        if (!ended) waitpid(pid, &status, 0);
        child_bad += status != 0;
    }
    go = -1;
    pthread_join(thread, NULL);

    if (rounds[0] + rounds[1] < MIN_ROUNDS) {
        printf("[COW_RACE] FAIL pipe or fork failed in round %d\n", round);
        failures++;
    }
    report("stores of two threads while the child has the pages", lost[0], rounds[0]);
    report("stores of two threads after the child has ended", lost[1], rounds[1]);
    report("data from before the fork, read during the stores", changed, rounds[0] + rounds[1]);
    report("pages of the child", child_bad, rounds[0] + rounds[1]);
    fault_cost();
    printf("[COW_RACE] done failures=%d\n", failures);
    return failures;
}
