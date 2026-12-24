/* map_fixed_test.c — mmap(MAP_FIXED) by one thread leaves the mappings of the
 * others alone.  Compiled by scripts/create-data-disk.sh (static, -pthread) and
 * run by the kernel test runner ("MAP_FIXED under load ...").
 *
 * POSIX.1-2017 mmap(): MAP_FIXED replaces the pages in the range the caller
 * names.  An address the system chose for another thread is that thread's, so a
 * replacement elsewhere must never take it away.  Five threads share one
 * address space for half a second:
 *   - one replaces its own region, writes it and reads it back;
 *   - two replace overlapping parts of a second region (every call succeeds);
 *   - two map at addresses the system chooses, write, check and unmap.
 * Then children do the same and exit in the middle of it.
 *
 * With one CPU the threads take turns and the kernel is not interrupted inside
 * mmap(), so the races need two.  Exit status: 0, or 1 if a call failed or
 * memory held a wrong value; a lost mapping ends the program with SIGSEGV.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PAGE   4096UL
#define PAGES  16UL
#define LEN    (PAGES * PAGE)
#define ANON   (MAP_PRIVATE | MAP_ANONYMOUS)

static char *own, *shared;
static volatile int stop;
static int bad, calls[5];

static char *map(void *at, unsigned long len, int fixed) {
    char *p = mmap(at, len, PROT_READ | PROT_WRITE, ANON | fixed, -1, 0);
    if (p == MAP_FAILED || (fixed && p != at)) {
        __atomic_add_fetch(&bad, 1, __ATOMIC_SEQ_CST);
        printf("[MAP_FIXED] FAIL mmap(%p, %#lx, %s) = %p errno=%d\n",
               at, len, fixed ? "MAP_FIXED" : "0", (void *)p, errno);
        return NULL;
    }
    return p;
}

/* Fresh memory reads as zero, then as what was written. */
static void use(volatile char *p, char mark) {
    int wrong = 0;
    for (unsigned long i = 0; i < PAGES; i++) wrong += p[i * PAGE] != 0;
    for (unsigned long i = 0; i < PAGES; i++) p[i * PAGE] = mark;
    for (unsigned long i = 0; i < PAGES; i++) wrong += p[i * PAGE] != mark;
    if (wrong) {
        __atomic_add_fetch(&bad, 1, __ATOMIC_SEQ_CST);
        printf("[MAP_FIXED] FAIL %d wrong bytes at %p\n", wrong, (void *)p);
    }
}

static void *worker(void *arg) {
    long id = (long)arg;
    while (!stop) {
        char *p;
        switch (id) {
        case 0:
            if ((p = map(own, LEN, MAP_FIXED))) use(p, 'o');
            break;
        case 1: case 2:
            if (!(p = map(shared + (id - 1) * LEN / 2, LEN, MAP_FIXED))) break;
            p[id == 1 ? 0 : LEN - PAGE] = 's';
            /* The part both replace may be gone again, so let the kernel write
             * there: a call that fails with EFAULT is no failure here. */
            for (int i = 0; i < 4; i++)
                if (getrandom(shared + LEN / 2 + i * PAGE, 1, 0) < 0 && errno != EFAULT) bad++;
            break;
        default:
            if ((p = map(NULL, LEN, 0))) { use(p, 'a' + id); munmap(p, LEN); }
        }
        calls[id]++;
    }
    return NULL;
}

static void run(pthread_t *t) {
    for (long i = 0; i < 5; i++)
        if (pthread_create(&t[i], NULL, worker, (void *)i)) bad++;
}

static void sleep_ms(long ms) {
    struct timespec ts = { 0, ms * 1000000L };
    nanosleep(&ts, NULL);
}

int main(void) {
    pthread_t t[5];
    setvbuf(stdout, NULL, _IONBF, 0);
    own = map(NULL, LEN, 0);
    shared = map(NULL, 2 * LEN, 0);
    if (!own || !shared) return 1;

    for (int i = 0; i < 8; i++) {
        pid_t pid = fork();
        if (pid == 0) { run(t); sleep_ms(20 + i); _exit(bad != 0); }
        int status = -1;
        if (pid < 0 || waitpid(pid, &status, 0) != pid || status != 0) {
            bad++;
            printf("[MAP_FIXED] FAIL child %d: status %#x\n", i, status);
        }
    }
    run(t);
    sleep_ms(500);
    stop = 1;
    for (int i = 0; i < 5; i++) pthread_join(t[i], NULL);
    printf("[MAP_FIXED] %s: calls %d %d %d %d %d\n", bad ? "FAIL" : "PASS",
           calls[0], calls[1], calls[2], calls[3], calls[4]);
    return bad != 0;
}
