/* wait_deadline_test.c — a wait ends only by its event or at its deadline.
 *
 * Compiled by scripts/create-data-disk.sh (musl, static) and run by the
 * kernel test runner as /disk/bin/wait_deadline_test CASE.  In every case but
 * "short" and "past" the runner makes the waiting thread runnable STRAYS times
 * without its event ("stray wake-ups").  None of them may be visible here.
 *
 *   sleep    nanosleep(2) of 300 ms: with no signal it returns when at least
 *            that time has elapsed.
 *   abs      clock_nanosleep(2) with TIMER_ABSTIME: the request is a time on
 *            the clock, here CLOCK_MONOTONIC now + 300 ms.
 *   untimed  futex(2) FUTEX_WAIT without a time-out ends with 0 at the
 *            FUTEX_WAKE and never with ETIMEDOUT.  The futex word changes
 *            during the wait: it is compared once, when the wait begins.
 *   timed    FUTEX_WAIT with a 300 ms time-out ends with ETIMEDOUT, no sooner.
 *   requeue  a waiter moved by FUTEX_REQUEUE stays a waiter of the second
 *            futex: a wake there reaches it, and one on the first does not.
 *   shared   the same for a futex in memory that processes share, moved by
 *            another process, which has exited before the stray wake-ups.
 *   short    intervals about the size of the timer tick and well below it are
 *            not cut short either.
 *   past     an absolute time that has passed ends the call at once, on both
 *            clocks; EINVAL and EFAULT as in clock_nanosleep(2).
 *
 * In "untimed", "requeue" and "shared" the waking side reads the pipe at fd
 * HOLD_RD: the runner writes one byte when the waiter waits, and one after the
 * wake-ups.
 *
 * Prints "[WAIT_DEADLINE] PASS|FAIL <case>: ..."; exit status 0 or 1.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* futex(2); musl has no <linux/futex.h>. */
#define FUTEX_WAIT         0
#define FUTEX_WAKE         1
#define FUTEX_REQUEUE      3
#define FUTEX_PRIVATE_FLAG 128

#define HOLD_RD 10
#define HOLD_WR 11
#define MS      1000000LL
#define WAIT_MS 300

/* Two futex words on pages of their own. */
static struct { volatile uint32_t word; char pad[4092]; } fut[2] __attribute__((aligned(4096)));
static volatile int woken;     /* set right before the wake that ends the wait */
static volatile int early;     /* the waiter came back before that */
static int private = FUTEX_PRIVATE_FLAG;    /* 0 in "shared" */
static long wait_ret;
static int  wait_errno;

static long long now_ns(clockid_t clock) {
    struct timespec ts;
    clock_gettime(clock, &ts);
    return ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static struct timespec to_ts(long long ns) {
    return (struct timespec){ .tv_sec = ns / 1000000000LL, .tv_nsec = ns % 1000000000LL };
}

/* The bare calls: the C library would hide the details looked at here. */
static long futex(volatile uint32_t *word, int op, uint32_t val, const void *arg4, volatile uint32_t *word2) {
    return syscall(SYS_futex, word, op | private, val, arg4, word2, 0);
}
static long clock_sleep(long clock, long flags, const struct timespec *req) {
    return syscall(SYS_clock_nanosleep, clock, flags, req, NULL);
}

static int verdict(const char *name, int ok, long ret, int err, long long ns) {
    printf("[WAIT_DEADLINE] %s %s: ret=%ld errno=%d after %lld us\n",
           ok ? "PASS" : "FAIL", name, ret, ret < 0 ? err : 0, ns / 1000);
    return !ok;
}

static void *waiter(void *unused) {
    (void)unused;
    wait_ret = futex(&fut[0].word, FUTEX_WAIT, 0, NULL, NULL);
    wait_errno = errno;
    early = !woken;
    return NULL;
}

static int wait_for_wake(const char *name, int requeue) {
    pthread_t t;
    char b;
    long moved = 0, first = 0, second;
    long long start = now_ns(CLOCK_MONOTONIC);
    if (pthread_create(&t, NULL, waiter, NULL) != 0 || read(HOLD_RD, &b, 1) != 1) return 1;
    if (requeue) moved = futex(&fut[0].word, FUTEX_REQUEUE, 0, (void *)1L, &fut[1].word);
    fut[0].word = 1;
    if (read(HOLD_RD, &b, 1) != 1) return 1;
    if (requeue) first = futex(&fut[0].word, FUTEX_WAKE, 1, NULL, NULL);
    woken = 1;
    second = futex(&fut[requeue].word, FUTEX_WAKE, 1, NULL, NULL);
    pthread_join(t, NULL);
    printf("[WAIT_DEADLINE] %s: requeue call=%ld, wake on the first=%ld, last wake=%ld, back early=%d\n",
           name, moved, first, second, early);
    return verdict(name, !early && wait_ret == 0 && moved >= 0 && first == 0 && second == 1,
                   wait_ret, wait_errno, now_ns(CLOCK_MONOTONIC) - start);
}

/* The main thread waits.  A child process wakes it, and a grandchild moves it to
 * the second futex.  A process that ends early or wrongly exits non-zero. */
static int shared_requeue(const char *name) {
    struct { volatile uint32_t word; char pad[4092]; } *sh =
        mmap(NULL, 3 * sizeof *sh, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    char b;
    int st;
    if (sh == MAP_FAILED) return 1;
    for (int i = 0; i < 3; i++) sh[i].word = 0;     /* present before the fork */
    private = 0;

    long long start = now_ns(CLOCK_MONOTONIC);
    pid_t waker = fork();
    if (waker < 0) return 1;
    if (waker == 0) {
        pid_t mover = fork();
        if (mover == 0) {
            if (read(HOLD_RD, &b, 1) != 1) _exit(1);
            _exit(futex(&sh[0].word, FUTEX_REQUEUE, 0, (void *)1L, &sh[1].word) < 0);
        }
        int moved = mover > 0 && waitpid(mover, &st, 0) == mover && st == 0;
        if (read(HOLD_RD, &b, 1) != 1) _exit(1);
        long first = futex(&sh[0].word, FUTEX_WAKE, 1, NULL, NULL);
        sh[2].word = 1;
        long second = futex(&sh[1].word, FUTEX_WAKE, 1, NULL, NULL);
        printf("[WAIT_DEADLINE] %s: moved=%d, wake on the first=%ld, last wake=%ld\n",
               name, moved, first, second);
        _exit(!(moved && first == 0 && second == 1));
    }
    long ret = futex(&sh[0].word, FUTEX_WAIT, 0, NULL, NULL);
    int err = errno;
    int back_early = !sh[2].word;
    int waker_ok = waitpid(waker, &st, 0) == waker && st == 0;
    return verdict(name, ret == 0 && !back_early && waker_ok, ret, err, now_ns(CLOCK_MONOTONIC) - start);
}

static int short_waits(void) {
    static const long long lengths[] = { 200000, 1 * MS, 10 * MS, 25 * MS };
    int bad = 0;
    for (unsigned i = 0; i < sizeof lengths / sizeof *lengths; i++) {
        int cut = 0;
        long long least = 1LL << 62;
        for (int n = 0; n < 20; n++) {
            struct timespec req = to_ts(lengths[i]);
            long long start = now_ns(CLOCK_MONOTONIC);
            long ret = syscall(SYS_nanosleep, &req, NULL);
            long long ns = now_ns(CLOCK_MONOTONIC) - start;
            if (ret != 0 || ns < lengths[i]) cut++;
            if (ns < least) least = ns;
        }
        printf("[WAIT_DEADLINE] %s short: %lld us asked, shortest %lld us, %d of 20 cut short\n",
               cut ? "FAIL" : "PASS", lengths[i] / 1000, least / 1000, cut);
        bad += cut;
    }
    return bad != 0;
}

static int past(void) {
    static const clockid_t clocks[] = { CLOCK_REALTIME, CLOCK_MONOTONIC };
    struct timespec bad_ns = { .tv_sec = 0, .tv_nsec = 1000000000L }, zero = { 0, 0 };
    int bad = 0;
    for (int i = 0; i < 2; i++) {
        struct timespec req = to_ts(now_ns(clocks[i]) - 2000 * MS);
        long long start = now_ns(CLOCK_MONOTONIC);
        long ret = clock_sleep(clocks[i], TIMER_ABSTIME, &req);
        int err = errno;
        long long ns = now_ns(CLOCK_MONOTONIC) - start;
        bad += verdict(i ? "past (monotonic)" : "past (realtime)", ret == 0 && ns < 1000 * MS, ret, err, ns);
    }
    long ret = clock_sleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &bad_ns);
    bad += verdict("past (tv_nsec too large)", ret == -1 && errno == EINVAL, ret, errno, 0);
    ret = clock_sleep(CLOCK_MONOTONIC, TIMER_ABSTIME, NULL);
    bad += verdict("past (no request)", ret == -1 && errno == EFAULT, ret, errno, 0);
    ret = clock_sleep(12345, 0, &zero);
    bad += verdict("past (no such clock)", ret == -1 && errno == EINVAL, ret, errno, 0);
    return bad != 0;
}

int main(int argc, char **argv) {
    const char *name = argc > 1 ? argv[1] : "";
    int fds[2];
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (pipe(fds) != 0 || dup2(fds[0], HOLD_RD) != HOLD_RD || dup2(fds[1], HOLD_WR) != HOLD_WR) return 1;

    struct timespec rel = to_ts(WAIT_MS * MS);
    long long start = now_ns(CLOCK_MONOTONIC);
    long ret;
    if (!strcmp(name, "untimed")) return wait_for_wake(name, 0);
    if (!strcmp(name, "requeue")) return wait_for_wake(name, 1);
    if (!strcmp(name, "shared")) return shared_requeue(name);
    if (!strcmp(name, "short")) return short_waits();
    if (!strcmp(name, "past")) return past();
    if (!strcmp(name, "sleep")) {
        ret = syscall(SYS_nanosleep, &rel, NULL);
    } else if (!strcmp(name, "abs")) {
        struct timespec at = to_ts(start + WAIT_MS * MS);
        ret = clock_sleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &at);
    } else if (!strcmp(name, "timed")) {
        ret = futex(&fut[0].word, FUTEX_WAIT, 0, &rel, NULL);
    } else {
        return 1;
    }
    int err = errno;
    long long ns = now_ns(CLOCK_MONOTONIC) - start;
    int ended = strcmp(name, "timed") ? ret == 0 : ret == -1 && err == ETIMEDOUT;
    return verdict(name, ended && ns >= WAIT_MS * MS, ret, err, ns);
}
