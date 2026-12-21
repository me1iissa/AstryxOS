/* timerfd_poll_test.c — timerfd wake-ups through poll(2) and epoll_wait(2).
 *
 * Compiled by scripts/create-data-disk.sh:
 *   musl-gcc -static -no-pie -O2 -o build/timerfd_poll_test userspace/timerfd_poll_test.c
 * and run by the kernel test runner ("timerfd poll/epoll wake-ups (userspace)").
 *
 * A periodic CLOCK_MONOTONIC timerfd (timerfd_create(2), timerfd_settime(2))
 * is waited on ROUNDS times with poll(2) and then with epoll_wait(2).  Each
 * round must report the fd readable, read(2) must return a non-zero 8-byte
 * expiration count, and the wake must arrive well before the kernel's 1 s
 * poll re-scan floor (so it came from the expiry itself, not the fallback).
 * Over a whole run the counts read must add up to the number of periods that
 * elapsed: nothing lost, nothing counted twice.
 *
 * A child process keeps the kernel's poll and scheduler paths busy meanwhile
 * (short-timeout poll(2) calls and sched_yield(2)), so timer ticks also land
 * while those paths hold their locks.
 *
 * It also checks that bad itimerspec pointers are EFAULT.
 *
 * One "[TIMERFD_POLL] PASS|FAIL <case>" line per case; the exit status is the
 * number of failed cases (0 = all passed).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PERIOD_MS 20
#define ROUNDS    40
#define LATE_MS   500 /* half the kernel's 1 s poll re-scan floor */

static int failures;

static void report(const char *name, int ok, const char *detail) {
    char buf[256];
    int n = snprintf(buf, sizeof buf, "[TIMERFD_POLL] %s %s%s%s\n",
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

/* The parent holds the only write end of the pipe, so the child sees POLLHUP
 * as soon as the parent is gone for any reason (normal exit, a signal, the
 * runner's kill on timeout): the churn never outlives the test. */
static void churn(int rd, pid_t parent) {
    struct pollfd p = { rd, POLLIN, 0 };
    for (;;) {
        if (poll(&p, 1, 1) > 0 && (p.revents & (POLLHUP | POLLERR))) return;
        if (getppid() != parent) return;
        sched_yield();
    }
}

/* timerfd_settime(2) / timerfd_gettime(2) ERRORS: an itimerspec pointer that
 * is unmapped, inaccessible or read-only is EFAULT, never a kernel fault. */
static void bad_pointers(void) {
    char detail[160];
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    long pg = sysconf(_SC_PAGESIZE);
    char *none = mmap(NULL, (size_t)pg, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *ro   = mmap(NULL, (size_t)pg, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    char *gone = mmap(NULL, (size_t)pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (fd < 0 || none == MAP_FAILED || ro == MAP_FAILED || gone == MAP_FAILED
        || munmap(gone, (size_t)pg) != 0) {
        report("bad itimerspec pointers are EFAULT", 0, "setup failed");
        return;
    }
    struct itimerspec ok = { { 0, 0 }, { 5, 0 } };
#define EF(call) ((call) == -1 && errno == EFAULT)
    int r1 = EF(timerfd_settime(fd, 0, (const struct itimerspec *)gone, NULL));
    int r2 = EF(timerfd_settime(fd, 0, (const struct itimerspec *)none, NULL));
    int r3 = EF(timerfd_gettime(fd, (struct itimerspec *)ro));
    int r4 = EF(timerfd_gettime(fd, (struct itimerspec *)gone));
    int r5 = EF(timerfd_settime(fd, 0, &ok, (struct itimerspec *)ro));
#undef EF
    snprintf(detail, sizeof detail,
             "settime unmapped=%d prot_none=%d gettime read_only=%d unmapped=%d old_value read_only=%d",
             r1, r2, r3, r4, r5);
    report("bad itimerspec pointers are EFAULT", r1 && r2 && r3 && r4 && r5, detail);
    munmap(none, (size_t)pg);
    munmap(ro, (size_t)pg);
    close(fd);
}

static void run(const char *name, int use_epoll) {
    char detail[160];
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    if (fd < 0) { report(name, 0, "timerfd_create failed"); return; }
    int ep = -1;
    if (use_epoll) {
        struct epoll_event ev = { .events = EPOLLIN, .data.fd = fd };
        ep = epoll_create1(0);
        if (ep < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) != 0) {
            report(name, 0, "epoll setup failed");
            close(fd);
            return;
        }
    }
    struct itimerspec its = { { 0, PERIOD_MS * 1000000L }, { 0, PERIOD_MS * 1000000L } };
    long t0 = now_ms();
    if (timerfd_settime(fd, 0, &its, NULL) != 0) {
        report(name, 0, "timerfd_settime failed");
        return;
    }
    uint64_t total = 0, n;
    long worst = 0;
    int late = 0, bad = 0;
    for (int i = 0; i < ROUNDS; i++) {
        int r;
        if (use_epoll) {
            struct epoll_event out;
            r = epoll_wait(ep, &out, 1, 5000);
        } else {
            struct pollfd p = { fd, POLLIN, 0 };
            r = poll(&p, 1, 5000);
        }
        long woke = now_ms();
        if (r != 1 || read(fd, &n, sizeof n) != (ssize_t)sizeof n || n == 0) {
            bad++;
            continue;
        }
        total += n;
        /* The total-th expiration was due at t0 + total * PERIOD_MS. */
        long lat = woke - (t0 + (long)total * PERIOD_MS);
        if (lat > worst) worst = lat;
        if (lat > LATE_MS) late++;
    }
    /* Collect whatever expired since the last read, then compare the total
     * with the periods elapsed (tick granularity: allow two periods). */
    if (read(fd, &n, sizeof n) == (ssize_t)sizeof n) total += n;
    long periods = (now_ms() - t0) / PERIOD_MS;
    int count_ok = (long)total <= periods + 2 && (long)total + 2 >= periods;
    snprintf(detail, sizeof detail,
             "rounds=%d not-ready=%d late=%d worst=%ldms total=%llu periods=%ld",
             ROUNDS, bad, late, worst, (unsigned long long)total, periods);
    report(name, bad == 0 && late == 0 && count_ok, detail);
    if (ep >= 0) close(ep);
    close(fd);
}

int main(void) {
    int p[2];
    if (pipe(p) != 0) { report("setup", 0, "pipe failed"); return 1; }
    pid_t parent = getpid();
    pid_t child = fork();
    if (child == 0) { close(p[1]); churn(p[0], parent); _exit(0); }
    if (child < 0) report("setup", 0, "fork failed");
    close(p[0]);
    bad_pointers();
    run("poll wakes on each expiry", 0);
    run("epoll_wait wakes on each expiry", 1);
    if (child > 0) {
        kill(child, SIGKILL);
        waitpid(child, NULL, 0);
    }
    return failures;
}
