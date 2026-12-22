/* exit_release_test.c — a terminated child is waitable only once its memory
 * is released, and it terminates exactly once.
 *
 * Compiled by scripts/create-data-disk.sh:
 *   musl-gcc -static -no-pie -O2 -pthread -o build/exit_release_test \
 *            userspace/exit_release_test.c
 * and run by the kernel test runner ("exit releases memory before wait
 * reports it"), which afterwards checks the kernel's own per-process counts.
 *
 * POSIX.1-2017 _exit() / wait(): the status a parent collects is the one the
 * process terminated with, reported once, with one SIGCHLD.  When wait4()
 * returns the child, sysinfo(2) freeram must already include its pages.
 *
 * The test kernel gives getpid(2) a side channel for descendants of the test:
 * getpid(CTL_MAGIC, op, arg).  OP_HOLD makes an exiting child sleep a few ticks
 * just before its address space is released, so the parent's poll runs in that
 * window even on one CPU.  OP_GROUP_EXIT ends the caller's process with status
 * `arg` the way a sibling thread's exit_group(2) on another CPU does, while the
 * caller is still inside its system call.
 *
 * One "[EXIT_RELEASE] PASS|FAIL <case>" line per case; the exit status is the
 * number of failed cases.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CTL_MAGIC     0x45584954524c53UL
#define OP_HOLD       1
#define OP_GROUP_EXIT 2
#define PAGE          4096L
#define MAP_PAGES     2048L          /* 8 MiB per child */
#define TOLERANCE     512L           /* kernel stacks, page tables, others */

static int failures;
static volatile int sibling_up;

static long ctl(long op, long arg) { return syscall(SYS_getpid, CTL_MAGIC, op, arg); }

static void report(const char *name, int ok, const char *detail) {
    char buf[256];
    int n = snprintf(buf, sizeof buf, "[EXIT_RELEASE] %s %s%s%s\n",
                     ok ? "PASS" : "FAIL", name, ok ? "" : " : ", ok ? "" : detail);
    if (n > 0) write(1, buf, (size_t)n);
    if (!ok) failures++;
}

static long free_pages(void) {
    struct sysinfo si;
    if (sysinfo(&si) != 0) return -1;
    return (long)(si.freeram * si.mem_unit / PAGE);
}

static void sleep_ms(long ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

static void touch_mapping(void) {
    char *p = mmap(NULL, MAP_PAGES * PAGE, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) _exit(120);
    for (long i = 0; i < MAP_PAGES; i++) p[i * PAGE] = 1;
}

static void *spin_in_syscalls(void *arg) {
    sibling_up = 1;
    for (;;) syscall(SYS_getppid);
    return arg;
}

static void *exit_group_6(void *arg) {
    sibling_up = 1;
    syscall(SYS_exit_group, 6);
    return arg;
}

static void start_sibling(void *(*fn)(void *)) {
    pthread_t t;
    if (pthread_create(&t, NULL, fn, NULL) != 0) _exit(121);
    while (!sibling_up) sched_yield();
}

/* How a child of poll_case() ends. */
enum how { BY_EXIT_GROUP, BY_EXIT, BY_SIGKILL, BY_SIGKILL_THREADED };

static void child_body(enum how how) {
    touch_mapping();
    if (how == BY_EXIT_GROUP) syscall(SYS_exit_group, 7);
    if (how == BY_EXIT) syscall(SYS_exit, 7);
    if (how == BY_SIGKILL_THREADED) start_sibling(spin_in_syscalls);
    kill(getpid(), SIGKILL);
    for (;;) sched_yield();
}

/* Poll wait4(WNOHANG) in a tight loop; when it returns the child, its pages
 * must already be free again. */
static void poll_case(const char *name, enum how how, int rounds, int hold) {
    char d[160] = "";
    int bad = 0;
    ctl(OP_HOLD, hold);
    for (int i = 0; i < rounds; i++) {
        long before = free_pages();
        pid_t p = fork(), r;
        int st = -1;
        if (p == 0) child_body(how);
        while ((r = wait4(p, &st, WNOHANG, NULL)) == 0) sched_yield();
        long missing = before - free_pages();
        int st_ok = how >= BY_SIGKILL ? WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL
                                      : WIFEXITED(st) && WEXITSTATUS(st) == 7;
        if ((r != p || !st_ok || missing > TOLERANCE) && bad++ == 0)
            snprintf(d, sizeof d, "round %d: wait4=%d (child %d) status=0x%x, "
                     "%ld pages still in use at the reap", i, (int)r, (int)p, st, missing);
    }
    ctl(OP_HOLD, 0);
    if (bad) snprintf(d + strlen(d), sizeof d - strlen(d), " [%d/%d rounds]", bad, rounds);
    report(name, bad == 0, d);
}

/* Fork children running `body`, give a second exit time to do damage, then
 * accept wait status `a` or `b`. */
static void status_case(const char *name, void (*body)(void), int rounds, int a, int b) {
    char d[160] = "";
    int bad = 0;
    for (int i = 0; i < rounds; i++) {
        int st = -1;
        pid_t p = fork();
        if (p == 0) { body(); _exit(99); }
        sleep_ms(60);
        pid_t r = waitpid(p, &st, 0);
        if ((r != p || !WIFEXITED(st) || (WEXITSTATUS(st) != a && WEXITSTATUS(st) != b))
            && bad++ == 0)
            snprintf(d, sizeof d, "round %d: waitpid=%d (child %d) status=0x%x, "
                     "want exit %d", i, (int)r, (int)p, st, a);
    }
    if (bad) snprintf(d + strlen(d), sizeof d - strlen(d), " [%d/%d rounds]", bad, rounds);
    report(name, bad == 0, d);
}

static void body_sibling_in_syscall(void) {
    start_sibling(spin_in_syscalls);
    sleep_ms(2);
    syscall(SYS_exit_group, 5);
}

static void body_killed_in_syscall(void) { ctl(OP_GROUP_EXIT, 5); }

static void body_two_group_exits(void) {
    start_sibling(exit_group_6);
    syscall(SYS_exit_group, 5);
}

static int vfork_child(void *arg) {
    (void)arg;
    _exit(3);
}

/* A vfork-style child (the clone(2) flags posix_spawn() uses) runs on its
 * parent's pages: its exit must not free them. */
static void case_vfork(void) {
    static char stack[16384] __attribute__((aligned(16)));
    /* The test kernel's clone diagnostics read 8 KiB above the caller's stack
     * pointer; keep that much of the stack mapped above this frame. */
    volatile char headroom[12288];
    headroom[0] = headroom[sizeof headroom - 1] = 0;
    char d[160] = "";
    unsigned char *p = mmap(NULL, 64 * PAGE, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    int bad = p == MAP_FAILED;
    for (int i = 0; !bad && i < 5; i++) {
        memset(p, 0xA0 + i, 64 * PAGE);
        int st = -1;
        pid_t c = clone(vfork_child, stack + sizeof stack,
                        CLONE_VM | CLONE_VFORK | SIGCHLD, NULL);
        pid_t r = waitpid(c, &st, 0);
        for (long k = 0; k < 64 * PAGE; k += 511) bad |= p[k] != 0xA0 + i;
        bad |= r != c || !WIFEXITED(st) || WEXITSTATUS(st) != 3;
        if (bad) snprintf(d, sizeof d, "round %d: waitpid=%d status=0x%x or parent page changed",
                          i, (int)r, st);
    }
    report("vfork child leaves its parent's memory alone", !bad, d);
}

/* Parent and child end at about the same time (either order). */
static void body_orphan(void) {
    if (fork() == 0) { touch_mapping(); syscall(SYS_exit_group, 0); }
    sleep_ms(5);
    ctl(OP_HOLD, 0);
    syscall(SYS_exit_group, 5);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    poll_case("exit_group, polled", BY_EXIT_GROUP, 40, 0);
    poll_case("exit of the last thread, polled", BY_EXIT, 40, 0);
    poll_case("exit_group, release delayed", BY_EXIT_GROUP, 5, 1);
    poll_case("exit of the last thread, release delayed", BY_EXIT, 5, 1);
    poll_case("SIGKILL, release delayed", BY_SIGKILL, 5, 1);
    poll_case("SIGKILL with a second thread", BY_SIGKILL_THREADED, 5, 0);
    status_case("exit_group while a sibling is in a system call",
                body_sibling_in_syscall, 15, 5, 5);
    status_case("thread killed inside its system call", body_killed_in_syscall, 5, 5, 5);
    status_case("two threads call exit_group", body_two_group_exits, 15, 5, 6);
    case_vfork();
    ctl(OP_HOLD, 1);
    status_case("parent and child exit together", body_orphan, 4, 5, 5);
    ctl(OP_HOLD, 0);
    return failures;
}
