/* clone_tid_test.c — a new thread finds its ID stored when it starts to run, and
 * its exit clears the ID and wakes a waiter however soon it comes.
 *
 * Compiled by scripts/create-data-disk.sh (static, -pthread) and run by the
 * kernel test runner ("clone stores thread IDs before the thread runs").
 *
 * clone(2): the CLONE_CHILD_SETTID store completes before clone returns control
 * to user space in the child.  Of CLONE_PARENT_SETTID it does not say in which
 * thread, but C libraries point that word at the field in which the new thread
 * looks up its own ID, so it must be there as early.
 * CLONE_CHILD_CLEARTID clears the word when the thread exits and does a
 * futex(2) wake on it.
 *
 * What the creator does after it has made the new thread runnable is normally
 * over before the thread gets to user mode, so an error in the order hardly ever
 * shows.  The test kernel's side channel, getpid(CTL_MAGIC, op, arg), turns that
 * round: after OP_HOLD_CREATOR the caller's next clone(CLONE_THREAD) stays in
 * the kernel, right behind that point, until the new thread has ended (5 s at
 * most; the kernel test fails if that time was needed).  OP_WAIT_ASLEEP returns
 * when every other thread of process `arg` is asleep.
 *
 * One "[CLONE_TID] PASS|FAIL <case>" line per case; the exit status is the
 * number of failed cases.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define CTL_MAGIC       0x45584954524c53UL
#define OP_WAIT_ASLEEP  4
#define OP_HOLD_CREATOR 7
#define THREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND \
                      | CLONE_THREAD | CLONE_SYSVSEM)
#define PAGE 0x1000UL
#define MAP_LEN (8 * PAGE)      /* the ID words, struct thread, the thread's stack */
#define FUTEX_WAIT 0            /* not private: the wake at thread exit is not */

struct thread {                 /* right below the stack it runs on */
    volatile int *parent_word, *child_word;
    int saw_parent, saw_child, id;
    volatile int ran;
};

static int failures;

static void ctl(long op, long arg) { syscall(SYS_getpid, CTL_MAGIC, op, arg); }

/* The new threads have no thread-local storage, so no errno: no libc calls. */
static inline long raw_syscall(long nr, long arg) {
    long ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(arg) : "rcx", "r11", "memory");
    return ret;
}

static void read_words(struct thread *t) {
    t->saw_parent = *t->parent_word;
    t->saw_child = *t->child_word;
    t->id = (int)raw_syscall(SYS_gettid, 0);
    t->ran = 1;
    raw_syscall(SYS_exit, 0);
}

static void exit_at_once(struct thread *t) {
    t->ran = 1;
    raw_syscall(SYS_exit, 0);
}

/* Create a thread that runs fn(t), with clone(2) or clone3(2), and come back when
 * it has ended. */
static long run_thread(int use_clone3, unsigned long flags,
                       void (*fn)(struct thread *), struct thread *t) {
    /* struct clone_args: flags, pidfd, child_tid, parent_tid, exit_signal,
     * stack, stack_size, tls. */
    unsigned long args[8] = { THREAD_FLAGS | flags, 0, (unsigned long)t->child_word,
                              (unsigned long)t->parent_word, 0,
                              (unsigned long)(t + 1), MAP_LEN - 2 * PAGE, 0 };
    ctl(OP_HOLD_CREATOR, 0);
    long ret = use_clone3 ? SYS_clone3 : SYS_clone;
    /* No call from here on: it could change the registers set below. */
    unsigned long a1 = use_clone3 ? (unsigned long)args : args[0];
    unsigned long a2 = use_clone3 ? sizeof args : args[5] + args[6];
    register volatile int *child_word __asm__("r10") = t->child_word;
    register unsigned long tls __asm__("r8") = 0;
    register void *start __asm__("r12") = (void *)fn;
    register void *arg __asm__("r13") = t;
    __asm__ volatile("syscall; test %%rax, %%rax; jnz 1f; mov %%r13, %%rdi; call *%%r12; 1:"
                     : "+a"(ret)
                     : "D"(a1), "S"(a2), "d"(t->parent_word), "r"(child_word), "r"(tls),
                       "r"(start), "r"(arg)
                     : "rcx", "r11", "memory");
    return ret;
}

static void report(const char *what, int use_clone3, int ok, const char *detail) {
    printf("[CLONE_TID] %s %s, %s: %s\n", ok ? "PASS" : "FAIL",
           use_clone3 ? "clone3" : "clone", what, detail);
    failures += !ok;
}

/* The words are in a page nobody has touched, so storing them has to provide it.
 * The rest must outlive a thread that the creator was wrongly not held for. */
static struct thread *new_thread(void) {
    char *map = mmap(NULL, MAP_LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED) _exit(100);
    struct thread *t = (struct thread *)(map + PAGE);
    t->parent_word = (int *)map;
    t->child_word = (int *)map + 1;
    return t;
}

static void settid_case(const char *what, int use_clone3, unsigned long flags) {
    struct thread *t = new_thread();
    char d[200];
    long ret = run_thread(use_clone3, flags, read_words, t);
    int ran = t->ran;
    int parent = flags & CLONE_PARENT_SETTID ? t->id : 0;
    int child = flags & CLONE_CHILD_SETTID ? t->id : 0;
    int ok = ran && ret > 0 && ret == t->id && t->saw_parent == parent && t->saw_child == child
             && *t->parent_word == parent && *t->child_word == child;
    snprintf(d, sizeof d, "returned %ld, thread %d read parent word %d, child word %d (want %d, %d);"
             " afterwards %d, %d%s", ret, t->id, t->saw_parent, t->saw_child, parent, child,
             *t->parent_word, *t->child_word, ran ? "" : "; THE THREAD HAD NOT RUN");
    report(what, use_clone3, ok, d);
}

static volatile int waiting;

static void *wait_for_clear(void *word) {
    struct timespec limit = { 5, 0 };
    waiting = 1;
    return (void *)(long)(syscall(SYS_futex, word, FUTEX_WAIT, 1, &limit) ? errno : 0);
}

static void cleartid_case(int use_clone3) {
    struct thread *t = new_thread();
    char d[200];
    pthread_t waiter;
    void *err;
    *t->child_word = 1;
    waiting = 0;
    if (pthread_create(&waiter, NULL, wait_for_clear, (void *)t->child_word)) _exit(101);
    while (!waiting) sched_yield();
    ctl(OP_WAIT_ASLEEP, getpid());
    long ret = run_thread(use_clone3, CLONE_CHILD_CLEARTID, exit_at_once, t);
    int ran = t->ran, word = *t->child_word;
    pthread_join(waiter, &err);
    snprintf(d, sizeof d, "returned %ld, word %d (want 0), waiter's futex errno %ld (want 0; %d = "
             "never woken, %d = it was too late to wait)%s", ret, word, (long)err, ETIMEDOUT, EAGAIN,
             ran ? "" : "; THE THREAD HAD NOT RUN");
    report("CHILD_CLEARTID, exit at once", use_clone3, ran && ret > 0 && word == 0 && err == NULL, d);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    for (int clone3 = 0; clone3 < 2; clone3++) {
        settid_case("PARENT_SETTID", clone3, CLONE_PARENT_SETTID);
        settid_case("CHILD_SETTID", clone3, CLONE_CHILD_SETTID);
        settid_case("both", clone3, CLONE_PARENT_SETTID | CLONE_CHILD_SETTID);
        cleartid_case(clone3);
    }
    return failures;
}
