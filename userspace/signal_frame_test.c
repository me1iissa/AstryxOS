/* signal_frame_test.c — a handler frame on any page the program may write to.
 *
 * Built by scripts/create-data-disk.sh as a static musl program; run by the
 * kernel test runner ("signal frame on an untouched or shared stack page") once
 * per case, `signal_frame_test CASE`.  Exit status 0 = passed.
 *
 * POSIX.1-2017 XSH 2.4.3: a caught signal runs the handler.  The kernel stores
 * the interrupted context on the user stack first, and may give up only if the
 * program itself could not have written there.  A stack page that was never
 * touched, or is still shared after fork(2), is not such a page.  When the frame
 * really cannot be stored or read back, the process is terminated by SIGSEGV,
 * caught or blocked or not (signal(7), sigreturn(2)).
 *
 * The signals are raised by one kill(2) made with the stack pointer moved to a
 * chosen place, and nothing is stored there first, so that the frame is the
 * first write to the page under test.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define PG 4096UL
#define RW (PROT_READ | PROT_WRITE)

static atomic_int ran, ran2;
static char *nested_sp;
static char *hole;              /* page that the SIGSEGV handler maps */

#define CHECK(c) do { if (!(c)) { \
    printf("[SIGFRAME] FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); return 1; } } while (0)

/* kill(getpid(), sig) with the stack pointer at sp. */
static long raise_at(char *sp, int sig) {
    long r, pid = getpid();
    __asm__ volatile("mov %%rsp, %%rbx; mov %[sp], %%rsp; syscall; mov %%rbx, %%rsp"
        : "=a"(r) : "a"(SYS_kill), "D"(pid), "S"((long)sig), [sp] "r"(sp)
        : "rbx", "rcx", "r11", "memory");
    return r;
}

/* The kernel's struct sigaction (rt_sigaction(2)), and a restorer for it. */
static struct { void (*handler)(int); unsigned long flags; void (*restorer)(void); unsigned long mask; } ksa;
void restorer(void);
__asm__(".text; restorer: mov $15, %eax; syscall");

/* fork(2) at sp, then at once kill(self, SIGUSR1) in the child or the parent,
 * without a store to the stack in between.  The process that raises the signal
 * installs the handler `ksa` first, so that the case does not also depend on
 * the child inheriting it. */
static long fork_raise_at(char *sp, int in_child) {
    long r;
    __asm__ volatile(
        "mov %%rsp, %%rbx; mov %[sp], %%rsp\n"
        "mov %[fork], %%eax; syscall\n"
        "mov %%rax, %%r12\n"
        "test %%rax, %%rax; sete %%al; movzbl %%al, %%eax\n"
        "cmp %[child], %%eax; jne 1f\n"
        "mov %[usr1], %%edi; mov %[sa], %%rsi; xor %%edx, %%edx; mov $8, %%r10d\n"
        "mov %[sigaction], %%eax; syscall\n"
        "mov %[getpid], %%eax; syscall\n"
        "mov %%rax, %%rdi; mov %[usr1], %%esi; mov %[kill], %%eax; syscall\n"
        "1: mov %%rbx, %%rsp; mov %%r12, %[r]"
        : [r] "=&r"(r)
        : [sp] "r"(sp), [child] "r"(in_child), [sa] "r"(&ksa), [fork] "i"(SYS_fork),
          [sigaction] "i"(SYS_rt_sigaction), [getpid] "i"(SYS_getpid),
          [kill] "i"(SYS_kill), [usr1] "i"(SIGUSR1)
        : "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r10", "r11", "r12", "memory");
    return r;
}

static void on_usr1(int s) { (void)s; ran++; }
static void on_info(int s, siginfo_t *si, void *uc) { if (si->si_signo == s && uc) ran++; }
static void on_usr2(int s) { (void)s; ran2++; }
static void on_usr1_nesting(int s) { (void)s; ran++; raise_at(nested_sp, SIGUSR2); }
static void on_segv(int s, siginfo_t *si, void *uc) {
    (void)s; (void)uc;
    if ((char *)si->si_addr != hole ||
        mmap(hole, PG, RW, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != hole) _exit(99);
    ran++;
}
static void on_usr1_clobber(int s) {
    (void)s; ran++;
    __asm__ volatile("pxor %%xmm7, %%xmm7; pxor %%xmm15, %%xmm15" ::: "xmm7", "xmm15");
}

static void install(int sig, void *fn, int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    if (flags & SA_SIGINFO) sa.sa_sigaction = (void (*)(int, siginfo_t *, void *))fn;
    else sa.sa_handler = (void (*)(int))fn;
    sa.sa_flags = flags;
    sigaction(sig, &sa, NULL);
}

static char *area(size_t pages) {
    char *p = mmap(NULL, pages * PG, RW, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) { puts("[SIGFRAME] mmap failed"); exit(98); }
    return p;
}

/* (a) The frame lies on, or reaches down into, pages never touched. */
static int c_untouched(void) {
    char here, *a = area(16);
    install(SIGUSR1, on_usr1, 0);
    CHECK(raise_at((char *)(((uintptr_t)&here - 200 * 1024) & ~15UL), SIGUSR1) == 0);
    CHECK(ran == 1);
    CHECK(raise_at(a + 16 * PG, SIGUSR1) == 0 && ran == 2);
    a[8 * PG] = 1;              /* sp on a touched page, frame ends below it */
    CHECK(raise_at(a + 8 * PG + 64, SIGUSR1) == 0 && ran == 3);
    return 0;
}
static int c_untouched_siginfo(void) {
    char *a = area(4);
    install(SIGUSR1, on_info, SA_SIGINFO);
    a[2 * PG] = 1;
    CHECK(raise_at(a + 2 * PG + 64, SIGUSR1) == 0 && ran == 1);
    return 0;
}
static int c_untouched_nested(void) {
    install(SIGUSR1, on_usr1_nesting, 0);
    install(SIGUSR2, on_usr2, 0);
    nested_sp = area(4) + 4 * PG;
    CHECK(raise_at(nested_sp - PG * 2, SIGUSR1) == 0);
    CHECK(ran == 1 && ran2 == 1);
    return 0;
}
/* The same for a signal raised by a hardware fault. */
static int c_untouched_fault(void) {
    char *sp = area(4) + 4 * PG;
    long v = 1, cx = 0x1122334455667788;
    hole = area(1);
    munmap(hole, PG);
    install(SIGSEGV, on_segv, SA_SIGINFO);
    __asm__ volatile("mov %%rsp, %%rbx; mov %[sp], %%rsp; mov (%[h]), %[v]; mov %%rbx, %%rsp"
        : [v] "=&r"(v), "+c"(cx) : [sp] "r"(sp), [h] "r"(hole) : "rbx", "memory");
    CHECK(ran == 1 && v == 0 && cx == 0x1122334455667788);
    return 0;
}

/* (b) Both stack pages are present, but shared by fork(2). */
static int shared(int in_child) {
    char *a = area(2);
    int st = -1;
    memset(a, 1, 2 * PG);
    ksa.handler = on_usr1;
    ksa.flags = 0x04000000;     /* SA_RESTORER */
    ksa.restorer = restorer;
    long pid = fork_raise_at(a + PG + 64, in_child);
    CHECK(pid >= 0);
    if (pid == 0) _exit(ran == in_child ? 0 : 1);
    CHECK(ran == !in_child);
    CHECK(waitpid((int)pid, &st, 0) == pid);
    if (st != 0) printf("[SIGFRAME] child wait status %#x\n", st);
    CHECK(st == 0);
    return 0;
}
static int c_shared_child(void) { return shared(1); }
static int c_shared_parent(void) { return shared(0); }

/* (c) SIGCHLD from many short children, at stack depths all over a page. */
static int child_at_depth(int depth, int want) {
    volatile char pad[depth * 64 + 1];
    pad[0] = 0;
    pid_t pid = fork();
    if (pid == 0) _exit(7);
    int st, r;
    do r = waitpid(pid, &st, 0); while (r < 0);
    CHECK(r == pid && WIFEXITED(st) && WEXITSTATUS(st) == 7);
    for (long i = 0; ran < want && i < 10000000; i++) sched_yield();
    CHECK(ran == want);
    return pad[0];
}
static int c_children(void) {
    install(SIGCHLD, on_usr1, 0);
    for (int i = 0; i < 2000; i++)
        if (child_at_depth(i % 64, i + 1)) { printf("[SIGFRAME] child %d\n", i); return 1; }
    printf("[SIGFRAME] 2000 children, %d handler runs\n", (int)ran);
    return 0;
}

/* Another thread changes the address space meanwhile; a process-directed
 * signal may be taken by either thread. */
static atomic_int stop;
static void *churn(void *arg) {
    while (!stop) { char *p = area(2); p[PG] = 1; munmap(p, 2 * PG); sched_yield(); }
    return arg;
}
static int c_threads(void) {
    char *a = area(4);
    pthread_t t;
    install(SIGUSR1, on_usr1, 0);
    CHECK(pthread_create(&t, NULL, churn, NULL) == 0);
    for (int i = 0; i < 300; i++) {
        madvise(a, 4 * PG, MADV_DONTNEED);
        CHECK(raise_at(a + 3 * PG + 64, SIGUSR1) == 0);
        for (long n = 0; ran <= i && n < 10000000; n++) sched_yield();
        CHECK(ran == i + 1);
    }
    stop = 1;
    pthread_join(t, NULL);
    return 0;
}

/* One thread faults on `hole` and opens it in the handler, again and again, while
 * another forks: delivery takes the process table with interrupts off while
 * fork(2) holds it and waits for this CPU.  The kernel test also checks that no
 * such wait ran out during a delivery. */
static void on_segv_open(int s, siginfo_t *si, void *uc) {
    (void)s; (void)uc;
    if ((char *)si->si_addr != hole || mprotect(hole, PG, RW)) _exit(99);
    ran++;
}
static void *fault_loop(void *arg) {
    while (!stop) {
        int before = ran;
        mprotect(hole, PG, PROT_READ);
        *(volatile char *)hole = 1;
        if (ran != before + 1) _exit(96);
    }
    return arg;
}
static int c_fault_and_fork(void) {
    pthread_t t;
    hole = area(1);
    install(SIGSEGV, on_segv_open, SA_SIGINFO);
    CHECK(pthread_create(&t, NULL, fault_loop, NULL) == 0);
    while (!ran) sched_yield();
    for (int i = 0; i < 20; i++) {
        int st = -1;
        pid_t pid = fork();
        if (pid == 0) _exit(7);
        CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 7);
    }
    stop = 1;
    CHECK(pthread_join(t, NULL) == 0);
    printf("[SIGFRAME] 20 forks, %d faults handled\n", (int)ran);
    return 0;
}

/* What was in memory below the stack pointer does not matter, the 128 bytes
 * directly below it survive (System V AMD64 psABI 3.2.2), and so do the
 * floating-point registers. */
static int c_registers(void) {
    char *a = area(4), *sp = a + 3 * PG;
    uint64_t in[2] = { 0x0123456789abcdef, 0xfedcba9876543210 }, o7[2], o15[2];
    memset(a, 0xAA, 4 * PG);
    memset(sp - 128, 0x5C, 128);
    install(SIGUSR1, on_usr1_clobber, 0);
    long r, pid = getpid();
    __asm__ volatile("movdqu %[in], %%xmm7; movdqa %%xmm7, %%xmm15\n"
        "mov %%rsp, %%rbx; mov %[sp], %%rsp; syscall; mov %%rbx, %%rsp\n"
        "movdqu %%xmm7, %[o7]; movdqu %%xmm15, %[o15]"
        : "=a"(r), [o7] "=m"(o7), [o15] "=m"(o15)
        : "a"(SYS_kill), "D"(pid), "S"((long)SIGUSR1), [sp] "r"(sp), [in] "m"(in)
        : "rbx", "rcx", "r11", "xmm7", "xmm15", "memory");
    CHECK(r == 0 && ran == 1);
    for (int i = 1; i <= 128; i++) CHECK(sp[-i] == 0x5C);
    CHECK(memcmp(o7, in, 16) == 0 && memcmp(o15, in, 16) == 0);
    return 0;
}

/* (d) The frame really cannot be stored: SIGSEGV, whatever its action. */
static int dies_of_segv(char *sp, int how) {
    int st = -1;
    pid_t pid = fork();
    if (pid == 0) {
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, SIGSEGV);
        install(SIGUSR1, on_usr1, 0);
        if (how == 1) install(SIGSEGV, on_usr2, 0);
        if (how == 2) sigprocmask(SIG_BLOCK, &s, NULL);
        if (how == 3) {         /* raised by a fault, handler installed */
            install(SIGSEGV, on_segv, SA_SIGINFO);
            hole = area(1);
            munmap(hole, PG);
            __asm__ volatile("mov %0, %%rsp; mov (%1), %%rax; mov $60, %%eax; syscall"
                :: "r"(sp), "r"(hole) : "rax", "memory");
        }
        raise_at(sp, SIGUSR1);
        _exit(42);
    }
    CHECK(waitpid(pid, &st, 0) == pid);
    if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGSEGV)
        printf("[SIGFRAME] how=%d wait status %#x, want SIGSEGV\n", how, st);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);
    return 0;
}
static int c_unwritable(void) {
    char *a = area(4);
    memset(a, 1, 4 * PG);
    mprotect(a, PG, PROT_READ);             /* present, read-only */
    for (int how = 0; how < 4; how++) CHECK(dies_of_segv(a + PG, how) == 0);
    mprotect(a + 2 * PG, PG, PROT_NONE);    /* a guard page below the stack */
    CHECK(dies_of_segv(a + 3 * PG + 64, 0) == 0);
    munmap(a, 4 * PG);
    CHECK(dies_of_segv(a + 2 * PG, 0) == 0);
    CHECK(dies_of_segv((char *)64, 0) == 0);
    CHECK(dies_of_segv((char *)0xFFFF800000200000UL, 0) == 0);
    return 0;
}
/* sigreturn(2) cannot read the frame back. */
static int c_unreadable(void) {
    char *a = area(2);
    int st = -1;
    munmap(a, 2 * PG);
    pid_t pid = fork();
    if (pid == 0) {
        install(SIGSEGV, on_usr2, 0);
        __asm__ volatile("mov %0, %%rsp; mov $15, %%eax; syscall; mov $60, %%eax; syscall"
            :: "r"(a + PG) : "rax", "memory");
    }
    CHECK(waitpid(pid, &st, 0) == pid);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);
    return 0;
}

/* An SA_SIGINFO handler returns to the context that its third argument then
 * holds (sigaction(2)): the blocked set, the general registers and the flags,
 * RIP and RSP.  What a program may not set, it does not get that way. */
#define CF    1UL
#define IOPL  (3UL << 12)
#define NT    (1UL << 14)
#define VM    (1UL << 17)
enum { VALUES, JUMP, SKIP, RIP_KERNEL, RIP_NONE, RSP_KERNEL, RSP_ABOVE, RSP_TOP, SEGMENT };
static volatile int change;
/* The address no mapping can reach: a stack may end there, so RSP can be equal to
 * it, but not higher. */
#define USER_TOP 0x7FFFFFFFF000L
extern char no_stack[];                 /* exits with status 5, without a stack */
__asm__(".text\nno_stack: mov $5, %edi; mov $60, %eax; syscall");
static void landed(void) { _exit(ran == 1 ? 5 : 6); }
static void on_change(int sig, siginfo_t *si, void *arg) {
    ucontext_t *uc = arg;
    greg_t *reg = uc->uc_mcontext.gregs;
    (void)sig; (void)si;
    if (ran++) _exit(8);
    switch (change) {
    case VALUES:
        sigaddset(&uc->uc_sigmask, SIGUSR2);
        reg[REG_R12] = 0x1234;
        reg[REG_RAX] = 77;
        reg[REG_EFL] |= CF | IOPL | NT | VM | 0xFFFFFFFFUL << 32;
        break;
    case JUMP: reg[REG_RIP] = (greg_t)landed; reg[REG_RSP] = ((reg[REG_RSP] - 256) & ~15L) - 8; break;
    case SKIP: reg[REG_RIP] += 3; break;
    case RIP_KERNEL: reg[REG_RIP] = 0xFFFF800000100000L; break;
    case RIP_NONE: reg[REG_RIP] = 1L << 62; break;
    case RSP_KERNEL: reg[REG_RSP] = 0xFFFF800000200000L; break;
    case RSP_ABOVE: reg[REG_RSP] = USER_TOP + 1; reg[REG_RIP] = (greg_t)no_stack; break;
    case RSP_TOP: reg[REG_RSP] = USER_TOP; reg[REG_RIP] = (greg_t)no_stack; break;
    case SEGMENT: reg[REG_CSGSFS] = 0x08; break;
    }
}
static int context_child(int how) {
    long pid = getpid(), rax;
    unsigned long r12, flags;
    sigset_t now;
    change = how;
    install(SIGUSR1, on_change, SA_SIGINFO);
    install(SIGSEGV, on_change, SA_SIGINFO);
    if (how == SKIP) {
        __asm__ volatile("movb $1, (%%rax)" :: "a"(8L) : "memory");  /* three bytes */
        return ran == 1 ? 5 : 6;
    }
    if (how >= RIP_KERNEL) install(SIGSEGV, SIG_DFL, 0);
    __asm__ volatile("sub $128, %%rsp; mov $5, %%r12d; clc; syscall; pushfq; pop %[fl];"
        "add $128, %%rsp; mov %%r12, %[r12]"
        : "=a"(rax), [fl] "=&r"(flags), [r12] "=&r"(r12) : "a"(SYS_kill), "D"(pid), "S"((long)SIGUSR1)
        : "r12", "rcx", "r11", "memory");
    if (how == SEGMENT) return 5;
    sigprocmask(SIG_BLOCK, NULL, &now);
    return ran == 1 && rax == 77 && r12 == 0x1234 && (flags & (CF | IOPL | NT | VM)) == CF
        && sigismember(&now, SIGUSR2) && !sigismember(&now, SIGUSR1) ? 5 : 7;
}
static int c_context(void) {
    for (int how = VALUES; how <= SEGMENT; how++) {
        int st = -1;
        pid_t pid = fork();
        if (pid == 0) _exit(context_child(how));
        CHECK(waitpid(pid, &st, 0) == pid);
        printf("[SIGFRAME] context change %d: status %#x\n", how, st);
        int segv = WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV, back = st == 5 << 8;
        /* A bad code segment: ignored, or refused. */
        CHECK(how == SEGMENT ? segv || back : how < RIP_KERNEL || how == RSP_TOP ? back : segv);
    }
    return 0;
}

int main(int argc, char **argv) {
    static const struct { const char *name; int (*fn)(void); } cases[] = {
        { "untouched", c_untouched }, { "untouched-siginfo", c_untouched_siginfo },
        { "untouched-nested", c_untouched_nested }, { "untouched-fault", c_untouched_fault },
        { "shared-child", c_shared_child }, { "shared-parent", c_shared_parent },
        { "children", c_children }, { "threads", c_threads },
        { "fault-and-fork", c_fault_and_fork }, { "registers", c_registers },
        { "unwritable", c_unwritable }, { "unreadable", c_unreadable },
        { "context", c_context },
    };
    for (size_t i = 0; argc > 1 && i < sizeof cases / sizeof *cases; i++)
        if (!strcmp(argv[1], cases[i].name)) return cases[i].fn();
    printf("[SIGFRAME] unknown case\n");
    return 97;
}
