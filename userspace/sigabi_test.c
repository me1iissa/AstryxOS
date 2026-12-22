/* sigabi_test.c — signal sets and signal disposal as a program sees them.
 *
 * Compiled by scripts/create-data-disk.sh:
 *   musl-gcc -static -no-pie -O2 -o build/sigabi_test userspace/sigabi_test.c
 * and run by the kernel test runner (Test 18d, "signal set numbering").
 *
 * In a sigset_t signal N is bit N-1.  A kernel that reads the set any other
 * way blocks, reports or delivers a neighbouring signal, so every case checks
 * a signal together with signals next to it.  Covers sigprocmask(2),
 * sigpending(2), sigaction(2) sa_mask, signalfd(2), the ucontext uc_sigmask,
 * a handler entered from a hardware fault, and the Sig* lines of
 * proc_pid_status(5).  Also checks that no route to the mask can block SIGKILL
 * or SIGSTOP, and that out-of-range signal numbers are refused (kill(2)).
 *
 * The disposal cases check that a signal whose action is to ignore it is thrown
 * away when it is generated, or when it is unblocked or set to be ignored while
 * pending, so that it can never interrupt a blocking call (POSIX.1-2017 XSH
 * 2.4.1 and 2.4.3, sigaction(2)); a blocked one stays pending for sigpending(2)
 * and signalfd(2).  sigpending(2) reports blocked signals only, so it cannot show
 * that an unblocked ignored signal was queued; what can is a system call that
 * returns EINTR for it.  The kernel drops at most one ignored signal per return
 * to user mode, so the cases that look for a leftover raise two and make the wait
 * the very next system call.
 *
 * Single-threaded.  Except for SIGCHLD every signal is sent to self, so ordering
 * follows from kill(2): an unblocked signal sent to the only thread is delivered
 * before kill() returns.  Children are ordered by pipes; a delay only makes a
 * case more discriminating, never decides whether a correct kernel passes.  One
 * "[SIGABI] PASS|FAIL <case>" line per case; the exit status is the number of
 * failed cases.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#define BIT(sig) (1ULL << ((sig) - 1))
#define FULL (~(BIT(SIGKILL) | BIT(SIGSTOP)))   /* the most that can be blocked */

static int failures;
static volatile sig_atomic_t count[65];
static volatile sig_atomic_t usr2_count_in_usr1;
static volatile uint64_t mask_in_handler, mask_in_ucontext;
static sigjmp_buf fault_jmp;
static int *volatile unmapped = (int *)16;
static int silent[2];           /* a pipe nobody writes to; see wait_ms() */

static void report(const char *name, int ok, const char *detail) {
    char buf[320];
    int n = snprintf(buf, sizeof buf, "[SIGABI] %s %s%s%s\n",
                     ok ? "PASS" : "FAIL", name, ok ? "" : " : ", ok ? "" : detail);
    if (n > 0) write(1, buf, (size_t)n);
    if (!ok) failures++;
}

/* The raw system call: the C library hides its reserved signals from masks. */
static uint64_t change_mask(int how, uint64_t set) {
    uint64_t old = 0;
    syscall(SYS_rt_sigprocmask, how, &set, &old, sizeof set);
    return old;
}

static uint64_t current_mask(void) {
    uint64_t old = 0;
    syscall(SYS_rt_sigprocmask, SIG_BLOCK, NULL, &old, sizeof old);
    return old;
}

static uint64_t pending_set(void) {
    uint64_t set = ~0ULL;
    if (syscall(SYS_rt_sigpending, &set, sizeof set) != 0) return ~0ULL;
    return set;
}

static void on_signal(int sig) { count[sig]++; }

static void install(int sig, void (*handler)(int), uint64_t sa_mask_sig) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = handler;
    sigemptyset(&sa.sa_mask);
    if (sa_mask_sig) sigaddset(&sa.sa_mask, (int)sa_mask_sig);
    sigaction(sig, &sa, NULL);
}

static void reset(void) {
    change_mask(SIG_SETMASK, 0);
    for (int s = 1; s < 32; s++)
        if (s == SIGHUP || s == SIGINT || s == SIGUSR1 || s == SIGUSR2 ||
            s == SIGSEGV || s == SIGTERM || s == SIGALRM)
            install(s, on_signal, 0);
    for (int s = 0; s < 65; s++) count[s] = 0;
}

static void case_block_and_pending(void) {
    char d[200];
    reset();
    change_mask(SIG_BLOCK, BIT(SIGUSR1));
    kill(getpid(), SIGUSR1);
    int early = count[SIGUSR1];
    uint64_t pend = pending_set();
    change_mask(SIG_UNBLOCK, BIT(SIGUSR1));
    int after = count[SIGUSR1];
    uint64_t left = pending_set();
    snprintf(d, sizeof d, "ran while blocked=%d pending=%#llx (want %#llx) "
             "ran after unblock=%d pending after=%#llx", early,
             (unsigned long long)pend, BIT(SIGUSR1), after, (unsigned long long)left);
    report("blocked SIGUSR1 pends, is delivered once on unblock",
           early == 0 && pend == BIT(SIGUSR1) && after == 1 && left == 0, d);
}

/* With only `blocked` in the mask, `other` must arrive and `blocked` must not. */
static void case_neighbour(int blocked, int other, const char *name) {
    char d[160];
    reset();
    change_mask(SIG_SETMASK, BIT(blocked));
    kill(getpid(), other);
    int got_other = count[other];
    kill(getpid(), blocked);
    int got_blocked = count[blocked];
    snprintf(d, sizeof d, "signal %d delivered %d times (want 1), blocked signal "
             "%d delivered %d times (want 0)", other, got_other, blocked, got_blocked);
    report(name, got_other == 1 && got_blocked == 0, d);
}

static void case_full_mask(void) {
    char d[160];
    reset();
    change_mask(SIG_SETMASK, ~0ULL);
    uint64_t got = current_mask();
    uint64_t want = FULL;
    reset();
    snprintf(d, sizeof d, "mask read back %#llx, want %#llx",
             (unsigned long long)got, (unsigned long long)want);
    report("full mask omits exactly SIGKILL and SIGSTOP", got == want, d);
}

static int readable(int fd) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    return poll(&p, 1, 0) == 1 && (p.revents & POLLIN);
}

static void case_signalfd(void) {
    char d[200];
    sigset_t s1, s2;
    reset();
    sigemptyset(&s1); sigaddset(&s1, SIGUSR1);
    sigemptyset(&s2); sigaddset(&s2, SIGUSR2);
    int f1 = signalfd(-1, &s1, SFD_NONBLOCK), f2 = signalfd(-1, &s2, SFD_NONBLOCK);
    change_mask(SIG_BLOCK, BIT(SIGUSR1) | BIT(SIGUSR2));
    kill(getpid(), SIGUSR1);
    int r1 = readable(f1), r2 = readable(f2), signo = 0;
    struct signalfd_siginfo si;
    if (r1 && read(f1, &si, sizeof si) == (ssize_t)sizeof si) signo = (int)si.ssi_signo;
    int again = readable(f1);
    snprintf(d, sizeof d, "fd=%d,%d SIGUSR1 fd readable=%d ssi_signo=%d, SIGUSR2 "
             "fd readable=%d, readable after read=%d", f1, f2, r1, signo, r2, again);
    report("signalfd sees its own signal and no neighbour",
           f1 >= 0 && f2 >= 0 && r1 && !r2 && signo == SIGUSR1 && !again, d);

    /* Re-point the SIGUSR2 descriptor at SIGUSR1 through the update form. */
    signalfd(f2, &s1, 0);
    kill(getpid(), SIGUSR1);
    r2 = readable(f2);
    signo = 0;
    if (r2 && read(f2, &si, sizeof si) == (ssize_t)sizeof si) signo = (int)si.ssi_signo;
    snprintf(d, sizeof d, "readable=%d ssi_signo=%d", r2, signo);
    report("signalfd mask update", r2 && signo == SIGUSR1, d);

    /* A buffer the caller cannot write: an error, not a crash (read(2)). */
    void *ro = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    kill(getpid(), SIGUSR1);
    errno = 0;
    ssize_t n = read(f2, ro, sizeof si);
    int read_errno = errno;
    errno = 0;
    int bad = signalfd(-1, (const sigset_t *)-4096L, 0);
    snprintf(d, sizeof d, "map=%p read=%zd errno=%d (want -1, %d), signalfd with a "
             "bad mask=%d errno=%d", ro, n, read_errno, EFAULT, bad, errno);
    report("signalfd reports EFAULT for bad buffers", ro != MAP_FAILED && n == -1 &&
           read_errno == EFAULT && bad == -1 && errno == EFAULT, d);
    close(f1);
    close(f2);
}

static void on_usr1_raise_usr2(int sig) {
    kill(getpid(), SIGUSR2);
    usr2_count_in_usr1 = count[SIGUSR2];
    mask_in_handler = current_mask();
    count[sig]++;
}

static void case_sa_mask(void) {
    char d[240];
    reset();
    install(SIGUSR1, on_usr1_raise_usr2, SIGUSR2);
    usr2_count_in_usr1 = -1;
    change_mask(SIG_SETMASK, BIT(SIGALRM));
    uint64_t before = current_mask();
    kill(getpid(), SIGUSR1);
    uint64_t after = current_mask();
    uint64_t want = BIT(SIGALRM) | BIT(SIGUSR1) | BIT(SIGUSR2);
    snprintf(d, sizeof d, "SIGUSR2 count inside=%d after=%d; mask before=%#llx "
             "inside=%#llx (want %#llx) after=%#llx", (int)usr2_count_in_usr1,
             (int)count[SIGUSR2], (unsigned long long)before,
             (unsigned long long)mask_in_handler, (unsigned long long)want,
             (unsigned long long)after);
    report("sa_mask defers SIGUSR2 until the SIGUSR1 handler returns",
           count[SIGUSR1] == 1 && usr2_count_in_usr1 == 0 && count[SIGUSR2] == 1 &&
           before == BIT(SIGALRM) && mask_in_handler == want && after == before, d);
}

static void on_info(int sig, siginfo_t *si, void *uc) {
    (void)si;
    memcpy((void *)&mask_in_ucontext, &((ucontext_t *)uc)->uc_sigmask, 8);
    mask_in_handler = current_mask();
    count[sig]++;
    if (sig == SIGSEGV) siglongjmp(fault_jmp, 1);
}

static void install_info(int sig) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_info;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    sigaddset(&sa.sa_mask, SIGUSR2);
    sigaction(sig, &sa, NULL);
}

static void check_info(const char *name, int sig) {
    char d[200];
    uint64_t want = BIT(SIGTERM) | BIT(SIGUSR2) | BIT(sig), after = current_mask();
    snprintf(d, sizeof d, "ran %d times, uc_sigmask=%#llx (want %#llx) mask inside="
             "%#llx (want %#llx) after=%#llx", (int)count[sig],
             (unsigned long long)mask_in_ucontext, BIT(SIGTERM),
             (unsigned long long)mask_in_handler, (unsigned long long)want,
             (unsigned long long)after);
    report(name, count[sig] == 1 && mask_in_ucontext == BIT(SIGTERM) &&
           mask_in_handler == want && after == BIT(SIGTERM), d);
}

static void case_ucontext(void) {
    reset();
    install_info(SIGUSR1);
    change_mask(SIG_SETMASK, BIT(SIGTERM));
    kill(getpid(), SIGUSR1);
    check_info("uc_sigmask and handler mask, sent signal", SIGUSR1);

    reset();
    install_info(SIGSEGV);
    change_mask(SIG_SETMASK, BIT(SIGTERM));
    if (sigsetjmp(fault_jmp, 1) == 0) *unmapped = 1;
    check_info("uc_sigmask and handler mask, hardware fault", SIGSEGV);
}

/* struct sigaction as rt_sigaction(2) takes it; the C library would drop its
 * reserved signals from sa_mask. */
struct raw_sigaction { void *handler; uint64_t flags; void *restorer; uint64_t mask; };

static long raw_sigaction(int sig, void *handler, uint64_t flags, uint64_t mask) {
    struct raw_sigaction sa = { handler, flags, NULL, mask };
    return syscall(SYS_rt_sigaction, sig, &sa, NULL, sizeof mask);
}

/* Asks sigreturn to restore a full mask.  The mask is taken from the frame the
 * handler returns through: return address, signal number, saved mask.  It is
 * also set in the ucontext, so the case holds whichever copy is restored. */
static void on_info_fill_saved_mask(int sig, siginfo_t *si, void *uc) {
    volatile uint64_t *frame = (volatile uint64_t *)__builtin_frame_address(0) + 1;
    uint64_t all = ~0ULL;
    (void)si;
    mask_in_handler = current_mask();
    if (frame[1] == (uint64_t)sig) frame[2] = all;
    memcpy(&((ucontext_t *)uc)->uc_sigmask, &all, sizeof all);
    count[sig]++;
}

static void case_unblockable(void) {
    char d[200];
    reset();
    long r = raw_sigaction(SIGUSR1, on_info_fill_saved_mask, SA_SIGINFO, ~0ULL);
    kill(getpid(), SIGUSR1);
    uint64_t inside = mask_in_handler, after = current_mask();
    int ran = count[SIGUSR1];
    reset();
    snprintf(d, sizeof d, "sigaction=%ld ran %d times, mask inside=%#llx (want %#llx)",
             r, ran, (unsigned long long)inside, FULL);
    report("full sa_mask omits exactly SIGKILL and SIGSTOP",
           r == 0 && ran == 1 && inside == FULL, d);
    snprintf(d, sizeof d, "ran %d times, mask after=%#llx (want %#llx)",
             ran, (unsigned long long)after, FULL);
    report("full mask restored by sigreturn omits exactly SIGKILL and SIGSTOP",
           ran == 1 && after == FULL, d);
}

/* 256 + n must not be taken for n. */
static void case_out_of_range(void) {
    static const int numbers[] = { 256 + SIGUSR1, 256, 65, -1 };
    char d[200];
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_code = SI_QUEUE;
    int pid = getpid(), tid = (int)syscall(SYS_gettid);
    for (int i = 0; i < 4; i++) {
        int sig = numbers[i], ok = 1;
        long r[5];
        reset();
        for (int c = 0; c < 5; c++) {
            errno = 0;
            r[c] = c == 0 ? syscall(SYS_kill, pid, sig)
                 : c == 1 ? syscall(SYS_tkill, tid, sig)
                 : c == 2 ? syscall(SYS_tgkill, pid, tid, sig)
                 : c == 3 ? syscall(SYS_rt_tgsigqueueinfo, pid, tid, sig, &si)
                 : raw_sigaction(sig, (void *)SIG_IGN, 0, 0);
            if (r[c] == -1) r[c] = -errno;
            if (r[c] != -EINVAL) ok = 0;
        }
        kill(pid, SIGUSR1);   /* still caught, and by nothing before this */
        int caught = count[SIGUSR1];
        char name[64];
        snprintf(name, sizeof name, "signal number %d refused", sig);
        snprintf(d, sizeof d, "kill=%ld tkill=%ld tgkill=%ld rt_tgsigqueueinfo=%ld "
                 "rt_sigaction=%ld (want %d), SIGUSR1 caught %d times (want 1)",
                 r[0], r[1], r[2], r[3], r[4], -EINVAL, caught);
        report(name, ok && caught == 1, d);
    }
}

static uint64_t status_field(const char *text, const char *key) {
    const char *p = strstr(text, key);
    return p ? strtoull(p + strlen(key), NULL, 16) : ~0ULL;
}

static void case_proc_status(void) {
    static char text[8192];
    char d[240];
    reset();
    signal(SIGPIPE, SIG_IGN);
    change_mask(SIG_SETMASK, BIT(SIGUSR1) | BIT(SIGTERM));
    kill(getpid(), SIGUSR1);
    int fd = open("/proc/self/status", O_RDONLY);
    ssize_t n = 0, r;
    while (fd >= 0 && (r = read(fd, text + n, sizeof text - 1 - (size_t)n)) > 0) n += r;
    if (fd >= 0) close(fd);
    text[n] = 0;
    uint64_t pnd = status_field(text, "\nShdPnd:"), blk = status_field(text, "\nSigBlk:");
    uint64_t ign = status_field(text, "\nSigIgn:"), cgt = status_field(text, "\nSigCgt:");
    uint64_t near_pipe = BIT(SIGPIPE) | BIT(SIGUSR2) | BIT(SIGALRM);
    uint64_t caught = BIT(SIGHUP) | BIT(SIGINT) | BIT(SIGUSR1) | BIT(SIGUSR2) |
                      BIT(SIGSEGV) | BIT(SIGTERM) | BIT(SIGALRM);
    snprintf(d, sizeof d, "%zd bytes ShdPnd=%#llx SigBlk=%#llx SigIgn=%#llx "
             "SigCgt=%#llx (want %#llx)", n, (unsigned long long)pnd,
             (unsigned long long)blk, (unsigned long long)ign,
             (unsigned long long)cgt, (unsigned long long)caught);
    report("/proc/self/status signal sets",
           pnd == BIT(SIGUSR1) && blk == (BIT(SIGUSR1) | BIT(SIGTERM)) &&
           (ign & near_pipe) == BIT(SIGPIPE) && cgt == caught, d);
    reset();
}

static void install_default(int sig) { install(sig, SIG_DFL, 0); }

/* A wait that only a signal can cut short: 0 after `ms`, or -1 with EINTR.  One
 * system call, on a real descriptor: with none the kernel may not wait at all. */
static int wait_ms(int ms) {
    struct pollfd p = { .fd = silent[0], .events = POLLIN };
    return poll(&p, 1, ms);
}

/* A child that exits when the parent writes to *go. */
static pid_t child_exits_on(int *go) {
    int p[2];
    char c;
    if (pipe(p) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) {
        close(p[1]);
        read(p[0], &c, 1);
        _exit(0);
    }
    close(p[0]);
    *go = p[1];
    return pid;
}

/* A child exits while its parent, which leaves SIGCHLD at its default, is in a
 * timed wait.  The wait is repeated until the child is reaped, so the exit
 * always falls inside one. */
static void case_chld_timed_wait(int use_epoll, const char *name) {
    char d[200];
    int p[2], go = -1, r, err = 0, status = -1, tries = 0;
    pid_t got = 0;
    reset();
    install_default(SIGCHLD);
    pipe(p);                    /* never written: the wait can only time out */
    struct pollfd pf = { .fd = p[0], .events = POLLIN };
    struct epoll_event ev = { .events = EPOLLIN };
    int ep = epoll_create1(0);
    epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev);
    pid_t pid = child_exits_on(&go);
    write(go, "x", 1);
    do {
        errno = 0;
        r = use_epoll ? epoll_wait(ep, &ev, 1, 200) : poll(&pf, 1, 200);
        err = errno;
        if (r == 0) got = waitpid(pid, &status, WNOHANG);
    } while (r == 0 && got == 0 && ++tries < 50);
    snprintf(d, sizeof d, "wait returned %d errno=%d (want 0), reaped %d of %d",
             r, err, (int)got, (int)pid);
    report(name, ep >= 0 && pid > 0 && r == 0 && got == pid, d);
    if (got != pid && pid > 0) waitpid(pid, &status, 0);
    close(go); close(ep); close(p[0]); close(p[1]);
}

/* The same with read().  One child exits while the parent waits for a byte that a
 * second child writes only after the first has gone, so the exit is not what ends
 * the read.  This passes without the discard too as long as posting a signal does
 * not wake a pipe reader: it guards read() for when it does. */
static void case_chld_read(void) {
    char d[200], c = 0;
    int data[2], held[2], status = -1;
    reset();
    install_default(SIGCHLD);
    pipe(data);
    pipe(held);
    pid_t first = fork();
    if (first == 0) {           /* the last to hold held[1] */
        wait_ms(50);
        _exit(0);
    }
    close(held[1]);
    pid_t second = fork();
    if (second == 0) {
        read(held[0], &c, 1);   /* end of file: the first child is exiting */
        wait_ms(50);
        write(data[1], "x", 1);
        _exit(0);
    }
    close(held[0]);
    close(data[1]);
    errno = 0;
    ssize_t n = read(data[0], &c, 1);
    int err = errno;
    pid_t got1 = waitpid(first, &status, 0), got2 = waitpid(second, &status, 0);
    snprintf(d, sizeof d, "read=%zd errno=%d byte=%#x (want 1, 0, 0x78), reaped %d of %d "
             "and %d of %d", n, err, c, (int)got1, (int)first, (int)got2, (int)second);
    report("default SIGCHLD does not interrupt read", first > 0 && second > 0 && n == 1 &&
           c == 'x' && got1 == first && got2 == second, d);
    close(data[0]);
}

/* Whether the wait itself returns EINTR is not asserted, only the handler.  The
 * child is reaped after its signal has arrived, because it can be reaped before
 * the signal is sent; the last wait gives a second run the time to happen. */
static void case_chld_handler(void) {
    char d[160];
    int go = -1, status = -1;
    reset();
    install(SIGCHLD, on_signal, 0);
    pid_t pid = child_exits_on(&go);
    write(go, "x", 1);
    for (int i = 0; i < 50 && count[SIGCHLD] == 0; i++) wait_ms(200);
    pid_t got = waitpid(pid, &status, 0);
    wait_ms(50);
    snprintf(d, sizeof d, "handler ran %d times (want 1), reaped %d of %d",
             (int)count[SIGCHLD], (int)got, (int)pid);
    report("SIGCHLD handler runs once per child", pid > 0 && count[SIGCHLD] == 1 &&
           got == pid, d);
    close(go);
    install_default(SIGCHLD);
}

static void case_chld_signalfd(void) {
    char d[200];
    sigset_t set;
    struct signalfd_siginfo si;
    int status = -1, signo = 0;
    reset();
    install_default(SIGCHLD);
    change_mask(SIG_BLOCK, BIT(SIGCHLD));
    sigemptyset(&set); sigaddset(&set, SIGCHLD);
    int fd = signalfd(-1, &set, SFD_NONBLOCK);
    pid_t pid = fork();
    if (pid == 0) _exit(0);
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int r = poll(&p, 1, 10000);
    uint64_t pend = pending_set();
    if (read(fd, &si, sizeof si) == (ssize_t)sizeof si) signo = (int)si.ssi_signo;
    uint64_t left = pending_set();
    pid_t got = waitpid(pid, &status, 0);
    snprintf(d, sizeof d, "signalfd=%d poll=%d pending=%#llx (want %#llx) ssi_signo=%d "
             "pending after read=%#llx", fd, r, (unsigned long long)pend, BIT(SIGCHLD),
             signo, (unsigned long long)left);
    report("blocked default SIGCHLD pends for signalfd", r == 1 && pend == BIT(SIGCHLD) &&
           signo == SIGCHLD && left == 0 && got == pid, d);
    close(fd);
}

/* Changing the action of a blocked pending signal to "ignore" discards it: the
 * handler installed afterwards must not run when the signal is unblocked. */
static void case_ignore_discards(int sig, void (*ignore)(int), const char *name) {
    char d[200];
    reset();
    install(sig, on_signal, 0);
    change_mask(SIG_BLOCK, BIT(sig));
    kill(getpid(), sig);
    uint64_t before = pending_set();
    install(sig, ignore, 0);
    uint64_t after = pending_set();
    install(sig, on_signal, 0);
    change_mask(SIG_UNBLOCK, BIT(sig));
    int ran = count[sig];
    snprintf(d, sizeof d, "pending before=%#llx (want %#llx) after=%#llx (want 0), "
             "handler ran %d times (want 0)", (unsigned long long)before, BIT(sig),
             (unsigned long long)after, ran);
    report(name, before == BIT(sig) && after == 0 && ran == 0, d);
    install_default(sig);
}

static void case_ignored_when_sent(void) {
    char d[160];
    reset();
    install(SIGUSR1, SIG_IGN, 0);
    kill(getpid(), SIGUSR1);
    install(SIGUSR1, on_signal, 0);
    int early = count[SIGUSR1];
    kill(getpid(), SIGUSR1);
    snprintf(d, sizeof d, "handler ran %d times before and %d after the second signal "
             "(want 0, 1)", early, (int)count[SIGUSR1]);
    report("SIGUSR1 sent while ignored is gone", early == 0 && count[SIGUSR1] == 1, d);
}

/* The cases below run in a child, because a wrong default action would kill the
 * whole program.  The child's exit status says which step failed first. */
static void report_child(pid_t pid, const char *name) {
    char d[160];
    int status = -1;
    pid_t got = waitpid(pid, &status, 0);
    snprintf(d, sizeof d, "wait=%d of %d, killed by signal %d, failed step %d", (int)got,
             (int)pid, WIFSIGNALED(status) ? WTERMSIG(status) : 0,
             WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    report(name, pid > 0 && got == pid && status == 0, d);
}

static void case_default_ignored(int sig, const char *name) {
    reset();
    pid_t pid = fork();
    if (pid == 0) {
        install_default(sig);
        if (kill(getpid(), sig) != 0) _exit(1);
        if (wait_ms(50) != 0) _exit(2);
        _exit(0);
    }
    report_child(pid, name);
}

#define TWO_IGNORED (BIT(SIGURG) | BIT(SIGWINCH))

static void case_unblock_discards(void) {
    reset();
    pid_t pid = fork();
    if (pid == 0) {
        install_default(SIGURG);
        install_default(SIGWINCH);
        change_mask(SIG_SETMASK, TWO_IGNORED);
        kill(getpid(), SIGURG);
        kill(getpid(), SIGWINCH);
        if (pending_set() != TWO_IGNORED) _exit(1);
        change_mask(SIG_SETMASK, 0);
        if (wait_ms(50) != 0) _exit(2);     /* must directly follow the unblock */
        _exit(0);
    }
    report_child(pid, "unblocking SIGURG and SIGWINCH discards both");
}

static volatile uint64_t pending_in_handler;

static void on_usr1_raise_ignored(int sig) {
    kill(getpid(), SIGURG);
    kill(getpid(), SIGWINCH);
    pending_in_handler = pending_set();
    count[sig]++;
}

/* The same when the return from a handler is what unblocks them. */
static void case_handler_return_discards(void) {
    reset();
    pid_t pid = fork();
    if (pid == 0) {
        struct sigaction sa;
        install_default(SIGURG);
        install_default(SIGWINCH);
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = on_usr1_raise_ignored;
        sigaddset(&sa.sa_mask, SIGURG);
        sigaddset(&sa.sa_mask, SIGWINCH);
        sigaction(SIGUSR1, &sa, NULL);
        kill(getpid(), SIGUSR1);
        int r = wait_ms(50);                /* must directly follow the handler */
        if (count[SIGUSR1] != 1) _exit(1);
        if (pending_in_handler != TWO_IGNORED) _exit(2);
        if (r != 0) _exit(3);
        _exit(0);
    }
    report_child(pid, "return from a handler discards SIGURG and SIGWINCH");
}

int main(void) {
    char buf[64];
    write(1, "[SIGABI] start\n", 15);
    if (pipe(silent) != 0) return 1;
    case_block_and_pending();
    case_neighbour(SIGUSR1, SIGUSR2, "SIGUSR1 blocked, SIGUSR2 delivered");
    case_neighbour(SIGTERM, SIGINT, "SIGTERM blocked, SIGINT delivered");
    case_neighbour(SIGTERM, SIGALRM, "SIGTERM blocked, SIGALRM (one below) delivered");
    case_neighbour(SIGHUP, SIGINT, "SIGHUP blocked, SIGINT (one above) delivered");
    case_full_mask();
    case_signalfd();
    case_sa_mask();
    case_ucontext();
    case_unblockable();
    case_out_of_range();
    case_proc_status();
    /* The order matters.  A child can be reaped before its SIGCHLD is sent, so a
     * late one can still arrive in a later case.  The cases that count or inspect
     * SIGCHLD come first, and each waits for its own child's signal; the others
     * leave SIGCHLD at its default, where a late one does nothing. */
    case_chld_handler();
    case_chld_signalfd();
    case_ignore_discards(SIGCHLD, SIG_DFL, "SIG_DFL discards a blocked pending SIGCHLD");
    case_chld_timed_wait(0, "default SIGCHLD does not interrupt poll");
    case_chld_timed_wait(1, "default SIGCHLD does not interrupt epoll_wait");
    case_chld_read();
    case_ignore_discards(SIGUSR1, SIG_IGN, "SIG_IGN discards a blocked pending SIGUSR1");
    case_ignored_when_sent();
    case_default_ignored(SIGURG, "default SIGURG is ignored");
    case_default_ignored(SIGWINCH, "default SIGWINCH is ignored");
    case_unblock_discards();
    case_handler_return_discards();
    int n = snprintf(buf, sizeof buf, "[SIGABI] done failures=%d\n", failures);
    write(1, buf, (size_t)n);
    return failures;
}
