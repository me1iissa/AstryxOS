/* proc_create_test.c — what a new process or thread starts with, vfork(2) by
 * its own number, and a few calls whose numbers must match <asm/unistd_64.h>.
 *
 * Compiled by scripts/create-data-disk.sh (musl, static) and run by the
 * kernel test runner as /disk/bin/proc_create_test.
 *
 *   regs     System V x86-64 psABI appendix A.2.1: a system call destroys only
 *            RCX and R11 and returns its result in RAX; fork(2), clone(2): the
 *            child continues as a copy of the caller.  Every other register,
 *            RSP included, is loaded with a known value before the raw call
 *            and compared afterwards, in the parent and in the child.
 *   vfork    vfork(2): the child borrows the parent's memory, and the parent is
 *            suspended until the child calls execve(2) or _exit(2).  The child
 *            sleeps first, so a parent that did not wait is seen, and so is a
 *            child that got a copy of the memory.  One child outlasts every
 *            time limit in the kernel, and one parent is killed as it waits.
 *   numbers  getsid(2), setfsuid(2), setfsgid(2) and inotify(7), by number.
 *   inotify  fork(2), dup(2) and SCM_RIGHTS copies of a descriptor are one open
 *            instance: it lasts until the last one is closed, and no longer.
 *
 * One "[PROC_CREATE] PASS|FAIL <case>" line per case; exit status is the
 * number of failed cases.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SELF "/disk/bin/proc_create_test"
#define EXIT_CODE 42
#define EXEC_CODE 7

static int failures;

static void report(const char *name, int ok, const char *detail) {
    printf("[PROC_CREATE] %s %s%s%s\n", ok ? "PASS" : "FAIL", name, ok ? "" : " : ", ok ? "" : detail);
    fflush(stdout);
    if (!ok) failures++;
}

static void sleep_ms(long ms) {
    nanosleep(&(struct timespec){ ms / 1000, ms % 1000 * 1000000L }, NULL);
}

/* ── regs ────────────────────────────────────────────────────────────── */

enum { RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8, R9, R10, R11, R12, R13, R14, R15, NREGS };
static const char *const reg_name[NREGS] = {
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
};

/* Written by the child, so on a page that stays shared across fork(2). */
struct shared {
    uint64_t regs[NREGS];
    volatile uint64_t seen;
} __attribute__((aligned(4096))) child_page;

uint64_t regs_in[NREGS], regs_out[NREGS];

/* Load every register from regs_in (RSP keeps its value, which is noted in
 * regs_in), make the system call, and store every register: the parent to
 * regs_out, the child to child_page before it ends with EXIT_CODE.  The child
 * uses no stack. */
void regs_syscall(void);
#define STORE_ALL(to) \
    "mov %rax,   0+" to "(%rip)\n mov %rbx,   8+" to "(%rip)\n mov %rcx,  16+" to "(%rip)\n" \
    "mov %rdx,  24+" to "(%rip)\n mov %rsi,  32+" to "(%rip)\n mov %rdi,  40+" to "(%rip)\n" \
    "mov %rbp,  48+" to "(%rip)\n mov %rsp,  56+" to "(%rip)\n mov %r8,   64+" to "(%rip)\n" \
    "mov %r9,   72+" to "(%rip)\n mov %r10,  80+" to "(%rip)\n mov %r11,  88+" to "(%rip)\n" \
    "mov %r12,  96+" to "(%rip)\n mov %r13, 104+" to "(%rip)\n mov %r14, 112+" to "(%rip)\n" \
    "mov %r15, 120+" to "(%rip)\n"
__asm__(
    ".text\n .globl regs_syscall\n .type regs_syscall, @function\n"
    "regs_syscall:\n"
    "push %rbx\n push %rbp\n push %r12\n push %r13\n push %r14\n push %r15\n"
    "mov %rsp, regs_in+56(%rip)\n"
    "mov regs_in+0(%rip), %rax\n mov regs_in+8(%rip), %rbx\n"
    "mov regs_in+24(%rip), %rdx\n mov regs_in+32(%rip), %rsi\n"
    "mov regs_in+40(%rip), %rdi\n mov regs_in+48(%rip), %rbp\n"
    "mov regs_in+64(%rip), %r8\n mov regs_in+72(%rip), %r9\n"
    "mov regs_in+80(%rip), %r10\n mov regs_in+96(%rip), %r12\n"
    "mov regs_in+104(%rip), %r13\n mov regs_in+112(%rip), %r14\n"
    "mov regs_in+120(%rip), %r15\n"
    "syscall\n"
    "test %rax, %rax\n jz 1f\n"
    STORE_ALL("regs_out")
    "mov regs_in+56(%rip), %rsp\n"
    "pop %r15\n pop %r14\n pop %r13\n pop %r12\n pop %rbp\n pop %rbx\n ret\n"
    "1:\n"
    STORE_ALL("child_page")
    "movq $1, 128+child_page(%rip)\n"
    "mov $42, %edi\n mov $60, %eax\n syscall\n ud2\n"
    ".size regs_syscall, . - regs_syscall\n");

struct clone3_args {
    uint64_t flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size, tls;
};

static char thread_stack[16 * 1024] __attribute__((aligned(16)));

/* Append the names of the registers that differ from regs_in. */
static int differ(const char *who, const uint64_t *got, uint64_t want_sp, char *out, size_t n) {
    int bad = 0;
    for (int i = 0; i < NREGS; i++) {
        uint64_t want = i == RSP ? want_sp : regs_in[i];
        if (i == RAX || i == RCX || i == R11 || got[i] == want) continue;
        size_t used = strlen(out);
        snprintf(out + used, n - used, "%s%s=%#lx", bad++ ? " " : who, reg_name[i], (unsigned long)got[i]);
    }
    return bad;
}

/* `flags` < 0: the call takes no arguments, so its argument registers hold
 * marks like the others. */
static void case_regs(const char *name, long nr, long flags) {
    static struct clone3_args ca;
    int thread = flags >= 0 && (flags & CLONE_THREAD);
    uint64_t stack = thread ? (uintptr_t)(thread_stack + sizeof thread_stack) : 0;
    char why[512] = "";
    int status = 0;

    for (int i = 0; i < NREGS; i++) regs_in[i] = 0x5a00c0de00000001UL + 0x0001000000000010UL * i;
    memset(regs_out, 0, sizeof regs_out);
    memset(&child_page, 0, sizeof child_page);
    regs_in[RAX] = nr;
    if (nr == SYS_clone) {
        regs_in[RDI] = flags | (thread ? 0 : SIGCHLD);
        regs_in[RSI] = stack;
    } else if (nr == SYS_clone3) {
        ca = (struct clone3_args){ .flags = flags, .exit_signal = thread ? 0 : SIGCHLD,
            .stack = thread ? (uintptr_t)thread_stack : 0, .stack_size = thread ? sizeof thread_stack : 0 };
        regs_in[RDI] = (uintptr_t)&ca;
        regs_in[RSI] = sizeof ca;
    }
    regs_syscall();
    long id = (long)regs_out[RAX];
    if (id < 0) {
        snprintf(why, sizeof why, "the call returned %ld", id);
        report(name, 0, why);
        return;
    }
    if (thread) {
        for (int i = 0; i < 500 && !child_page.seen; i++) sleep_ms(10);
        sleep_ms(20); /* off its stack */
    } else if (waitpid((pid_t)id, &status, 0) != id || status != EXIT_CODE << 8) {
        snprintf(why, sizeof why, "child status %#x ", (unsigned)status);
    }
    int bad = differ("parent: ", regs_out, regs_in[RSP], why, sizeof why);
    if (!child_page.seen) strcat(why, " the child did not run");
    else bad += differ(bad ? "; child: " : "child: ", child_page.regs, stack ? stack : regs_in[RSP], why, sizeof why);
    report(name, !why[0], why);
}

/* ── vfork ───────────────────────────────────────────────────────────── */

enum how { BY_EXIT, BY_EXECVE, BY_FAILED_EXECVE };

static void case_vfork(const char *name, enum how how, long child_ms) {
    static volatile int done;
    static char *argv[] = { SELF, "child", NULL }, *envp[] = { NULL };
    char why[128] = "";
    int status = 0, want = how == BY_EXECVE ? EXEC_CODE : EXIT_CODE;

    done = 0;
    pid_t pid = vfork();
    if (pid == 0) {
        sleep_ms(child_ms);
        done = 1;
        if (how != BY_EXIT) execve(how == BY_EXECVE ? SELF : "/no/such/program", argv, envp);
        _exit(EXIT_CODE);
    }
    int was_done = done;
    if (pid < 0) {
        snprintf(why, sizeof why, "vfork: errno %d", errno);
    } else {
        pid_t r = waitpid(pid, &status, 0);
        if (!was_done)
            snprintf(why, sizeof why, "parent ran before the child was done, or the memory is not shared");
        else if (r != pid || status != want << 8)
            snprintf(why, sizeof why, "waitpid=%d (pid %d) status=%#x want exit %d", r, pid, (unsigned)status, want);
    }
    report(name, !why[0], why);
}

static void on_usr1(int sig) { (void)sig; child_page.regs[0] = 1; }

/* A fatal signal ends a parent that waits for its vfork child.  Nothing of the
 * parent runs any more, not even the handler of a signal that came first: the
 * child is using its stack.  The child goes on. */
static void case_vfork_killed(void) {
    char why[160];
    struct timespec t0, t1;
    int status = 0;

    memset(&child_page, 0, sizeof child_page);
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGUSR1, on_usr1);
        if (vfork() == 0) {
            child_page.seen = 1;
            sleep_ms(3000);
            child_page.seen = 2;
            _exit(0);
        }
        child_page.regs[1] = 1;
        _exit(1);
    }
    for (int i = 0; i < 500 && !child_page.seen; i++) sleep_ms(10);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    kill(pid, SIGUSR1);
    kill(pid, SIGTERM);
    pid_t r = waitpid(pid, &status, 0);
    uint64_t seen = child_page.seen;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    for (int i = 0; i < 800 && child_page.seen != 2; i++) sleep_ms(10);
    snprintf(why, sizeof why, "waitpid=%d status=%#x after %ld s, child at %d then %d, handler ran=%d, resumed=%d",
             r, (unsigned)status, (long)(t1.tv_sec - t0.tv_sec), (int)seen, (int)child_page.seen,
             (int)child_page.regs[0], (int)child_page.regs[1]);
    report("vfork: a fatal signal ends the waiting parent", r == pid && WIFSIGNALED(status)
        && WTERMSIG(status) == SIGTERM && seen == 1 && child_page.seen == 2
        && !child_page.regs[0] && !child_page.regs[1], why);
}

/* ── numbers ─────────────────────────────────────────────────────────── */

static void case_getsid(void) {
    int status = 0;
    pid_t pid = fork();
    if (pid == 0) {
        /* A new session, so that its id is not the parent's or 0. */
        pid_t me = getpid();
        if (setsid() != me) _exit(1);
        if (syscall(124, 0) != me || syscall(124, me) != me) _exit(2);
        if (syscall(124, 0x7ffffff0) != -1 || errno != ESRCH) _exit(3);
        _exit(EXIT_CODE);
    }
    waitpid(pid, &status, 0);
    char why[64];
    snprintf(why, sizeof why, "status %#x", (unsigned)status);
    report("getsid is call 124", pid > 0 && status == EXIT_CODE << 8, why);
}

/* Both return the previous id, whether or not the call changed it; -1 is no
 * valid id and changes nothing. */
static void case_setfsid(void) {
    long u = syscall(122, -1), g = syscall(123, -1);
    char why[96];
    snprintf(why, sizeof why, "setfsuid=%ld (euid %d) setfsgid=%ld (egid %d)", u, geteuid(), g, getegid());
    report("setfsuid is call 122, setfsgid 123", u == geteuid() && g == getegid(), why);
}

static void case_inotify(void) {
    char buf[512], why[128];
    int fd = syscall(253), fd1 = syscall(294, IN_NONBLOCK | IN_CLOEXEC);
    long wd = syscall(254, fd, "/tmp", IN_CREATE);
    int f = open("/tmp/proc-create-inotify", O_CREAT | O_WRONLY, 0600);
    close(f);
    long n = read(fd, buf, sizeof buf);
    long rm = syscall(255, fd, wd);
    long rm2 = syscall(255, fd, wd);
    int err = errno;
    snprintf(why, sizeof why, "init=%d init1=%d add=%ld read=%ld rm=%ld again=%ld errno=%d",
             fd, fd1, wd, n, rm, rm2, err);
    report("inotify_init, _add_watch, _rm_watch are calls 253, 254, 255",
           fd >= 0 && fd1 >= 0 && wd > 0 && n >= (long)sizeof(struct inotify_event) && rm == 0
               && rm2 == -1 && err == EINVAL, why);
    unlink("/tmp/proc-create-inotify");
    close(fd);
    close(fd1);
}

/* Create a file in /tmp; the number of bytes of events then read from `fd`. */
static long event_bytes(int fd) {
    char buf[512];
    close(open("/tmp/proc-create-inotify", O_CREAT | O_WRONLY, 0600));
    unlink("/tmp/proc-create-inotify");
    return read(fd, buf, sizeof buf);
}

/* Send `fd` into the socket `to`; it stays in flight until it is received. */
static int send_fd(int to, int fd) {
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } c = { { 0 } };
    struct iovec iov = { "x", 1 };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = c.buf, .msg_controllen = sizeof c.buf };
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &fd, sizeof fd);
    return sendmsg(to, &m, 0) == 1 ? 0 : -1;
}

static int receive_fd(int from) {
    union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } c = { { 0 } };
    char x;
    struct iovec iov = { &x, 1 };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = c.buf, .msg_controllen = sizeof c.buf };
    int fd = -1;
    if (recvmsg(from, &m, 0) == 1 && CMSG_FIRSTHDR(&m)) memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof fd);
    return fd;
}

/* The instance must survive each close of a copy. */
static void case_inotify_shared(void) {
    int sv[2], fd = inotify_init1(IN_NONBLOCK), wd = inotify_add_watch(fd, "/tmp", IN_CREATE);
    char why[128];
    pid_t pid = fork();
    if (pid == 0) _exit(close(fd));
    waitpid(pid, NULL, 0);
    long after_child = event_bytes(fd);
    close(dup(fd));
    close(dup2(fd, 60));
    long after_dup = event_bytes(fd);
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    int sent = send_fd(sv[0], fd);
    close(fd);
    int got = receive_fd(sv[1]);
    long after_pass = event_bytes(got);
    int same = inotify_add_watch(got, "/tmp", IN_CREATE);
    close(got);
    close(sv[0]);
    close(sv[1]);
    snprintf(why, sizeof why, "wd=%d events after a close in a child=%ld, of a dup=%ld, of a passed copy=%ld (sent=%d) wd=%d",
             wd, after_child, after_dup, after_pass, sent, same);
    report("inotify: closing a copy leaves the instance", wd > 0 && after_child > 0 && after_dup > 0
        && after_pass > 0 && same == wd, why);
}

/* The instance must go with its last copy.  Processes that together open more
 * instances than the kernel has (64) leave several copies of each open, or close
 * them in one call. */
static void case_inotify_released(void) {
    char why[64];
    int i, bad = 0;
    for (i = 0; i < 20 && !bad; i++) {
        int status = 0;
        pid_t pid = fork();
        if (pid == 0) {
            for (int k = 0; k < 4; k++) {
                int sv[2], fd = inotify_init1(IN_CLOEXEC);
                if (fd < 0 || inotify_add_watch(fd, "/tmp", IN_CREATE) < 0) _exit(1);
                if (dup(fd) < 0 || dup2(fd, 60) != 60) _exit(2); /* 60: replaces the last one */
                if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) || send_fd(sv[0], fd)) _exit(3);
            }
            if (i % 2) syscall(SYS_close_range, 3, 100, 0);
            _exit(0);
        }
        if (waitpid(pid, &status, 0) != pid || status) bad = status ? status : -1;
    }
    snprintf(why, sizeof why, "process %d: status %#x", i, (unsigned)bad);
    report("inotify: an exit releases the instance", !bad, why);
}

/* inotify(7): poll(2), select(2) and epoll(7) report a queued event; a read
 * without one blocks, or fails with EAGAIN if the descriptor is non-blocking;
 * a buffer that cannot be written is EFAULT, for pread(2) too.  inotify_init1(2):
 * IN_CLOEXEC, and EINVAL for an unknown flag. */
static void case_inotify_wait(void) {
    char buf[512], why[192];
    struct epoll_event ev = { .events = EPOLLIN }, out = { 0 };
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC), ep = epoll_create1(0), blk = inotify_init1(0);
    int flags_ok = fcntl(fd, F_GETFD) == FD_CLOEXEC && fcntl(blk, F_GETFD) == 0
        && inotify_init1(1) == -1 && errno == EINVAL;
    void *none = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    inotify_add_watch(fd, "/tmp", IN_CREATE);
    inotify_add_watch(blk, "/tmp", IN_CREATE);
    epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev);
    int empty = read(fd, buf, sizeof buf) == -1 && errno == EAGAIN;
    int before = epoll_wait(ep, &out, 1, 0);
    pid_t pid = fork();
    if (pid == 0) {
        sleep_ms(200);
        for (int i = 0; i < 2; i++) {
            close(open("/tmp/proc-create-wait", O_CREAT | O_WRONLY, 0600));
            unlink("/tmp/proc-create-wait");
        }
        _exit(0);
    }
    long blocked = read(blk, buf, sizeof buf);
    waitpid(pid, NULL, 0);
    int after = epoll_wait(ep, &out, 1, 2000);
    int fault = read(fd, none, 4096) == -1 && errno == EFAULT;
    event_bytes(blk); /* one more event for each */
    close(open("/tmp/proc-create-wait", O_CREAT | O_WRONLY, 0600));
    unlink("/tmp/proc-create-wait");
    int pfault = pread(fd, none, 4096, 0) == -1 && errno == EFAULT;
    snprintf(why, sizeof why, "flags=%d empty=%d epoll before=%d after=%d (%#x) blocking read=%ld fault=%d pread fault=%d",
             flags_ok, empty, before, after, out.events, blocked, fault, pfault);
    report("inotify: waiting, flags and bad buffers", flags_ok && empty && before == 0 && after == 1
        && out.events == EPOLLIN && blocked >= (long)sizeof(struct inotify_event) && fault && pfault, why);
    close(fd);
    close(blk);
    close(ep);
}

int main(int argc, char **argv) {
    const long vfork_flags = CLONE_VM | CLONE_VFORK;
    const long thread_flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;
    if (argc > 1 && strcmp(argv[1], "child") == 0) _exit(EXEC_CODE);
    if (mmap(&child_page, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_FIXED, -1, 0)
            != (void *)&child_page)
        return 99;
    case_regs("registers: fork", SYS_fork, -1);
    case_regs("registers: clone, copied memory", SYS_clone, 0);
    case_regs("registers: clone, CLONE_VM|CLONE_VFORK", SYS_clone, vfork_flags);
    case_regs("registers: clone, thread", SYS_clone, thread_flags);
    case_regs("registers: clone3, copied memory", SYS_clone3, 0);
    case_regs("registers: clone3, CLONE_VM|CLONE_VFORK", SYS_clone3, vfork_flags);
    case_regs("registers: clone3, thread", SYS_clone3, thread_flags);
    case_regs("registers: vfork", SYS_vfork, -1);
    case_getsid();
    case_setfsid();
    case_inotify();
    case_inotify_shared();
    case_inotify_released();
    case_inotify_wait();
    case_vfork("vfork: child calls _exit", BY_EXIT, 200);
    case_vfork("vfork: child calls _exit after 6 s", BY_EXIT, 6000);
    case_vfork("vfork: child calls execve", BY_EXECVE, 200);
    case_vfork("vfork: child's execve fails, then _exit", BY_FAILED_EXECVE, 200);
    case_vfork_killed();
    return failures;
}
