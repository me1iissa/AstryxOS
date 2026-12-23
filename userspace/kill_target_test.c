/* kill_target_test.c — whom kill(2), tkill(2), tgkill(2) and setpgid(2)
 * address, and the errors they return.
 *
 * Built by scripts/create-data-disk.sh, run by the kernel test runner
 * (test_kill_and_setpgid_targets).  The signal used is SIGURG: its default
 * action is to ignore it, so a kill() that reaches too far leaves processes
 * outside this program unharmed.  On a host, run it in a PID namespace of its
 * own (unshare -Urpf --mount-proc), because kill(-1) means every process there.
 *
 * One "[KILLTGT] PASS|FAIL <case>" line per case, then "[KILLTGT] done
 * failures=N"; the exit status is N.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NO_PROCESS 0x3ffffff0   /* above every process and thread ID in use */
#define AGENTS 6

/* Shared by all processes of the test.  Slot 0 is the main process. */
static struct shared {
    volatile int got[AGENTS];       /* SIGURGs handled */
    volatile int ready[AGENTS];
    volatile int grandchild;
    volatile int result;            /* of a call made by an agent; 1 = none yet */
    volatile int stop;
} *sh;

static int self;                    /* own slot */
static int failures;

static void report(const char *name, int ok, const char *detail) {
    char buf[320];
    int n = snprintf(buf, sizeof buf, "[KILLTGT] %s %s%s%s\n", ok ? "PASS" : "FAIL",
                     name, ok ? "" : " : ", ok ? "" : detail);
    if (n > 0) write(1, buf, (size_t)n);
    if (!ok) failures++;
}

/* The result of a call: what it returned, or -errno. */
#define RES(call) (errno = 0, (int)(call) == -1 ? -errno : 0)

static void expect(const char *name, int got, int want) {
    char d[64];
    snprintf(d, sizeof d, "%d, want %d", got, want);
    report(name, got == want, d);
}

static void sleep_ms(long ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

/* Wait up to 2 s for `cond`. */
#define WAIT_FOR(cond) do { for (int i_ = 0; i_ < 200 && !(cond); i_++) sleep_ms(10); } while (0)

static void on_urg(int sig) { (void)sig; sh->got[self]++; }

enum { STAY, OWN_GROUP, OWN_SESSION };

static void catch_urg(void) {
    struct sigaction sa = { .sa_handler = on_urg };
    sigaction(SIGURG, &sa, NULL);
}

/* Child side: take `slot`, move to a group or session, and be ready.  The
 * handler is installed anew: what fork(2) inherits is not tested here. */
static void agent_start(int slot, int where) {
    self = slot;
    catch_urg();
    if (where == OWN_GROUP) setpgid(0, 0);
    if (where == OWN_SESSION) setsid();
    sh->ready[slot] = 1;
}

/* Stay, taking signals, until told to stop (at most 20 s). */
static void agent_idle(void) {
    for (int i = 0; i < 2000 && !sh->stop; i++) sleep_ms(10);
    sh->ready[self] = 0;
    _exit(0);
}

static pid_t agent(int slot, int where) {
    pid_t p = fork();
    if (p == 0) { agent_start(slot, where); agent_idle(); }
    WAIT_FOR(sh->ready[slot]);
    return p;
}

static void begin(void) {
    memset((void *)sh, 0, sizeof *sh);
    sh->result = 1;
}

/* No agent may be left over for the next case, not even a grandchild, which
 * cannot be waited for. */
static void end(void) {
    sh->stop = 1;
    for (int i = 0; i < AGENTS; i++) WAIT_FOR(!sh->ready[i]);
    while (wait(NULL) > 0) {}
}

/* Wait for the slots of `want` that expect a signal, give a wrong one time to
 * arrive as well, and compare all. */
static void expect_counts(const char *name, const int want[AGENTS]) {
    char d[160];
    int ok = 1, n = 0;
    for (int i = 0; i < AGENTS; i++) if (want[i]) WAIT_FOR(sh->got[i]);
    sleep_ms(100);
    n += snprintf(d, sizeof d, "result %d, SIGURGs per process:", sh->result);
    for (int i = 0; i < AGENTS; i++) {
        if (sh->got[i] != want[i]) ok = 0;
        n += snprintf(d + n, sizeof d - (size_t)n, " %d(want %d)", sh->got[i], want[i]);
    }
    report(name, ok && sh->result == 0, d);
}

/* kill(0): the caller's group, the caller included, and no other group. */
static void case_own_group(void) {
    begin();
    agent(1, OWN_GROUP);
    if (fork() == 0) {
        agent_start(2, OWN_GROUP);
        agent(3, STAY);
        sh->result = RES(kill(0, SIGURG));
        agent_idle();
    }
    WAIT_FOR(sh->result != 1);
    expect_counts("kill(0) reaches the caller's group only", (int[AGENTS]){ 0, 0, 1, 1 });
    end();
}

/* kill(-1): every process but the caller, whatever its group or session. */
static void case_everyone(void) {
    begin();
    agent(1, OWN_GROUP);
    if (fork() == 0) {
        agent_start(2, OWN_SESSION);
        agent(3, STAY);
        sh->result = RES(kill(-1, SIGURG));
        agent_idle();
    }
    WAIT_FOR(sh->result != 1);
    expect_counts("kill(-1) reaches all but the caller", (int[AGENTS]){ 1, 1, 0, 1 });
    end();
}

static void case_group_by_number(void) {
    begin();
    pid_t a = agent(1, OWN_GROUP);
    agent(2, OWN_GROUP);
    sh->result = RES(kill(-a, SIGURG));
    expect_counts("kill(-group) reaches that group only", (int[AGENTS]){ 0, 1 });
    expect("kill(-group, 0)", RES(kill(-a, 0)), 0);
    end();
}

static void case_kill_errors(void) {
    begin();
    expect("kill(0, 0)", RES(kill(0, 0)), 0);
    expect("kill(no such process)", RES(kill(NO_PROCESS, SIGURG)), -ESRCH);
    expect("kill(no such group)", RES(kill(-NO_PROCESS, SIGURG)), -ESRCH);
    expect("kill(INT_MIN)", RES(syscall(SYS_kill, INT_MIN, SIGURG)), -ESRCH);
    expect("kill(self, 65)", RES(syscall(SYS_kill, getpid(), 65)), -EINVAL);
    expect("kill(self, -1)", RES(syscall(SYS_kill, getpid(), -1)), -EINVAL);

    /* A process exists, and is in its group, until it is waited for. */
    pid_t z = fork();
    if (z == 0) { setpgid(0, 0); _exit(0); }
    siginfo_t si;
    waitid(P_PID, (id_t)z, &si, WEXITED | WNOWAIT);
    expect("kill(zombie)", RES(kill(z, SIGURG)), 0);
    expect("kill(group of a zombie)", RES(kill(-z, SIGURG)), 0);
    waitpid(z, NULL, 0);
    expect("kill(collected child)", RES(kill(z, SIGURG)), -ESRCH);
    expect("kill(group of a collected child)", RES(kill(-z, SIGURG)), -ESRCH);
    end();
}

static int tgkill_(int tgid, int tid, int sig) { return RES(syscall(SYS_tgkill, tgid, tid, sig)); }
static int tkill_(int tid, int sig) { return RES(syscall(SYS_tkill, tid, sig)); }
static int tgsigqueue_code(int tgid, int tid, int sig, int code) {
    siginfo_t si;
    memset(&si, 0, sizeof si);
    si.si_signo = sig;
    si.si_code = code;
    return RES(syscall(SYS_rt_tgsigqueueinfo, tgid, tid, sig, &si));
}
static int tgsigqueue(int tgid, int tid, int sig) {
    return tgsigqueue_code(tgid, tid, sig, SI_QUEUE);
}

static void *thread_main(void *tid) {
    *(volatile int *)tid = (int)syscall(SYS_gettid);
    return NULL;
}

static void case_threads(void) {
    begin();
    int pid = getpid(), tid = (int)syscall(SYS_gettid);
    pid_t child = fork();
    if (child == 0) {
        agent_start(1, STAY);
        sh->grandchild = (int)syscall(SYS_gettid);   /* its own thread ID */
        agent_idle();
    }
    WAIT_FOR(sh->grandchild);
    int other = sh->grandchild;

    expect("tgkill(own pair)", tgkill_(pid, tid, SIGURG), 0);
    expect("tgkill(process ID as thread ID)", tgkill_(pid, pid, SIGURG), 0);
    expect("tkill(own thread)", tkill_(tid, SIGURG), 0);
    sh->result = tgkill_(child, other, SIGURG);
    expect_counts("signals to a pair reach that process", (int[AGENTS]){ 3, 1 });

    expect("tgkill(own process, thread of another)", tgkill_(pid, other, SIGURG), -ESRCH);
    expect("tgkill(other process, own thread)", tgkill_(child, tid, SIGURG), -ESRCH);
    expect("tgkill(no such thread)", tgkill_(pid, NO_PROCESS, SIGURG), -ESRCH);
    expect("tgkill(wrong pair, 0)", tgkill_(child, tid, 0), -ESRCH);
    expect("rt_tgsigqueueinfo(wrong pair)", tgsigqueue(child, tid, SIGURG), -ESRCH);
    expect("rt_tgsigqueueinfo(wrong pair, 0)", tgsigqueue(child, tid, 0), -ESRCH);

    /* rt_tgsigqueueinfo(2): only to itself may a process send a code that says
     * the signal comes from the kernel, kill() or tgkill(). */
    void *hole = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    expect("rt_tgsigqueueinfo(other, SI_USER)", tgsigqueue_code(child, other, SIGURG, SI_USER), -EPERM);
    expect("rt_tgsigqueueinfo(other, SI_KERNEL)", tgsigqueue_code(child, other, SIGURG, SI_KERNEL), -EPERM);
    expect("rt_tgsigqueueinfo(other, SI_TKILL)", tgsigqueue_code(child, other, SIGURG, SI_TKILL), -EPERM);
    expect("rt_tgsigqueueinfo(other, SI_USER, 0)", tgsigqueue_code(child, other, 0, SI_USER), -EPERM);
    expect("rt_tgsigqueueinfo(NULL info)",
           RES(syscall(SYS_rt_tgsigqueueinfo, pid, tid, SIGURG, NULL)), -EFAULT);
    expect("rt_tgsigqueueinfo(unreadable info)",
           RES(syscall(SYS_rt_tgsigqueueinfo, pid, tid, SIGURG, hole)), -EFAULT);
    munmap(hole, 4096);
    expect("rt_tgsigqueueinfo(self, SI_USER)", tgsigqueue_code(pid, tid, SIGURG, SI_USER), 0);
    sh->result = tgsigqueue(child, other, SIGURG);
    expect_counts("the refused calls sent nothing", (int[AGENTS]){ 4, 2 });

    expect("tkill(no such thread)", tkill_(NO_PROCESS, SIGURG), -ESRCH);
    expect("tgkill(pid, 0)", tgkill_(pid, 0, SIGURG), -EINVAL);
    expect("tgkill(-1, tid)", tgkill_(-1, tid, SIGURG), -EINVAL);
    expect("tkill(0)", tkill_(0, SIGURG), -EINVAL);
    expect("tkill(-1)", tkill_(-1, SIGURG), -EINVAL);

    /* A joined thread may still be on its way out of the kernel. */
    volatile int ended = 0;
    pthread_t t;
    int r = pthread_create(&t, NULL, thread_main, (void *)&ended);
    if (r == 0) {
        pthread_join(t, NULL);
        WAIT_FOR((r = tgkill_(pid, ended, SIGURG)) != 0);
    }
    expect("tgkill(thread that has ended)", r, -ESRCH);
    end();
}

/* The child of case_setpgid that has executed a program: this one. */
static int exec_child(void) {
    char c = 'x';
    write(4, &c, 1);        /* the new program runs */
    read(3, &c, 1);         /* until the parent closes its end */
    return 0;
}

static void case_setpgid(const char *path) {
    int st;
    begin();
    pid_t a = agent(1, STAY), b = agent(2, STAY), s = agent(3, OWN_SESSION);

    expect("setpgid(child, 0)", RES(setpgid(a, 0)), 0);
    expect("getpgid(child) is its own", getpgid(a), a);
    expect("setpgid(child, group in the session)", RES(setpgid(b, a)), 0);
    expect("getpgid(child) is the other's", getpgid(b), a);
    expect("setpgid(child, -1)", RES(setpgid(a, -1)), -EINVAL);
    expect("setpgid(no such process)", RES(setpgid(NO_PROCESS, 0)), -ESRCH);
    expect("setpgid(child, no such group)", RES(setpgid(a, NO_PROCESS)), -EPERM);
    expect("setpgid(child, group in another session)", RES(setpgid(a, s)), -EPERM);
    expect("setpgid(child in another session)", RES(setpgid(s, 0)), -EPERM);
    expect("getpgid(child) unchanged by errors", getpgid(a), a);

    pid_t c = fork();
    if (c == 0) {
        self = 4;
        if (setpgid(getppid(), 0) != -1 || errno != ESRCH) _exit(1);  /* not a child */
        if (setpgid(a, 0) != -1 || errno != ESRCH) _exit(2);          /* a sibling */
        if (setpgid(0, a) != 0 || getpgid(0) != a) _exit(3);
        if (setpgid(0, 0) != 0 || getpgid(0) != getpid()) _exit(4);
        _exit(0);
    }
    waitpid(c, &st, 0);
    expect("setpgid by a child: failed step", WIFEXITED(st) ? WEXITSTATUS(st) : -1, 0);

    c = fork();
    if (c == 0) {
        setsid();
        _exit(setpgid(0, 0) == -1 ? errno : 0);
    }
    waitpid(c, &st, 0);
    expect("setpgid of a session leader", WIFEXITED(st) ? -WEXITSTATUS(st) : 1, -EPERM);

    int up[2], down[2];
    char x;
    if (pipe(up) || pipe(down)) { report("pipes", 0, "pipe"); end(); return; }
    c = fork();
    if (c == 0) {
        int in = dup(down[0]), out = dup(up[1]);   /* clear of 3 and 4 */
        for (int fd = 3; fd < in && fd < out; fd++) close(fd);
        dup2(in, 3); dup2(out, 4);
        close(in); close(out);
        execl(path, path, "exec-child", (char *)NULL);
        _exit(127);
    }
    close(up[1]); close(down[0]);
    int before = getpgid(c), running = read(up[0], &x, 1) == 1;
    expect("the child executes a program", running, 1);
    expect("setpgid(child after execve)", RES(setpgid(c, 0)), -EACCES);
    expect("getpgid(child after execve) unchanged", getpgid(c), before);
    close(up[0]); close(down[1]);
    waitpid(c, NULL, 0);
    end();
}

int main(int argc, char **argv) {
    char d[64];
    if (argc > 1 && !strcmp(argv[1], "exec-child")) return exec_child();
    sh = mmap(NULL, sizeof *sh, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) return 99;
    catch_urg();

    case_own_group();
    case_everyone();
    case_group_by_number();
    case_kill_errors();
    case_threads();
    case_setpgid(argv[0]);

    int n = snprintf(d, sizeof d, "[KILLTGT] done failures=%d\n", failures);
    write(1, d, (size_t)n);
    return failures;
}
