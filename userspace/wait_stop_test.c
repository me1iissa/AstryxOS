/* wait_stop_test.c — wait4(2) and waitid(2) report stopped and continued
 * children.
 *
 * Compiled by scripts/create-data-disk.sh (musl, static) and run by the kernel
 * test runner as /disk/bin/wait_stop_test.
 *
 * POSIX.1-2017 waitpid(), waitid(), sigaction(); wait4(2):
 *   - WUNTRACED / WSTOPPED report a stop: status (sig << 8) | 0x7f, or
 *     CLD_STOPPED with si_status = sig;
 *   - WCONTINUED reports a continue: status 0xffff, or CLD_CONTINUED with
 *     si_status = SIGCONT;
 *   - each is reported once, only to a wait that asks for it, and WNOWAIT
 *     leaves it to be reported again;
 *   - a new event replaces one that was not collected; the end of the child
 *     replaces both; the child stays alive and is reaped only after its exit;
 *   - a blocked wait ends when the event happens;
 *   - SIGCHLD is generated for it unless the action has SA_NOCLDSTOP, and the
 *     wait ends in both cases.
 *
 * The events come from the test kernel's side channel, getpid(CTL_MAGIC, op,
 * arg): OP_CHILD_EVENT records one for a process without stopping it, and
 * OP_WAIT_ASLEEP returns when every other thread of process `arg` is asleep.  With
 * the argument "host" real signals are used instead, to check the expectations
 * on a kernel with job control.
 *
 * One "[WAIT_STOP] PASS|FAIL <case>" line per case; exit status is the number
 * of failed cases.  A blocking wait that misses its event ends LIMIT_MS later,
 * with the child's exit.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CTL_MAGIC      0x45584954524c53UL
#define OP_WAIT_ASLEEP 4
#define OP_CHILD_EVENT 5
#define EXIT_CODE      33
#define LIMIT_MS       3000
#define BOTH           (WUNTRACED | WCONTINUED)
#define ST_STOP(sig)   ((sig) << 8 | 0x7f)
#define ST_CONT        0xffff

static int failures, host;
static int stop2 = SIGTSTP;          /* a second stop signal */
static volatile sig_atomic_t sigchlds;
static char d[200];

static long ctl(long op, long arg) { return syscall(SYS_getpid, CTL_MAGIC, op, arg); }

static void report(const char *name, int ok) {
    char buf[320];
    int n = snprintf(buf, sizeof buf, "[WAIT_STOP] %s %s%s%s\n", ok ? "PASS" : "FAIL",
                     name, ok ? "" : " : ", ok ? "" : d);
    if (n > 0) write(1, buf, (size_t)n);
    if (!ok) failures++;
}

/* A child that lives until it is released, then exits with EXIT_CODE. */
struct child { pid_t pid; int fd; };

static struct child spawn(void) {
    int p[2];
    struct child c = { -1, -1 };
    if (pipe(p) != 0) return c;
    c.pid = fork();
    if (c.pid == 0) {
        char b;
        while (read(p[0], &b, 1) < 0 && errno == EINTR) {}
        _exit(EXIT_CODE);
    }
    close(p[0]);
    c.fd = p[1];
    return c;
}

static void release(struct child c) {
    if (host) kill(c.pid, SIGCONT);
    write(c.fd, "x", 1);
}

/* `pid` stops by signal `sig`, or continues if sig is 0. */
static void post(pid_t pid, int sig) {
    if (!host) { ctl(OP_CHILD_EVENT, (long)pid << 8 | sig); return; }
    kill(pid, sig ? sig : SIGSTOP);
    usleep(20000);
    if (!sig) { kill(pid, SIGCONT); usleep(20000); }
}

/* Collect what is left, so that the next event is the only one. */
static void settle(pid_t pid) {
    int st;
    if (host) { kill(pid, SIGCONT); usleep(20000); }
    while (waitpid(pid, &st, BOTH | WNOHANG) > 0 && !WIFEXITED(st)) {}
}

/* Release and reap: the child must still be there and end normally. */
static int finish(struct child c) {
    int st = -1;
    release(c);
    pid_t r = waitpid(c.pid, &st, 0);
    close(c.fd);
    return r == c.pid && WIFEXITED(st) && WEXITSTATUS(st) == EXIT_CODE;
}

struct event { const char *name; int posted, sig, opt, status, code, value; };

static void case_options(const struct event *e) {
    char name[96];
    struct child c = spawn();
    int ok = 1;

    for (int i = 0; i < 4 && ok; i++) {
        int opt = (i & 1 ? WUNTRACED : 0) | (i & 2 ? WCONTINUED : 0), st = -1, st2 = -1;
        int want = e->posted && (opt & e->opt);
        settle(c.pid);
        if (e->posted) post(c.pid, e->sig);
        pid_t r = waitpid(c.pid, &st, opt | WNOHANG);
        pid_t r2 = waitpid(c.pid, &st2, BOTH | WNOHANG);
        ok = r == (want ? c.pid : 0) && (!want || st == e->status)
          && r2 == (e->posted && !want ? c.pid : 0) && (!r2 || st2 == e->status);
        snprintf(d, sizeof d, "options %#x: %d status %#x, then with both %d status %#x "
                 "(child %d, status %#x)", opt, (int)r, st, (int)r2, st2, (int)c.pid, e->status);
    }
    snprintf(name, sizeof name, "wait4 options, %s", e->name);
    report(name, ok);

    ok = 1;
    for (int i = 1; i < 8 && ok; i++) {
        int opt = (i & 1 ? WEXITED : 0) | (i & 2 ? WSTOPPED : 0) | (i & 4 ? WCONTINUED : 0);
        int want = e->posted && (opt & e->opt), st2 = -1;
        siginfo_t si;
        memset(&si, 0xa5, sizeof si);
        settle(c.pid);
        if (e->posted) post(c.pid, e->sig);
        int r = waitid(P_PID, (id_t)c.pid, &si, opt | WNOHANG);
        pid_t r2 = waitpid(c.pid, &st2, BOTH | WNOHANG);
        ok = r == 0 && si.si_pid == (want ? c.pid : 0)
          && (!want || (si.si_signo == SIGCHLD && si.si_code == e->code
                        && si.si_status == e->value && si.si_uid == getuid()))
          && r2 == (e->posted && !want ? c.pid : 0) && (!r2 || st2 == e->status);
        snprintf(d, sizeof d, "options %#x: %d pid %d code %d status %d, then wait4 %d status %#x "
                 "(child %d)", opt, r, (int)si.si_pid, si.si_code, si.si_status, (int)r2, st2,
                 (int)c.pid);
    }
    snprintf(name, sizeof name, "waitid options, %s", e->name);
    report(name, ok);

    if (e->posted) {
        siginfo_t a, b;
        int st = -1;
        memset(&a, 0, sizeof a); memset(&b, 0, sizeof b);
        settle(c.pid);
        post(c.pid, e->sig);
        waitid(P_PID, (id_t)c.pid, &a, e->opt | WNOWAIT | WNOHANG);
        waitid(P_PID, (id_t)c.pid, &b, e->opt | WNOWAIT | WNOHANG);
        pid_t r = waitpid(c.pid, &st, e->opt | WNOHANG);
        pid_t r2 = waitpid(c.pid, NULL, e->opt | WNOHANG);
        ok = a.si_pid == c.pid && a.si_code == e->code && b.si_pid == c.pid
          && b.si_code == e->code && r == c.pid && st == e->status && r2 == 0;
        snprintf(d, sizeof d, "WNOWAIT twice: pid %d code %d, pid %d code %d; then wait4 %d "
                 "status %#x, again %d", (int)a.si_pid, a.si_code, (int)b.si_pid, b.si_code,
                 (int)r, st, (int)r2);
        snprintf(name, sizeof name, "WNOWAIT keeps the event, %s", e->name);
        report(name, ok);
    }
    ok = finish(c);
    snprintf(d, sizeof d, "the child could not be reaped with its exit status");
    snprintf(name, sizeof name, "child alive and reapable after, %s", e->name);
    report(name, ok);
}

static void case_replace(void) {
    struct child c = spawn();
    int st = -1, st2 = -1;
    post(c.pid, SIGSTOP);
    post(c.pid, 0);
    pid_t r = waitpid(c.pid, NULL, WUNTRACED | WNOHANG);
    pid_t r2 = waitpid(c.pid, &st, WCONTINUED | WNOHANG);
    int ok = r == 0 && r2 == c.pid && st == ST_CONT;
    settle(c.pid);
    post(c.pid, 0);
    post(c.pid, SIGSTOP);
    pid_t r3 = waitpid(c.pid, NULL, WCONTINUED | WNOHANG);
    pid_t r4 = waitpid(c.pid, &st2, WUNTRACED | WNOHANG);
    ok = ok && r3 == 0 && r4 == c.pid && st2 == ST_STOP(SIGSTOP);
    snprintf(d, sizeof d, "stop, continue: %d, %d status %#x; continue, stop: %d, %d status %#x",
             (int)r, (int)r2, st, (int)r3, (int)r4, st2);
    report("a new event replaces the old one", ok);
    finish(c);
}

static void on_sigchld(int sig) { (void)sig; sigchlds++; }

static void set_sigchld(void (*handler)(int), int flags) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = handler;
    sa.sa_flags = flags;
    sigaction(SIGCHLD, &sa, NULL);
    sigchlds = 0;
}

/* POSIX leaves open which of several waitable children is reported.  Here it is
 * a dead one, so that a stop never delays a reap; "host" accepts either. */
static void case_dead_first(void) {
    siginfo_t si;
    int st = -1, st2 = -1;
    struct child a = spawn(), b = spawn();
    post(a.pid, SIGSTOP);
    release(b);
    waitid(P_PID, (id_t)b.pid, &si, WEXITED | WNOWAIT); /* b is waitable now */
    pid_t r = waitpid(-1, &st, WUNTRACED | WNOHANG);
    pid_t r2 = waitpid(-1, &st2, WUNTRACED | WNOHANG);
    int ok = (r == b.pid && WIFEXITED(st) && r2 == a.pid && st2 == ST_STOP(SIGSTOP))
          || (host && r == a.pid && st == ST_STOP(SIGSTOP) && r2 == b.pid && WIFEXITED(st2));
    snprintf(d, sizeof d, "wait(-1) %d status %#x, then %d status %#x (dead %d, stopped %d)",
             (int)r, st, (int)r2, st2, (int)b.pid, (int)a.pid);
    report("a dead child is reported before a stopped one", ok);
    close(b.fd);

    /* The end of a child replaces an event nobody collected. */
    settle(a.pid);
    post(a.pid, SIGSTOP);
    set_sigchld(on_sigchld, SA_RESTART);
    release(a);
    waitid(P_PID, (id_t)a.pid, &si, WEXITED | WNOWAIT);
    /* The SIGCHLD of the exit may come after the wait has ended. */
    for (int ms = 0; ms < LIMIT_MS && !sigchlds; ms++) usleep(1000);
    int ended = sigchlds;
    sigchlds = 0;
    post(a.pid, SIGSTOP); /* too late: it has ended */
    int late = sigchlds;
    set_sigchld(SIG_DFL, 0);
    memset(&si, 0, sizeof si);
    waitid(P_PID, (id_t)a.pid, &si, WSTOPPED | WNOHANG);
    st = -1;
    r = waitpid(a.pid, &st, BOTH | WNOHANG);
    ok = ended > 0 && late == 0 && si.si_pid == 0 && r == a.pid && WIFEXITED(st) && WEXITSTATUS(st) == EXIT_CODE;
    snprintf(d, sizeof d, "SIGCHLD: %d for the exit, %d for a stop after it; waitid(WSTOPPED) "
             "pid %d; wait4 %d status %#x", ended, late, (int)si.si_pid, (int)r, st);
    report("a dead child reports only its end", ok);
    close(a.fd);
}

/* Another process posts the event for `c` once this one is asleep.  It says so
 * on done[1], and releases `c` after `ms` or when it reads from quit[0]. */
static pid_t post_later(struct child c, int sig, int ms, int done[2], int quit[2]) {
    pid_t me = getpid();
    pipe(done); pipe(quit);
    pid_t p = fork();
    if (p == 0) {
        struct pollfd pf = { .fd = quit[0], .events = POLLIN };
        if (host) usleep(100000); else ctl(OP_WAIT_ASLEEP, me);
        post(c.pid, sig);
        write(done[1], "x", 1);
        poll(&pf, 1, ms);
        release(c);
        _exit(0);
    }
    return p;
}

static void end_later(pid_t p, struct child c, int done[2], int quit[2]) {
    write(quit[1], "x", 1);
    waitpid(p, NULL, 0);
    waitpid(c.pid, NULL, 0);
    close(c.fd);
    for (int i = 0; i < 2; i++) { close(done[i]); close(quit[i]); }
}

static void case_blocked(void) {
    int done[2], quit[2], st = -1;
    siginfo_t si;

    struct child c = spawn();
    pid_t p = post_later(c, stop2, LIMIT_MS, done, quit);
    pid_t r = waitpid(c.pid, &st, WUNTRACED);
    int ok = r == c.pid && st == ST_STOP(stop2);
    snprintf(d, sizeof d, "wait4 %d status %#x (want %d, %#x)", (int)r, st, (int)c.pid,
             ST_STOP(stop2));
    report("a blocked wait4 ends when the child stops", ok);
    end_later(p, c, done, quit);

    c = spawn();
    p = post_later(c, 0, LIMIT_MS, done, quit);
    memset(&si, 0, sizeof si);
    int e = waitid(P_PID, (id_t)c.pid, &si, WCONTINUED);
    ok = e == 0 && si.si_pid == c.pid && si.si_code == CLD_CONTINUED && si.si_status == SIGCONT;
    snprintf(d, sizeof d, "waitid %d pid %d code %d status %d", e, (int)si.si_pid, si.si_code,
             si.si_status);
    report("a blocked waitid ends when the child continues", ok);
    end_later(p, c, done, quit);

    /* A wait that did not ask sleeps on until the child ends. */
    c = spawn();
    p = post_later(c, SIGSTOP, 200, done, quit);
    st = -1;
    r = waitpid(c.pid, &st, 0);
    ok = r == c.pid && WIFEXITED(st) && WEXITSTATUS(st) == EXIT_CODE;
    snprintf(d, sizeof d, "wait4 %d status %#x (want the exit)", (int)r, st);
    report("a blocked wait4 without WUNTRACED ignores the stop", ok);
    end_later(p, c, done, quit);
}

static void case_sigchld(void) {
    int done[2], quit[2], st = -1;
    char b;
    struct child c = spawn();

    /* The event is posted by this process, so a SIGCHLD for it has been
     * delivered when post() returns. */
    set_sigchld(on_sigchld, SA_RESTART);
    post(c.pid, SIGSTOP);
    int stop = sigchlds;
    settle(c.pid);
    sigchlds = 0;
    post(c.pid, 0);
    int cont = sigchlds;
    snprintf(d, sizeof d, "%d for a stop, %d for a continue", stop, cont);
    report("SIGCHLD for a stop and a continue", stop > 0 && cont > 0);

    set_sigchld(on_sigchld, SA_RESTART | SA_NOCLDSTOP);
    settle(c.pid);
    post(c.pid, SIGSTOP);
    post(c.pid, 0);
    snprintf(d, sizeof d, "%d", (int)sigchlds);
    report("no SIGCHLD with SA_NOCLDSTOP", sigchlds == 0);
    set_sigchld(SIG_DFL, 0);
    finish(c);

    set_sigchld(on_sigchld, SA_RESTART | SA_NOCLDSTOP);
    c = spawn();
    pid_t p = post_later(c, SIGSTOP, LIMIT_MS, done, quit);
    pid_t r = waitpid(c.pid, &st, WUNTRACED);
    read(done[0], &b, 1);            /* the poster is past the event */
    int early = sigchlds;
    int ok = r == c.pid && st == ST_STOP(SIGSTOP) && early == 0;
    snprintf(d, sizeof d, "wait4 %d status %#x (want %d, %#x), %d SIGCHLD", (int)r, st,
             (int)c.pid, ST_STOP(SIGSTOP), early);
    report("SA_NOCLDSTOP: a blocked wait4 still ends", ok);
    end_later(p, c, done, quit);
    snprintf(d, sizeof d, "none");
    report("SA_NOCLDSTOP: SIGCHLD still sent for an exit", sigchlds > 0);
    set_sigchld(SIG_DFL, 0);
}

int main(int argc, char **argv) {
    (void)argv;
    host = argc > 1;
    if (host) stop2 = SIGSTOP; /* SIGTSTP does nothing in an orphaned group */
    const struct event events[] = {
        { "no event", 0, 0, 0, 0, 0, 0 },
        { "stopped by SIGSTOP", 1, SIGSTOP, WUNTRACED, ST_STOP(SIGSTOP), CLD_STOPPED, SIGSTOP },
        { "stopped by SIGTSTP", 1, stop2, WUNTRACED, ST_STOP(stop2), CLD_STOPPED, stop2 },
        { "continued", 1, 0, WCONTINUED, ST_CONT, CLD_CONTINUED, SIGCONT },
    };
    for (unsigned i = 0; i < sizeof events / sizeof *events; i++) case_options(&events[i]);
    case_replace();
    case_dead_first();
    case_blocked();
    case_sigchld();
    int n = snprintf(d, sizeof d, "[WAIT_STOP] done failures=%d\n", failures);
    write(1, d, (size_t)n);
    return failures;
}
