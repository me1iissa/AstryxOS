/* wait_test.c — wait4(2) / waitpid(2) / wait(2) / waitid(2) status reporting.
 *
 * Compiled by scripts/create-data-disk.sh:
 *   musl-gcc -static -no-pie -O2 -o build/wait_test userspace/wait_test.c
 * and run by the kernel test runner (Test 46b, "wait4/waitid status").
 *
 * Checks the POSIX.1-2017 wait()/waitpid()/waitid() contract and the
 * <sys/wait.h> status macros:
 *   - WIFEXITED/WEXITSTATUS for children that exit with distinct codes;
 *   - waitpid(pid) reaps exactly that child (reverse-order reaping);
 *   - WIFSIGNALED/WTERMSIG for children killed by SIGTERM and SIGKILL;
 *   - WNOHANG returns 0 while a matching child is still running, and a
 *     blocking wait then waits for it (no spurious ECHILD);
 *   - wait() with no children fails with ECHILD promptly;
 *   - pid selectors 0 (caller's process group) and < -1 (group -pid);
 *   - waitid() fills si_signo/si_code/si_pid/si_uid/si_status, honours
 *     WNOHANG and WNOWAIT, and accepts a WSTOPPED/WCONTINUED-only wait;
 *   - a kernel-half or unmapped status / siginfo pointer yields EFAULT.
 *
 * One "[WAIT_TEST] PASS|FAIL <case>" line per case; exit status is the
 * number of failed cases (0 = all passed).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* An address in the kernel half of the x86-64 canonical address space.  A
 * conforming kernel must refuse to write through it on the caller's behalf. */
#define KERNEL_ADDR 0xffff800000000000UL
/* A user-half address that no mapping covers (the first page is never
 * mapped in a static non-PIE image). */
#define UNMAPPED_USER_ADDR 0x1000UL

static int failures;

static void report(const char *name, int ok, const char *detail) {
    char buf[256];
    int n = snprintf(buf, sizeof buf, "[WAIT_TEST] %s %s%s%s\n",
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

static void sleep_ms(long ms) {
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

/* fork a child that sleeps `delay_ms` then exits with `code`. */
static pid_t spawn_exit(int code, long delay_ms) {
    pid_t p = fork();
    if (p == 0) {
        if (delay_ms > 0) sleep_ms(delay_ms);
        _exit(code);
    }
    return p;
}

/* Reap anything left over so a failed case cannot poison the next one. */
static void drain(void) {
    while (waitpid(-1, NULL, WNOHANG) > 0) {}
}

static void case_exit_codes_specific_pid(void) {
    const int codes[3] = { 3, 7, 200 };
    pid_t pids[3];
    char d[160];
    int ok = 1;
    for (int i = 0; i < 3; i++) pids[i] = spawn_exit(codes[i], 0);
    /* Reap in reverse creation order: each waitpid(pid) must return that pid. */
    for (int i = 2; i >= 0; i--) {
        int st = -1;
        pid_t r = waitpid(pids[i], &st, 0);
        if (ok && (r != pids[i] || !WIFEXITED(st) || WEXITSTATUS(st) != codes[i])) {
            snprintf(d, sizeof d, "child %d: waitpid=%d (want %d) status=0x%x "
                     "(want exit %d)", i, (int)r, (int)pids[i], st, codes[i]);
            ok = 0;
        }
    }
    report("exit codes via waitpid(pid)", ok, ok ? "" : d);
    drain();
}

static void case_wait_any(void) {
    char d[160];
    pid_t p = spawn_exit(42, 0);
    int st = -1;
    pid_t r = wait(&st);
    int ok = r == p && WIFEXITED(st) && WEXITSTATUS(st) == 42;
    snprintf(d, sizeof d, "wait=%d (want %d) status=0x%x", (int)r, (int)p, st);
    report("wait() any child", ok, ok ? "" : d);
    drain();
}

static void case_signaled(int sig, const char *name) {
    char d[160];
    pid_t p = fork();
    if (p == 0) {
        kill(getpid(), sig);
        /* Only reached if the signal did not terminate us. */
        _exit(99);
    }
    int st = -1;
    pid_t r = waitpid(p, &st, 0);
    int ok = r == p && WIFSIGNALED(st) && WTERMSIG(st) == sig && !WIFEXITED(st);
    snprintf(d, sizeof d, "waitpid=%d status=0x%x (want signaled by %d)",
             (int)r, st, sig);
    report(name, ok, ok ? "" : d);
    drain();
}

static void case_wnohang_then_block(void) {
    char d[160];
    /* Long enough that a fixed retry budget in the kernel would give up. */
    pid_t p = spawn_exit(5, 1500);
    int st = -1;
    pid_t r = waitpid(p, &st, WNOHANG);
    int ok = r == 0;
    snprintf(d, sizeof d, "WNOHANG with live child returned %d errno=%d", (int)r,
             r < 0 ? errno : 0);
    report("WNOHANG with live child returns 0", ok, ok ? "" : d);

    st = -1;
    r = waitpid(p, &st, 0);
    ok = r == p && WIFEXITED(st) && WEXITSTATUS(st) == 5;
    snprintf(d, sizeof d, "blocking waitpid=%d errno=%d status=0x%x", (int)r,
             r < 0 ? errno : 0, st);
    report("blocking wait outlives slow child", ok, ok ? "" : d);
    drain();
}

static void case_echild(void) {
    char d[160];
    drain();
    errno = 0;
    pid_t r = waitpid(-1, NULL, WNOHANG);
    int ok = r == -1 && errno == ECHILD;
    snprintf(d, sizeof d, "waitpid(-1,WNOHANG) no children = %d errno=%d", (int)r,
             errno);
    report("WNOHANG with no children is ECHILD", ok, ok ? "" : d);

    long t0 = now_ms();
    errno = 0;
    r = wait(NULL);
    long dt = now_ms() - t0;
    ok = r == -1 && errno == ECHILD && dt < 1000;
    snprintf(d, sizeof d, "wait() no children = %d errno=%d after %ld ms", (int)r,
             errno, dt);
    report("wait() with no children is prompt ECHILD", ok, ok ? "" : d);
}

static void case_pgrp_selectors(void) {
    char d[200];
    /* Child A moves into its own process group; child B stays in ours.
     * setpgid() is issued by both parent and child (the usual job-control
     * idiom) so the group change is in place whoever runs first. */
    pid_t a = fork();
    if (a == 0) {
        setpgid(0, 0);
        sleep_ms(200);
        _exit(11);
    }
    setpgid(a, a);
    pid_t b = spawn_exit(12, 0);

    int st = -1;
    pid_t r = waitpid(0, &st, 0);
    int ok = r == b && WIFEXITED(st) && WEXITSTATUS(st) == 12;
    snprintf(d, sizeof d, "waitpid(0)=%d (want B=%d) status=0x%x", (int)r, (int)b, st);
    report("waitpid(0) reaps own-group child only", ok, ok ? "" : d);

    errno = 0;
    r = waitpid(0, &st, WNOHANG);
    ok = r == -1 && errno == ECHILD;
    snprintf(d, sizeof d, "waitpid(0,WNOHANG) with only other-group child = %d "
             "errno=%d", (int)r, errno);
    report("waitpid(0) ignores other-group child", ok, ok ? "" : d);

    st = -1;
    r = waitpid(-a, &st, 0);
    ok = r == a && WIFEXITED(st) && WEXITSTATUS(st) == 11;
    snprintf(d, sizeof d, "waitpid(-%d)=%d status=0x%x", (int)a, (int)r, st);
    report("waitpid(-pgid) reaps that group", ok, ok ? "" : d);
    drain();
}

static void case_waitid(void) {
    char d[200];
    siginfo_t si;

    pid_t p = spawn_exit(9, 0);
    memset(&si, 0xa5, sizeof si);
    int r = waitid(P_PID, (id_t)p, &si, WEXITED);
    int ok = r == 0 && si.si_signo == SIGCHLD && si.si_code == CLD_EXITED &&
             si.si_pid == p && si.si_uid == getuid() && si.si_status == 9;
    snprintf(d, sizeof d, "r=%d signo=%d code=%d pid=%d(want %d) uid=%d status=%d",
             r, si.si_signo, si.si_code, (int)si.si_pid, (int)p, (int)si.si_uid,
             si.si_status);
    report("waitid exited child fills siginfo", ok, ok ? "" : d);

    p = fork();
    if (p == 0) { kill(getpid(), SIGKILL); _exit(99); }
    memset(&si, 0, sizeof si);
    r = waitid(P_ALL, 0, &si, WEXITED);
    ok = r == 0 && si.si_code == CLD_KILLED && si.si_pid == p &&
         si.si_status == SIGKILL;
    snprintf(d, sizeof d, "r=%d code=%d pid=%d status=%d", r, si.si_code,
             (int)si.si_pid, si.si_status);
    report("waitid killed child is CLD_KILLED", ok, ok ? "" : d);

    p = spawn_exit(4, 400);
    memset(&si, 0xa5, sizeof si);
    r = waitid(P_PID, (id_t)p, &si, WEXITED | WNOHANG);
    ok = r == 0 && si.si_pid == 0;
    snprintf(d, sizeof d, "r=%d errno=%d si_pid=%d", r, r ? errno : 0,
             (int)si.si_pid);
    report("waitid WNOHANG with live child", ok, ok ? "" : d);

    memset(&si, 0, sizeof si);
    r = waitid(P_PID, (id_t)p, &si, WEXITED | WNOWAIT);
    int st = -1;
    /* The child has exited (the blocking waitid above returned), so a
     * non-blocking reap must find it if WNOWAIT left it in place. */
    pid_t w = waitpid(p, &st, WNOHANG);
    ok = r == 0 && si.si_pid == p && si.si_status == 4 && w == p &&
         WIFEXITED(st) && WEXITSTATUS(st) == 4;
    snprintf(d, sizeof d, "waitid(WNOWAIT)=%d si_pid=%d then waitpid=%d st=0x%x",
             r, (int)si.si_pid, (int)w, st);
    report("waitid WNOWAIT leaves child waitable", ok, ok ? "" : d);
    drain();
}

/* waitid() with only WSTOPPED/WCONTINUED is a valid request (POSIX.1-2017
 * waitid(): "at least one of" WEXITED, WSTOPPED, WCONTINUED).  No child here
 * ever stops, so nothing is reported: WNOHANG gives 0 with si_pid == 0, and a
 * blocking wait ends with ECHILD once the only matching child has terminated
 * (a terminated child can no longer stop or continue), leaving that child
 * waitable for a WEXITED wait. */
static void case_waitid_stop_only(void) {
    char d[200];
    siginfo_t si;
    pid_t p = spawn_exit(6, 300);
    memset(&si, 0xa5, sizeof si);
    int r = waitid(P_PID, (id_t)p, &si, WSTOPPED | WCONTINUED | WNOHANG);
    int ok = r == 0 && si.si_pid == 0;
    snprintf(d, sizeof d, "r=%d errno=%d si_pid=%d", r, r ? errno : 0,
             (int)si.si_pid);
    report("waitid WSTOPPED|WNOHANG with live child", ok, ok ? "" : d);

    errno = 0;
    r = waitid(P_PID, (id_t)p, &si, WSTOPPED);
    int e = errno;
    int st = -1;
    pid_t w = waitpid(p, &st, 0);
    ok = r == -1 && e == ECHILD && w == p && WIFEXITED(st) && WEXITSTATUS(st) == 6;
    snprintf(d, sizeof d, "waitid(WSTOPPED)=%d errno=%d then waitpid=%d st=0x%x",
             r, e, (int)w, st);
    report("waitid WSTOPPED ends ECHILD when child exits", ok, ok ? "" : d);
    drain();
}

static void case_efault(void) {
    char d[160];
    pid_t p = spawn_exit(0, 0);
    errno = 0;
    long r = syscall(SYS_wait4, p, (int *)KERNEL_ADDR, 0, NULL);
    int ok = r == -1 && errno == EFAULT;
    snprintf(d, sizeof d, "wait4(kernel wstatus)=%ld errno=%d", r, errno);
    report("wait4 kernel-address wstatus is EFAULT", ok, ok ? "" : d);
    /* A failing call may or may not have consumed the child; only reap it
     * here if the call did not report it. */
    if (r != p) waitpid(p, NULL, 0);

    p = spawn_exit(0, 0);
    errno = 0;
    r = syscall(SYS_wait4, p, (int *)UNMAPPED_USER_ADDR, 0, NULL);
    ok = r == -1 && errno == EFAULT;
    snprintf(d, sizeof d, "wait4(unmapped wstatus)=%ld errno=%d", r, errno);
    report("wait4 unmapped wstatus is EFAULT", ok, ok ? "" : d);
    if (r != p) waitpid(p, NULL, 0);

    p = spawn_exit(0, 0);
    errno = 0;
    r = syscall(SYS_waitid, P_PID, p, (void *)KERNEL_ADDR, WEXITED, NULL);
    ok = r == -1 && errno == EFAULT;
    snprintf(d, sizeof d, "waitid(kernel infop)=%ld errno=%d", r, errno);
    report("waitid kernel-address infop is EFAULT", ok, ok ? "" : d);
    if (r != 0) waitpid(p, NULL, 0);

    p = spawn_exit(0, 0);
    errno = 0;
    r = syscall(SYS_wait4, p, NULL, 0, (struct rusage *)KERNEL_ADDR);
    ok = r == -1 && errno == EFAULT;
    snprintf(d, sizeof d, "wait4(kernel rusage)=%ld errno=%d", r, errno);
    report("wait4 kernel-address rusage is EFAULT", ok, ok ? "" : d);
    if (r != p) waitpid(p, NULL, 0);

    struct rusage ru;
    memset(&ru, 0xa5, sizeof ru);
    p = spawn_exit(1, 0);
    int st = -1;
    r = wait4(p, &st, 0, &ru);
    ok = r == p && WIFEXITED(st) && WEXITSTATUS(st) == 1 && ru.ru_maxrss != (long)0xa5a5a5a5a5a5a5a5L;
    snprintf(d, sizeof d, "wait4(rusage)=%ld st=0x%x maxrss=%ld", r, st, ru.ru_maxrss);
    report("wait4 fills rusage", ok, ok ? "" : d);
    drain();
}

int main(void) {
    write(1, "[WAIT_TEST] start\n", 18);
    case_exit_codes_specific_pid();
    case_wait_any();
    case_signaled(SIGTERM, "WIFSIGNALED/WTERMSIG SIGTERM");
    case_signaled(SIGKILL, "WIFSIGNALED/WTERMSIG SIGKILL");
    case_wnohang_then_block();
    case_pgrp_selectors();
    case_waitid();
    case_waitid_stop_only();
    case_efault();
    /* Last: on a kernel that cannot tell "no children" from "none exited yet"
     * this is where a blocking wait() would stall. */
    case_echild();
    char buf[64];
    int n = snprintf(buf, sizeof buf, "[WAIT_TEST] done failures=%d\n", failures);
    write(1, buf, (size_t)n);
    return failures;
}
