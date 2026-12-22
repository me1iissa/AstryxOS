/*
 * exec_cloexec_test.c - execve(2) and close-on-exec descriptors.
 *
 * Every image this program execs owns the last reference to a close-on-exec
 * pipe, AF_UNIX socket pair and eventfd, so the kernel has to release (and
 * wake the watchers of) each of them during the exec itself.
 *
 * Cases (exit status = number that failed):
 *   1. shared-VM child: clone(CLONE_VM | CLONE_VFORK), two execs that must
 *      fail, then one that succeeds (the posix_spawn(3) shape).
 *   2. fork child: the same with a private copy of the address space.
 *   3. a parent blocked in read(2) on a pipe whose only other writer is a
 *      close-on-exec descriptor of the exec-ing child gets 0 while the new
 *      image is still running (POSIX read(): end-of-file once no process has
 *      the pipe open for writing).
 *   4. the same for poll(2) on the peer of a close-on-exec AF_UNIX socket.
 *   5. dup2(2) over the last write end of a pipe: the reader sees end-of-file.
 *   6. dup2(2) to a descriptor number outside [0, OPEN_MAX) fails with EBADF.
 *   7. dup(2) that fails with EMFILE keeps no reference to the pipe: once the
 *      real write ends are closed, the reader sees end-of-file.
 *
 * The kernel test that runs this program checks the kernel-side state (active
 * CPU sets, locks held at the wake-ups) of the execs made here.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define SELF "/disk/bin/exec_cloexec_test"
#define BAD_ELF "/tmp/exec_cloexec_bad"

static int failures;

static void check(int ok, const char *what)
{
    printf("[EXEC_CLOEXEC_TEST] %s: %s\n", ok ? "ok" : "FAIL", what);
    fflush(stdout);
    failures += !ok;
}

/* The caller becomes the only owner of three close-on-exec objects. */
static int make_cloexec_objects(void)
{
    int p[2], s[2];
    return pipe2(p, O_CLOEXEC) == 0
        && socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, s) == 0
        && eventfd(1, EFD_CLOEXEC) >= 0;
}

static int exec_child(void *arg)
{
    char *const ok_argv[] = { SELF, "ok", NULL };
    char *const envp[] = { NULL };
    (void)arg;
    if (!make_cloexec_objects())
        _exit(2);
    /* Neither may succeed; the old image must simply carry on. */
    if (execve("/tmp/exec_cloexec_absent", ok_argv, envp) != -1)
        _exit(3);
    if (execve(BAD_ELF, ok_argv, envp) != -1)
        _exit(4);
    execve(SELF, ok_argv, envp);
    _exit(5);
}

static int exited_zero(pid_t pid)
{
    int st = -1;
    return pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st)
        && WEXITSTATUS(st) == 0;
}

/* Fork a child that execs an image which stays alive until `hold` closes. */
static pid_t spawn_holder(int hold_rd, int hold_wr, int drop_fd)
{
    pid_t pid = fork();
    if (pid == 0) {
        char num[2] = { (char)('0' + hold_rd), 0 };
        char *const argv[] = { SELF, "hold", num, NULL };
        char *const envp[] = { NULL };
        close(hold_wr);
        close(drop_fd);
        usleep(100 * 1000); /* let the parent block first */
        execve(SELF, argv, envp);
        _exit(5);
    }
    return pid;
}

/* The holder's new image must still be alive, and end once released. */
static void finish_holder(pid_t pid, const int hold[2])
{
    check(waitpid(pid, NULL, WNOHANG) == 0, "the new image is still running");
    close(hold[1]);
    check(exited_zero(pid), "the new image exits when released");
    close(hold[0]);
}

int main(int argc, char **argv)
{
    static char stack[32768] __attribute__((aligned(16)));
    static const char bad[64] = "\177ELF";
    /* A diagnostic in test kernels reads the 8 KiB above the stack pointer of
     * a vfork-style parent; keep that much of the stack mapped above clone(). */
    char stack_room[16384];
    int p[2], s[2], hold[2], fd;
    char c;
    pid_t pid;

    if (argc > 1 && strcmp(argv[1], "ok") == 0)
        return 0;
    if (argc > 2 && strcmp(argv[1], "hold") == 0)
        return read(argv[2][0] - '0', &c, 1) == 0 ? 0 : 6;

    fd = open(BAD_ELF, O_CREAT | O_TRUNC | O_WRONLY, 0755);
    check(fd >= 0 && write(fd, bad, sizeof bad) == (ssize_t)sizeof bad,
          "set-up: malformed ELF file");
    close(fd);

    /* 1 */
    memset(stack_room, 0, sizeof stack_room);
    __asm__ volatile("" : : "r"(stack_room) : "memory");
    pid = clone(exec_child, stack + sizeof stack,
                CLONE_VM | CLONE_VFORK | SIGCHLD, NULL);
    check(exited_zero(pid), "exec from a shared-VM child");

    /* 2 */
    pid = fork();
    if (pid == 0)
        exec_child(NULL);
    check(exited_zero(pid), "exec from a forked child");

    /* 3 */
    if (pipe(hold) != 0 || pipe2(p, O_CLOEXEC) != 0)
        return 99;
    pid = spawn_holder(hold[0], hold[1], p[0]);
    close(p[1]);
    check(read(p[0], &c, 1) == 0, "blocked read() returns 0 after the exec");
    finish_holder(pid, hold);
    close(p[0]);

    /* 4 */
    if (pipe(hold) != 0
        || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, s) != 0)
        return 99;
    pid = spawn_holder(hold[0], hold[1], s[0]);
    close(s[1]);
    {
        struct pollfd pfd = { .fd = s[0], .events = POLLIN };
        check(poll(&pfd, 1, 10000) == 1 && (pfd.revents & POLLHUP),
              "blocked poll() reports the socket hang-up after the exec");
    }
    finish_holder(pid, hold);
    close(s[0]);

    /* 5 */
    if (pipe(p) != 0)
        return 99;
    check(dup2(1, p[1]) == p[1] && read(p[0], &c, 1) == 0,
          "dup2() over the last write end gives end-of-file");
    close(p[0]);
    close(p[1]);

    /* 6: the modest number goes first; -1 is only tried once that is refused,
     * because a kernel without the check grows its table up to the number. */
    errno = 0;
    check(dup2(1, 4096) == -1 && errno == EBADF
              && dup2(1, sysconf(_SC_OPEN_MAX)) == -1 && errno == EBADF
              && dup2(1, -1) == -1 && errno == EBADF
              && dup3(1, -1, O_CLOEXEC) == -1 && errno == EBADF,
          "dup2()/dup3() beyond the descriptor limit fail with EBADF");
    fd = (int)sysconf(_SC_OPEN_MAX) - 1;
    check(dup2(1, fd) == fd && close(fd) == 0,
          "dup2() to the highest permitted descriptor works");

    /* 7: the table is full of write ends when the last dup() is refused. */
    if (pipe(p) != 0)
        return 99;
    errno = 0;
    fd = p[1];
    for (int d; (d = dup(p[1])) >= 0; )
        fd = d > fd ? d : fd;
    check(errno == EMFILE, "dup() on a full descriptor table fails with EMFILE");
    for (; fd > p[1]; fd--)
        close(fd);
    close(p[1]);
    {
        struct pollfd pfd = { .fd = p[0], .events = POLLIN };
        check(poll(&pfd, 1, 5000) == 1 && read(p[0], &c, 1) == 0,
              "the refused dup() left no write end behind");
    }
    close(p[0]);

    return failures;
}
