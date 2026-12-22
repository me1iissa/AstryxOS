/*
 * session_test.c - stand-in for init(8) and for the login shell.
 *
 * The CI data disk has neither, so the kernel tests of the session start run
 * this program in their place.  It picks its role from the last component of
 * argv[0], as a multi-call binary does, or else from argv[1]:
 *
 *   init   process number 1.  Checks its number, parent, argument list,
 *          environment and descriptors, then leaves an orphan behind and
 *          collects it.  Exit status 42, or the number of the failed check.
 *   -sh    a login shell that ends at once: checks what login(1) promises a
 *          shell, adds one byte to LOG and exits with status 7 (1 = bad start).
 *   nap    argv[1]: sleeps argv[2] seconds, then exits with status 7.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define LOG "/tmp/session_test.starts"

static void sleep_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {}
}

static int env_is(const char *name, const char *want)
{
    const char *v = getenv(name);
    return v && (!want || strcmp(v, want) == 0);
}

static int fail(int check, const char *what)
{
    printf("[SESSION_TEST] FAIL %d: %s (errno %d)\n", check, what, errno);
    fflush(stdout);
    return check;
}

static int run_init(int argc)
{
    int link[2], status, fd;
    pid_t child, orphan = -1, pid;

    if (getpid() != 1) return fail(1, "process number is not 1");
    if (getppid() != 0) return fail(2, "process 1 has a parent");
    if (argc != 1) return fail(3, "unexpected arguments");
    if (!env_is("HOME", NULL) || !env_is("PATH", NULL) || !env_is("TERM", "linux"))
        return fail(4, "HOME, PATH or TERM missing");
    for (fd = 0; fd <= 2; fd++)
        if (!isatty(fd)) return fail(5, "a standard descriptor is not the console");
    if (fcntl(3, F_GETFD) != -1) return fail(6, "descriptor 3 is open");

    /* The child ends first; its own child must then become ours. */
    if (pipe(link) != 0 || (child = fork()) < 0) return fail(7, "pipe or fork");
    if (child == 0) {
        orphan = fork();
        if (orphan == 0) {
            int i;
            for (i = 0; i < 1000 && getppid() != 1; i++) sleep_ms(10);
            _exit(getppid() == 1 ? 4 : 5);
        }
        write(link[1], &orphan, sizeof orphan);
        _exit(3);
    }
    if (read(link[0], &orphan, sizeof orphan) != sizeof orphan || orphan <= 0)
        return fail(8, "no orphan was made");
    pid = waitpid(child, &status, 0);
    if (pid != child || !WIFEXITED(status) || WEXITSTATUS(status) != 3)
        return fail(9, "the child was not collected");
    pid = waitpid(-1, &status, 0);
    if (pid != orphan || !WIFEXITED(status) || WEXITSTATUS(status) != 4)
        return fail(10, "the orphan was not handed over and collected");
    if (waitpid(-1, &status, 0) != -1 || errno != ECHILD)
        return fail(11, "children are left over");
    return 42;
}

static int run_shell(int argc)
{
    int fd = open(LOG, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0 || write(fd, ".", 1) != 1) return fail(1, "cannot write " LOG);
    if (argc != 1 || getpid() == 1) return fail(1, "arguments or process number");
    if (!env_is("HOME", "/root") || !env_is("SHELL", "/bin/sh") || !env_is("USER", "root")
        || !env_is("LOGNAME", "root") || !env_is("PATH", NULL) || !env_is("TERM", "linux"))
        return fail(1, "login environment");
    return 7;
}

int main(int argc, char **argv)
{
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];

    if (strcmp(base, "init") == 0) return run_init(argc);
    if (strcmp(base, "-sh") == 0) return run_shell(argc);
    if (argc == 3 && strcmp(argv[1], "nap") == 0) {
        sleep_ms(1000L * atoi(argv[2]));
        return 7;
    }
    return fail(99, "no such role");
}
