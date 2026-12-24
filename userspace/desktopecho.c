/* desktopecho.c — the program the desktop terminal test starts.
 *
 * Run by the kernel test runner as "/disk/bin/desktopecho WORD", typed into the
 * desktop's Terminal window.  It goes through four phases and prints one line
 * after each, so that the test can count what the desktop loop did in it:
 *
 *   "WORD begin"
 *       computes for 0.5 s          -> "WORD computed"
 *       5000 one-byte round trips through a private pipe
 *                                   -> "WORD piped"
 *       50 X11 requests, each waiting for its reply
 *                                   -> "WORD drew"
 *       sleeps for 0.3 s            -> "WORD end", exit status 0
 *
 * "desktopecho WORD COUNT" instead writes COUNT numbered lines, one write(2)
 * each, and then "WORD end".  "desktopecho busy" computes and never ends.
 * "desktopecho path" prints its search path, as "PATH=...".
 */
#define _GNU_SOURCE
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int say(const char *word, const char *rest)
{
    char line[64];
    size_t n = strlen(word), r = strlen(rest);
    if (n + r > sizeof line)
        return 1;
    memcpy(line, word, n);
    memcpy(line + n, rest, r);
    return write(1, line, n + r) != (ssize_t)(n + r);
}

static void compute(long ns)
{
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    do
        clock_gettime(CLOCK_MONOTONIC, &now);
    while ((now.tv_sec - start.tv_sec) * 1000000000L + now.tv_nsec - start.tv_nsec < ns);
}

static int use_pipe(int count)
{
    int fd[2];
    char c = 'x';
    if (pipe(fd))
        return 1;
    while (count--)
        if (write(fd[1], &c, 1) != 1 || read(fd[0], &c, 1) != 1)
            return 1;
    close(fd[0]);
    close(fd[1]);
    return 0;
}

/* Waits in poll(2) before each read, as X client libraries do. */
static int read_full(int fd, unsigned char *buf, size_t len)
{
    struct pollfd in = { fd, POLLIN, 0 };
    while (len) {
        if (poll(&in, 1, 5000) != 1)
            return 1;
        ssize_t n = read(fd, buf, len);
        if (n <= 0)
            return 1;
        buf += n;
        len -= n;
    }
    return 0;
}

/* X Window System Protocol: connection setup, then GetInputFocus (43). */
static int use_x11(int count)
{
    static const unsigned char setup[12] = { 'l', 0, 11 }, request[4] = { 43, 0, 1, 0 };
    static unsigned char buf[4 * 65536];
    struct sockaddr_un addr = { AF_UNIX, "/tmp/.X11-unix/X0" };
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);

    if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof addr)
        || write(fd, setup, sizeof setup) != sizeof setup
        || read_full(fd, buf, 8) || buf[0] != 1
        || read_full(fd, buf + 8, 4 * (buf[6] | buf[7] << 8)))
        return 1;
    while (count--)
        if (write(fd, request, sizeof request) != sizeof request
            || read_full(fd, buf, 32) || buf[0] != 1)
            return 1;
    return close(fd);
}

static int print_lines(const char *word, int count)
{
    char line[32];

    for (int i = 1; i <= count; i++) {
        int n = snprintf(line, sizeof line, "%d\n", i);
        if (write(1, line, n) != n)
            return 1;
    }
    return say(word, " end\n");
}

int main(int argc, char **argv)
{
    const struct timespec pause = { 0, 300000000 };

    if (argc == 2 && !strcmp(argv[1], "busy"))
        for (;;)
            ;
    if (argc == 2 && !strcmp(argv[1], "path"))
        return printf("PATH=%s\n", getenv("PATH")) < 0;
    if (argc == 3)
        return print_lines(argv[1], atoi(argv[2]));
    if (argc != 2 || say(argv[1], " begin\n"))
        return 2;
    compute(500000000);
    if (say(argv[1], " computed\n"))
        return 3;
    if (use_pipe(5000) || say(argv[1], " piped\n"))
        return 4;
    if (use_x11(50) || say(argv[1], " drew\n"))
        return 5;
    if (nanosleep(&pause, NULL) || say(argv[1], " end\n"))
        return 6;
    return 0;
}
