/* create_test.c — how files are created, opened, linked, described and listed.
 *
 * Compiled by scripts/create-data-disk.sh (static musl) and run by the kernel
 * test runner ("file creation and attributes (userspace)") as
 *     /disk/bin/create_test /tmp /disk
 * i.e. once in a directory of the RAM file system and once in one of the disk
 * file system.  It runs unchanged on any POSIX system, as root because it makes
 * device nodes and gives files away:
 *     /absolute/path/of/create_test DIR-ON-ONE-FS DIR-ON-ANOTHER-FS
 *
 * One "[CREATE] PASS|FAIL <fs> <check>" line per check; the exit status is the
 * number of failed checks.  Every check has a directory of its own.
 *
 * Specifications: POSIX.1-2017 XBD 4.8 (file times), XBD 4.13 (pathname
 * resolution) and the pages of open, mkdir, mknod, umask, fstatat, chmod, chown,
 * futimens, link, unlink, readdir and exec; open(2), inode(7), getdents(2),
 * utime(2), futimesat(2) and statx(2) of the Linux man-pages.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>

#define NOFOLLOW AT_SYMLINK_NOFOLLOW

static const char *self, *fs;
static const char *const *roots;
static char base[256]; /* the directory the check works in, and its cwd */
static int failures;

static void report(const char *name, const char *bad) {
    char buf[512];
    int n = snprintf(buf, sizeof buf, "[CREATE] %s %s %s%s%s\n", bad ? "FAIL" : "PASS",
                     fs, name, bad ? " : " : "", bad ? bad : "");
    write(1, buf, (size_t)n);
    failures += bad != NULL;
}

/* Each check is a function that returns NULL, or what went wrong. */
#define NEED(cond) do { if (!(cond)) return why(#cond); } while (0)
/* `call` must fail with `err`. */
#define FAILS(call, err) do { errno = 0; long r_ = (long)(call); \
    if (r_ != -1 || errno != (err)) return why(#call " must fail with " #err); } while (0)

static const char *why(const char *what) {
    static char buf[384];
    snprintf(buf, sizeof buf, "%s (errno %d)", what, errno);
    return buf;
}

static int put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    ssize_t n = write(fd, text, strlen(text));
    return close(fd) == 0 && n == (ssize_t)strlen(text) ? 0 : -1;
}
static int holds(const char *path, const char *text) {
    char buf[64];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    return n == (ssize_t)strlen(text) && memcmp(buf, text, (size_t)n) == 0;
}
/* The attributes of a name itself, not of what it leads to. */
static struct stat look(const char *path) {
    struct stat st;
    memset(&st, 0xff, sizeof st);
    lstat(path, &st);
    return st;
}
static int absent(const char *path) {
    struct stat st;
    return lstat(path, &st) == -1 && errno == ENOENT;
}
/* Open and close: 0, or -1 with errno. */
static int try(const char *path, int flags) {
    int fd = open(path, flags, 0644);
    return fd < 0 ? -1 : close(fd);
}
static mode_t perm(const char *path) { return look(path).st_mode & 07777; }

/* ── open ────────────────────────────────────────────────────────────── */

static const char *open_excl(void) {
    NEED(symlink("nowhere", "dangling") == 0 && symlink("file", "link") == 0);
    NEED(try("new", O_WRONLY | O_CREAT | O_EXCL) == 0);
    FAILS(try("new", O_WRONLY | O_CREAT | O_EXCL), EEXIST);
    FAILS(try("file", O_RDONLY | O_CREAT | O_EXCL | O_TRUNC), EEXIST);
    FAILS(try("sub", O_RDONLY | O_CREAT | O_EXCL), EEXIST);
    FAILS(try("link", O_WRONLY | O_CREAT | O_EXCL), EEXIST);
    FAILS(try("dangling", O_WRONLY | O_CREAT | O_EXCL), EEXIST);
    NEED(absent("nowhere") && holds("file", "file"));
    FAILS(try("none/new", O_WRONLY | O_CREAT | O_EXCL), ENOENT);
    FAILS(try("file/new", O_WRONLY | O_CREAT | O_EXCL), ENOTDIR);
    return NULL;
}
static const char *open_excl_race(void) { /* each name is made by one process only */
    char name[16];
    int st, total = 0;
    pid_t pid[3];
    for (int p = 0; p < 3; p++)
        if ((pid[p] = fork()) == 0) {
            int won = 0;
            for (int i = 0; i < 40; i++) {
                snprintf(name, sizeof name, "race%d", i);
                won += try(name, O_WRONLY | O_CREAT | O_EXCL) == 0;
                if (i % 4 == p) sched_yield();
            }
            _exit(won);
        }
    for (int p = 0; p < 3; p++) {
        NEED(waitpid(pid[p], &st, 0) == pid[p] && WIFEXITED(st));
        total += WEXITSTATUS(st);
    }
    NEED(total == 40);
    return NULL;
}
static const char *open_directory(void) {
    NEED(symlink("file", "link") == 0 && symlink("sub", "dirlink") == 0);
    FAILS(try("file", O_RDONLY | O_DIRECTORY), ENOTDIR);
    FAILS(try("link", O_RDONLY | O_DIRECTORY), ENOTDIR);
    NEED(try("sub", O_RDONLY | O_DIRECTORY) == 0 && try("dirlink", O_RDONLY | O_DIRECTORY) == 0);
    FAILS(try("sub", O_WRONLY), EISDIR);
    FAILS(try("sub", O_RDWR), EISDIR);
    FAILS(try("sub", O_RDONLY | O_CREAT), EISDIR);
    FAILS(try("sub", O_RDONLY | O_TRUNC), EISDIR);
    FAILS(try("dirlink", O_RDONLY | O_DIRECTORY | O_NOFOLLOW), ENOTDIR); /* not ELOOP */
    FAILS(try("link", O_RDONLY | O_DIRECTORY | O_NOFOLLOW), ENOTDIR);
    FAILS(try("file/", O_RDONLY), ENOTDIR);
    FAILS(try("link/", O_RDONLY), ENOTDIR);
    return NULL;
}
static const char *open_nofollow(void) {
    int fd;
    NEED(symlink("file", "link") == 0 && symlink("sub", "dirlink") == 0
         && symlink("nowhere", "dangling") == 0 && put("sub/inner", "inner") == 0);
    FAILS(try("link", O_RDONLY | O_NOFOLLOW), ELOOP);
    FAILS(try("dangling", O_WRONLY | O_CREAT | O_NOFOLLOW), ELOOP);
    NEED(absent("nowhere"));
    NEED(try("dirlink/inner", O_RDONLY | O_NOFOLLOW) == 0 && try("file", O_RDONLY | O_NOFOLLOW) == 0);
    struct stat st;
    NEED((fd = open("link", O_PATH | O_NOFOLLOW)) >= 0 && fstat(fd, &st) == 0 && S_ISLNK(st.st_mode));
    close(fd);
    return NULL;
}
static const char *open_path(void) { /* names a file, and does not open it */
    struct stat st;
    char buf[256];
    int fd;
    NEED(mkfifo("fifo", 0600) == 0 && (fd = open("fifo", O_PATH)) >= 0);
    NEED(fstat(fd, &st) == 0 && S_ISFIFO(st.st_mode) && close(fd) == 0);
    NEED((fd = open("sub", O_PATH | O_DIRECTORY)) >= 0);
    FAILS(syscall(SYS_getdents64, fd, buf, sizeof buf), EBADF);
    NEED(close(fd) == 0 && (fd = open("file", O_PATH)) >= 0);
    NEED(fcntl(fd, F_GETFL) == O_PATH);
    st = look("file");
    /* not by way of the C library, which may go on by name when it hears EBADF */
    FAILS(syscall(SYS_fchmod, fd, 0600), EBADF);
    FAILS(syscall(SYS_fchown, fd, 3, 3), EBADF);
    FAILS(futimens(fd, (struct timespec[2]){ { 5, 0 }, { 6, 0 } }), EBADF);
    NEED(perm("file") == 0644 && look("file").st_uid == 0 && look("file").st_mtime == st.st_mtime);
    NEED(fchownat(fd, "", 3, 4, AT_EMPTY_PATH) == 0 && look("file").st_uid == 3); /* as a name */
    close(fd);
    return NULL;
}
static const char *open_existing(void) {
    int fd;
    NEED(chmod("file", 0600) == 0);
    NEED((fd = open("file", O_WRONLY | O_CREAT | O_APPEND, 0777)) >= 0);
    NEED(lseek(fd, 0, SEEK_SET) == 0 && write(fd, "+", 1) == 1 && close(fd) == 0);
    NEED(holds("file", "file+") && perm("file") == 0600);
    NEED(try("file", O_WRONLY | O_TRUNC) == 0 && look("file").st_size == 0 && perm("file") == 0600);
    return NULL;
}
/* A new file has no bytes of a removed one, also if it gets that one's inode
 * number: what was never written is zero, by read() and in a mapping. */
static const char *open_new_is_empty(void) {
    static char old[8192];
    const int how[2] = { O_CREAT | O_TRUNC, O_CREAT };
    for (int i = 0; i < 2; i++) {
        char c[2] = { 1, 1 };
        int fd = open("old", O_RDWR | O_CREAT, 0644);
        memset(old, 'S', sizeof old);
        NEED(fd >= 0 && write(fd, old, sizeof old) == (ssize_t)sizeof old);
        volatile char *m = mmap(NULL, sizeof old, PROT_READ, MAP_SHARED, fd, 0);
        NEED(m != MAP_FAILED && m[0] == 'S' && m[4096] == 'S');
        NEED(munmap((void *)m, sizeof old) == 0 && close(fd) == 0 && unlink("old") == 0);
        NEED((fd = open("new", O_RDWR | how[i], 0644)) >= 0 && pwrite(fd, "x", 1, 8191) == 1);
        NEED(pread(fd, c, 1, 0) == 1 && pread(fd, c + 1, 1, 4096) == 1 && !c[0] && !c[1]);
        m = mmap(NULL, sizeof old, PROT_READ, MAP_PRIVATE, fd, 0);
        NEED(m != MAP_FAILED && m[8191] == 'x');
        if (m[0] || m[4096])
            return why(i == 0 ? "a file made with O_TRUNC maps a removed file's bytes"
                              : "a file made without O_TRUNC maps a removed file's bytes");
        NEED(munmap((void *)m, sizeof old) == 0 && close(fd) == 0 && unlink("new") == 0);
    }
    return NULL;
}

/* ── modes and owners ────────────────────────────────────────────────── */

static const char *creation_mode(void) {
    int fd, st;
    umask(027);
    NEED((fd = open("a", O_WRONLY | O_CREAT, 0666)) >= 0 && close(fd) == 0 && perm("a") == 0640);
    NEED((fd = openat(AT_FDCWD, "b", O_WRONLY | O_CREAT | O_EXCL, 0777)) >= 0 && close(fd) == 0);
    NEED((fd = creat("c", 0604)) >= 0 && close(fd) == 0);
    NEED(perm("b") == 0750 && perm("c") == 0600);
    NEED(mkdir("d", 0777) == 0 && mkdirat(AT_FDCWD, "e", 01707) == 0 && perm("d") == 0750);
    NEED(perm("e") == 01700 && S_ISDIR(look("e").st_mode));
    NEED(symlink("a", "l") == 0 && look("l").st_mode == (S_IFLNK | 0777));
    umask(0);
    NEED(mkdir("f", 0700) == 0 && perm("f") == 0700); /* what tmux insists on */
    NEED((fd = open("g", O_RDWR | O_CREAT, 0400)) >= 0 && write(fd, "x", 1) == 1);
    NEED(close(fd) == 0 && perm("g") == 0400);
    umask(031); /* a child has it, and so has the program it starts */
    pid_t pid = fork();
    if (pid == 0) {
        execl(self, self, "--umask-031", (char *)NULL);
        _exit(1);
    }
    NEED(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    return NULL;
}
static const char *change_mode(void) {
    int fd;
    struct stat before;
    NEED(symlink("file", "link") == 0);
    NEED(chmod("file", 04751) == 0 && look("file").st_mode == (S_IFREG | 04751));
    NEED(chmod("link", 0640) == 0 && perm("file") == 0640 && S_ISLNK(look("link").st_mode));
    NEED((fd = open("file", O_RDONLY)) >= 0 && fchmod(fd, 0604) == 0 && fstat(fd, &before) == 0);
    NEED(before.st_mode == (S_IFREG | 0604));
    NEED(close(fd) == 0 && (fd = open("sub", O_RDONLY | O_DIRECTORY)) >= 0);
    NEED(fchmodat(fd, "../file", 0600, 0) == 0 && perm("file") == 0600);
    NEED(fchmod(fd, 01711) == 0 && look("sub").st_mode == (S_IFDIR | 01711));
    NEED(close(fd) == 0);
    FAILS(chmod("none", 0600), ENOENT);
    FAILS(fchmodat(-1, "file", 0600, 0), EBADF);
    FAILS(fchmod(-1, 0600), EBADF);
    return NULL;
}
static const char *change_owner(void) {
    int fd;
    struct stat st;
    struct statx sx;
    NEED(symlink("file", "link") == 0 && chmod("file", 06755) == 0);
    NEED(chown("link", 1000, 1001) == 0 && (st = look("file"), st.st_uid == 1000 && st.st_gid == 1001));
    NEED((st.st_mode & 07777) == 0755); /* no program of the new owner's by accident */
    NEED(look("link").st_uid == 0 && lchown("link", 7, 8) == 0);
    NEED(look("link").st_uid == 7 && look("link").st_gid == 8 && look("file").st_uid == 1000);
    NEED((fd = open("file", O_RDONLY)) >= 0 && fchown(fd, (uid_t)-1, 100000) == 0);
    NEED(fstat(fd, &st) == 0 && st.st_uid == 1000 && st.st_gid == 100000);
    NEED(fchownat(fd, "", 70000, (gid_t)-1, AT_EMPTY_PATH) == 0 && close(fd) == 0);
    NEED(statx(AT_FDCWD, "file", 0, STATX_BASIC_STATS, &sx) == 0);
    NEED(sx.stx_uid == 70000 && sx.stx_gid == 100000);
    NEED(fchownat(AT_FDCWD, "link", 9, 9, NOFOLLOW) == 0 && look("link").st_uid == 9);
    FAILS(chown("none", 0, 0), ENOENT);
    FAILS(fchown(-1, 0, 0), EBADF);
    FAILS(fchownat(AT_FDCWD, "file", 0, 0, 1), EINVAL);
    /* a directory that hands its group down (inode(7), S_ISGID) */
    NEED(chown("sub", 0, 55) == 0 && chmod("sub", 02755) == 0);
    NEED(put("sub/f", "") == 0 && mkdir("sub/d", 0755) == 0 && mkdir("d", 0755) == 0);
    NEED(look("sub/f").st_gid == 55 && look("sub/d").st_gid == 55 && look("d").st_gid == 0);
    NEED(perm("sub/d") == 02755 && perm("d") == 0755);
    return NULL;
}
static const char *device_numbers(void) {
    struct stat a = look("file"), other, st;
    struct statx sx;
    int fd;
    NEED(a.st_dev == look("sub").st_dev && a.st_ino != look("sub").st_ino);
    for (int i = 0; i < 2; i++) {
        NEED(stat(roots[i], &other) == 0);
        NEED((other.st_dev == a.st_dev) == (strcmp(fs, i == 0 ? "ram" : "disk") == 0));
    }
    NEED(stat("/proc", &other) == 0 && other.st_dev != a.st_dev);
    NEED((fd = open("file", O_RDONLY)) >= 0 && fstat(fd, &st) == 0 && close(fd) == 0);
    NEED(st.st_dev == a.st_dev && st.st_ino == a.st_ino && a.st_uid == 0 && a.st_rdev == 0);
    NEED(statx(AT_FDCWD, "file", 0, STATX_BASIC_STATS, &sx) == 0);
    NEED(makedev(sx.stx_dev_major, sx.stx_dev_minor) == a.st_dev && sx.stx_nlink == 1);
    return NULL;
}

/* ── times ───────────────────────────────────────────────────────────── */

/* Is `t` the present, give or take what a slow machine needs? */
static int recent(struct timespec t) {
    time_t now = time(NULL);
    return t.tv_sec >= now - 60 && t.tv_sec <= now + 1;
}
static const char *set_times(void) {
    struct timespec t[2] = { { 1000, 5000000 }, { 2000, 7000000 } };
    struct timespec omit[2] = { { 0, UTIME_OMIT }, { 0, UTIME_OMIT } };
    struct timeval tv[2] = { { 3000, 0 }, { 4000, 0 } };
    struct stat st;
    int fd;
    NEED(symlink("file", "link") == 0);
    NEED(utimensat(AT_FDCWD, "link", t, 0) == 0);
    st = look("file");
    NEED(st.st_atim.tv_sec == 1000 && st.st_mtim.tv_sec == 2000 && recent(st.st_ctim));
    /* the disk keeps whole seconds */
    NEED(st.st_mtim.tv_nsec == (strcmp(fs, "ram") == 0 ? 7000000 : 0) || st.st_mtim.tv_nsec == 7000000);
    NEED(look("link").st_mtime != 2000);
    NEED(utimensat(AT_FDCWD, "link", t, NOFOLLOW) == 0 && look("link").st_mtime == 2000);
    t[0].tv_nsec = UTIME_OMIT, t[1].tv_nsec = UTIME_NOW;
    NEED(utimensat(AT_FDCWD, "file", t, 0) == 0);
    NEED(look("file").st_atime == 1000 && recent(look("file").st_mtim));
    NEED((fd = open("file", O_RDONLY)) >= 0);
    t[0] = t[1] = (struct timespec){ 1234567890, 0 };
    NEED(futimens(fd, t) == 0 && look("file").st_mtime == 1234567890);
    NEED(futimens(fd, omit) == 0 && look("file").st_mtime == 1234567890);
    NEED(futimens(fd, NULL) == 0 && recent(look("file").st_atim) && recent(look("file").st_mtim));
    close(fd);
    /* touch(1) makes the file when it hears this */
    FAILS(utimensat(AT_FDCWD, "none", NULL, 0), ENOENT);
    FAILS(futimens(-1, NULL), EBADF);
    t[0].tv_nsec = 1000000000;
    FAILS(utimensat(AT_FDCWD, "file", t, 0), EINVAL);
    /* the older calls, which a C library may not use itself */
    struct utimbuf old = { 5000, 6000 };
    NEED(syscall(SYS_utimes, "link", tv) == 0);
    NEED(look("file").st_atime == 3000 && look("file").st_mtime == 4000);
    NEED(syscall(SYS_utime, "file", &old) == 0);
    NEED(look("file").st_atime == 5000 && look("file").st_mtime == 6000);
    NEED(syscall(SYS_futimesat, AT_FDCWD, "file", tv) == 0 && look("file").st_mtime == 4000);
    NEED(syscall(SYS_utime, "file", NULL) == 0 && recent(look("file").st_mtim));
    tv[1].tv_usec = 1000000;
    FAILS(syscall(SYS_utimes, "file", tv), EINVAL);
    return NULL;
}
static int age(const char *path) {
    struct timespec t[2] = { { 1000, 0 }, { 1000, 0 } };
    return utimensat(AT_FDCWD, path, t, NOFOLLOW);
}
static const char *times_kept(void) {
    char c;
    int fd;
    NEED(recent(look("file").st_atim) && recent(look("file").st_mtim) && recent(look("file").st_ctim));
    NEED(age("file") == 0 && (fd = open("file", O_RDWR)) >= 0 && read(fd, &c, 1) == 1);
    NEED(recent(look("file").st_atim) && look("file").st_mtime == 1000);
    NEED(write(fd, "x", 1) == 1 && recent(look("file").st_mtim));
    NEED(age("file") == 0 && ftruncate(fd, 1) == 0 && recent(look("file").st_mtim) && close(fd) == 0);
    NEED(age("file") == 0 && try("file", O_WRONLY | O_TRUNC) == 0 && recent(look("file").st_mtim));
    NEED(age("file") == 0 && chmod("file", 0600) == 0 && look("file").st_mtime == 1000);
    /* a directory changes with its entries */
    NEED(age("sub") == 0 && put("sub/f", "f") == 0 && recent(look("sub").st_mtim));
    NEED(age("sub") == 0 && link("sub/f", "sub/g") == 0 && recent(look("sub").st_mtim));
    NEED(age("sub") == 0 && unlink("sub/g") == 0 && recent(look("sub").st_mtim));
    NEED(age("sub") == 0 && mkdir("sub/d", 0755) == 0 && recent(look("sub").st_mtim));
    NEED(age("sub") == 0 && rename("sub/f", "f") == 0 && recent(look("sub").st_mtim));
    NEED(age("sub") == 0 && put("f", "g") == 0 && look("sub").st_mtime == 1000);
    return NULL;
}

/* ── links ───────────────────────────────────────────────────────────── */

static const char *link_counts(void) {
    struct stat st;
    int fd;
    NEED(look("file").st_nlink == 1 && look("sub").st_nlink == 2);
    NEED(mkdir("sub/a", 0755) == 0 && mkdir("sub/b", 0755) == 0 && look("sub").st_nlink == 4);
    NEED(put("sub/f", "") == 0 && look("sub").st_nlink == 4);
    NEED(rename("sub/a", "a") == 0 && rename("a", "sub/b") == 0 && look("sub").st_nlink == 3);
    NEED(rmdir("sub/b") == 0 && look("sub").st_nlink == 2);
    NEED(link("file", "again") == 0 && look("file").st_nlink == 2 && look("again").st_nlink == 2);
    NEED((fd = open("file", O_RDONLY)) >= 0 && unlink("file") == 0);
    NEED(fstat(fd, &st) == 0 && st.st_nlink == 1);
    NEED(put("other", "") == 0 && rename("other", "again") == 0);
    NEED(fstat(fd, &st) == 0 && st.st_nlink == 0 && close(fd) == 0);
    return NULL;
}
static const char *hard_link(void) {
    int fd, d;
    NEED(absent("two") && link("file", "two") == 0 && look("file").st_ino == look("two").st_ino);
    NEED((fd = open("two", O_WRONLY | O_APPEND)) >= 0 && write(fd, "+", 1) == 1 && close(fd) == 0);
    NEED(holds("file", "file+") && unlink("file") == 0 && holds("two", "file+") && absent("file"));
    NEED((d = open("sub", O_RDONLY | O_DIRECTORY)) >= 0);
    NEED(linkat(AT_FDCWD, "two", d, "three", 0) == 0 && holds("sub/three", "file+") && close(d) == 0);
    /* two names of one file: rename does nothing */
    NEED(rename("two", "sub/three") == 0 && holds("two", "file+") && look("two").st_nlink == 2);
    FAILS(link("two", "sub/three"), EEXIST);
    FAILS(link("two", "sub"), EEXIST);
    FAILS(link("none", "x"), ENOENT);
    FAILS(link("two", "none/x"), ENOENT);
    FAILS(link("sub", "x"), EPERM);
    FAILS(linkat(AT_FDCWD, "two", AT_FDCWD, "x", 1), EINVAL);
    /* a link to a symbolic link, and to what that leads to */
    NEED(symlink("two", "sym") == 0 && linkat(AT_FDCWD, "sym", AT_FDCWD, "sym2", 0) == 0);
    NEED(S_ISLNK(look("sym2").st_mode) && look("sym2").st_ino == look("sym").st_ino);
    NEED(linkat(AT_FDCWD, "sym", AT_FDCWD, "four", AT_SYMLINK_FOLLOW) == 0);
    NEED(look("four").st_ino == look("two").st_ino && look("two").st_nlink == 3);
    return NULL;
}
static const char *exec_by_link(void) { /* runs the contents the file has now */
    char text[400];
    int st;
    for (int code = 61; code < 64; code++) {
        snprintf(text, sizeof text, "#!%s --code-%d\n", self, code);
        NEED(put("script", text) == 0 && chmod("script", 0755) == 0);
        NEED(code != 61 || link("script", "other") == 0);
        pid_t pid = fork();
        if (pid == 0) {
            execl("other", "other", (char *)NULL);
            _exit(200);
        }
        NEED(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == code);
    }
    return NULL;
}

/* ── special files ───────────────────────────────────────────────────── */

static const char *special_files(void) {
    char c = 'x';
    int fd, seen = 0;
    umask(022);
    NEED(mkfifo("fifo", 0666) == 0 && look("fifo").st_mode == (S_IFIFO | 0644));
    NEED(mknod("null", S_IFCHR | 0666, makedev(1, 3)) == 0 && S_ISCHR(look("null").st_mode));
    NEED(look("null").st_rdev == makedev(1, 3) && look("null").st_size == 0);
    NEED(mknod("disk", S_IFBLK | 0600, makedev(300, 70000)) == 0 && S_ISBLK(look("disk").st_mode));
    NEED(look("disk").st_rdev == makedev(300, 70000));
    NEED(mknod("plain", 0600, 0) == 0 && look("plain").st_mode == (S_IFREG | 0600));
    NEED((fd = open("null", O_RDWR)) >= 0 && write(fd, &c, 1) == 1 && read(fd, &c, 1) == 0);
    close(fd);
    FAILS(try("disk", O_RDONLY), ENXIO); /* there is no such device */
    FAILS(mknod("fifo", S_IFREG | 0600, 0), EEXIST);
    FAILS(mknod("dir", S_IFDIR | 0700, 0), EPERM);
    FAILS(mkfifo("none/x", 0600), ENOENT);
    DIR *d = opendir(".");
    NEED(d != NULL);
    for (struct dirent *e; (e = readdir(d));)
        seen += (!strcmp(e->d_name, "fifo") && e->d_type == DT_FIFO)
              + (!strcmp(e->d_name, "null") && e->d_type == DT_CHR)
              + (!strcmp(e->d_name, "disk") && e->d_type == DT_BLK);
    closedir(d);
    NEED(seen == 3);
    NEED(unlink("fifo") == 0 && unlink("null") == 0 && unlink("disk") == 0 && absent("null"));
    return NULL;
}

/* ── directory listing ───────────────────────────────────────────────── */

static const char *remove_tree(void) { /* what rm -r does, with '.' and '..' */
    /* thousands in memory; on the disk, enough for a directory of several blocks */
    int many = strcmp(fs, "ram") == 0 ? 3000 : 300;
    char name[80];
    int dots = 0, gone = 0;
    for (int i = 0; i < many; i++) {
        snprintf(name, sizeof name, "sub/%060d", i);
        NEED(try(name, O_WRONLY | O_CREAT | O_EXCL) == 0);
    }
    /* a name is found wherever it is, also if there is room before it */
    snprintf(name, sizeof name, "sub/%060d", 0);
    FAILS(mkdir(name, 0755), EEXIST);
    snprintf(name, sizeof name, "sub/%060d", many - 1);
    NEED(unlink("sub/" "000000000000000000000000000000000000000000000000000000000000") == 0);
    FAILS(mkdir(name, 0755), EEXIST);
    FAILS(symlink("x", name), EEXIST);
    many--;
    DIR *d = opendir("sub");
    NEED(d != NULL);
    for (struct dirent *e; (errno = 0, e = readdir(d));) {
        if (!strcmp(e->d_name, ".")) {
            dots++;
            NEED(e->d_ino == look("sub").st_ino && e->d_type == DT_DIR);
        } else if (!strcmp(e->d_name, "..")) {
            dots += 100;
            NEED(e->d_ino == look(".").st_ino && e->d_type == DT_DIR);
        } else {
            NEED(unlinkat(dirfd(d), e->d_name, 0) == 0);
            gone++;
        }
    }
    NEED(errno == 0 && closedir(d) == 0);
    NEED(gone == many && dots == 101 && rmdir("sub") == 0);
    return NULL;
}
static const char *rewind_listing(void) {
    char names[8][32];
    int n = 0;
    long after_two = 0;
    NEED(put("sub/a", "") == 0 && put("sub/b", "") == 0 && put("sub/c", "") == 0);
    DIR *d = opendir("sub");
    NEED(d != NULL);
    for (struct dirent *e; n < 8 && (e = readdir(d));) {
        snprintf(names[n++], sizeof names[0], "%.31s", e->d_name);
        if (n == 2) after_two = telldir(d);
    }
    NEED(n == 5);
    rewinddir(d);
    for (int i = 0; i < 5; i++) {
        struct dirent *e = readdir(d);
        NEED(e && strcmp(e->d_name, names[i]) == 0);
    }
    NEED(readdir(d) == NULL);
    seekdir(d, after_two);
    struct dirent *e = readdir(d);
    NEED(e && strcmp(e->d_name, names[2]) == 0);
    closedir(d);
    return NULL;
}
/* getdents(2) before getdents64: d_ino and d_off are longs and the type is the
 * last byte of the record. */
struct old_dent { unsigned long ino; unsigned long off; unsigned short len; char name[]; };
static const char *old_getdents(void) {
    union { char b[80]; struct old_dent e; } u; /* room for two or three */
    unsigned found = 0;
    long n, next = -1;
    int d;
    NEED(put("sub/a", "") == 0 && mkdir("sub/b", 0755) == 0 && symlink("a", "sub/c") == 0);
    NEED((d = open("sub", O_RDONLY | O_DIRECTORY)) >= 0);
    while ((n = syscall(SYS_getdents, d, u.b, sizeof u.b)) > 0) {
        struct old_dent *e;
        for (long o = 0; o < n; o += e->len, next = (long)e->off) {
            e = (struct old_dent *)(u.b + o);
            NEED(e->len % 8 == 0 && o + e->len <= n);
            char type = ((char *)e)[e->len - 1], path[64];
            snprintf(path, sizeof path, "sub/%.40s", e->name);
            struct stat st = look(path);
            NEED(st.st_ino == e->ino && type == (char)IFTODT(st.st_mode));
            unsigned bit = !strcmp(e->name, ".") ? 1 : !strcmp(e->name, "..") ? 2 : 4u << (e->name[0] - 'a');
            NEED(!(found & bit));
            found |= bit;
        }
        NEED(lseek(d, next, SEEK_SET) == next); /* where it is already */
    }
    NEED(n == 0 && found == 31);
    close(d);
    NEED((d = open("file", O_RDONLY)) >= 0);
    FAILS(syscall(SYS_getdents, d, u.b, sizeof u.b), ENOTDIR);
    FAILS(syscall(SYS_getdents64, d, u.b, sizeof u.b), ENOTDIR);
    close(d);
    return NULL;
}

/* ── the two file systems ────────────────────────────────────────────── */

static const char *link_across(void) {
    char p[2][300];
    for (int i = 0; i < 2; i++) snprintf(p[i], sizeof p[i], "%s/create_test.x%d", roots[i], i);
    for (int i = 0; i < 2; i++) {
        NEED(put(p[i], "stay") == 0);
        FAILS(link(p[i], p[!i]), EXDEV);
        NEED(absent(p[!i]) && unlink(p[i]) == 0);
    }
    return NULL;
}

static void wipe(const char *path) { /* works on any kernel */
    char p[600];
    struct dirent *e;
    for (int left = 1; left > 0;) { /* until a whole listing removes nothing */
        DIR *d = opendir(path);
        left = 0;
        while (d && (e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            snprintf(p, sizeof p, "%.300s/%.255s", path, e->d_name);
            if (S_ISDIR(look(p).st_mode)) wipe(p);
            else left += unlink(p) == 0;
        }
        if (d) closedir(d);
    }
    rmdir(path);
}

static const struct { const char *name; const char *(*run)(void); } checks[] = {
    { "open with O_EXCL", open_excl },
    { "O_EXCL from several processes", open_excl_race },
    { "open of directories", open_directory },
    { "open with O_NOFOLLOW", open_nofollow },
    { "open with O_PATH", open_path },
    { "open of an existing file", open_existing },
    { "a new file is empty", open_new_is_empty },
    { "creation mode and umask", creation_mode },
    { "chmod", change_mode },
    { "chown", change_owner },
    { "device numbers", device_numbers },
    { "setting file times", set_times },
    { "file times after changes", times_kept },
    { "link counts", link_counts },
    { "hard links", hard_link },
    { "exec by another link", exec_by_link },
    { "special files", special_files },
    { "remove a large directory", remove_tree },
    { "rewinddir and seekdir", rewind_listing },
    { "getdents", old_getdents },
};

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--umask-031") == 0) return umask(0) != 031;
    if (argc > 1 && strncmp(argv[1], "--code-", 7) == 0) return atoi(argv[1] + 7);
    if (argc != 3) return 125;
    self = argv[0];
    roots = (const char *const *)argv + 1;

    for (int r = 0; r < 2; r++) {
        fs = r == 0 ? "ram" : "disk";
        for (size_t i = 0; i < sizeof checks / sizeof *checks; i++) {
            const char *bad;
            snprintf(base, sizeof base, "%s/create_test.%zu", roots[r], i);
            umask(022);
            wipe(base);
            if (mkdir(base, 0755) || chdir(base) || mkdir("sub", 0755) || put("file", "file"))
                bad = why("set-up");
            else
                bad = checks[i].run();
            report(checks[i].name, bad);
            chdir("/");
            wipe(base);
        }
    }
    fs = "both";
    report("link across file systems", link_across());
    return failures;
}
