/* path_test.c — path names, links, renames and directory listings.
 *
 * Compiled by scripts/create-data-disk.sh (static musl) and run by the kernel
 * test runner ("path names (userspace)") as
 *     /disk/bin/path_test /tmp /disk
 * i.e. once in a directory of the RAM file system and once in one of the disk
 * file system.  It runs unchanged on any POSIX system with statx(2) and
 * renameat2(2), which is where the expected results come from:
 *     /absolute/path/of/path_test DIR-ON-ONE-FS DIR-ON-ANOTHER-FS
 *
 * One "[PATH] PASS|FAIL <fs> <check>" line per check; the exit status is the
 * number of failed checks.  Every check has a directory of its own,
 * <fs>/path_test.<number>, so one failure does not cause the next.
 *
 * Specifications: POSIX.1-2017 XBD 4.13 (pathname resolution) and the pages of
 * chdir, fstatat, open, symlink, readlink, rename, unlink, readdir, mkdir, rmdir
 * and exec; statx(2), renameat2(2), getdents64(2), execveat(2), unlink(2) and
 * unix(7) of the Linux man-pages.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#define NOFOLLOW AT_SYMLINK_NOFOLLOW

static const char *self, *fs;
static char base[256]; /* the directory the checks work in */
static int failures;

static void report(const char *name, int ok, const char *detail) {
    char buf[512];
    int n = snprintf(buf, sizeof buf, "[PATH] %s %s %s%s%s\n", ok ? "PASS" : "FAIL",
                     fs, name, !ok && detail ? " : " : "", !ok && detail ? detail : "");
    write(1, buf, (size_t)n);
    failures += !ok;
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

/* base/name; four results are valid at a time. */
static const char *at(const char *name) {
    static char ring[4][512];
    static int i;
    i = (i + 1) & 3;
    snprintf(ring[i], sizeof ring[i], "%s/%s", base, name);
    return ring[i];
}

static int put(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    ssize_t n = write(fd, text, strlen(text));
    return close(fd) == 0 && n == (ssize_t)strlen(text) ? 0 : -1;
}

/* Does `path` hold exactly `text`? */
static int holds(const char *path, const char *text) {
    char buf[64];
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof buf);
    close(fd);
    return n == (ssize_t)strlen(text) && memcmp(buf, text, (size_t)n) == 0;
}

static int absent(const char *path) {
    struct stat st;
    return fstatat(AT_FDCWD, path, &st, NOFOLLOW) == -1 && errno == ENOENT;
}

static int cwd_is(const char *want) {
    char buf[512];
    return getcwd(buf, sizeof buf) && strcmp(buf, want) == 0;
}

static int dir(const char *name) { return open(at(name), O_RDONLY | O_DIRECTORY); }
static int rename2(int od, const char *o, int nd, const char *n, unsigned fl) {
    return (int)syscall(SYS_renameat2, od, o, nd, n, fl);
}

/* ── working directory, '.' and '..' ─────────────────────────────────── */

static const char *chdir_relative(void) {
    NEED(chdir("sub") == 0 && cwd_is(at("sub")));
    NEED(chdir("deep") == 0 && cwd_is(at("sub/deep")));
    return NULL;
}
static const char *chdir_dots(void) {
    NEED(chdir(at("sub/./deep/..//deep/.")) == 0 && cwd_is(at("sub/deep")));
    NEED(chdir("../..") == 0 && cwd_is(base));
    FAILS(chdir("file"), ENOTDIR);
    FAILS(chdir("none"), ENOENT);
    NEED(cwd_is(base));
    return NULL;
}
static const char *fchdir_relative(void) {
    int fd;
    NEED(chdir(at("sub/deep")) == 0);
    NEED((fd = open("..", O_RDONLY)) >= 0);
    NEED(chdir("/") == 0);
    NEED(fchdir(fd) == 0 && cwd_is(at("sub")));
    close(fd);
    return NULL;
}
static const char *dotdot_lookup(void) {
    struct stat a, b;
    NEED(holds(at("sub/deep/../../file"), "file"));
    NEED(stat(at("sub/deep/.."), &a) == 0 && stat(at("sub"), &b) == 0 && a.st_ino == b.st_ino);
    FAILS(stat(at("none/../file"), &a), ENOENT);
    FAILS(stat(at("file/../file"), &a), ENOTDIR);
    FAILS(stat(at("file/."), &a), ENOTDIR);
    FAILS(stat(at("file/"), &a), ENOTDIR);
    return NULL;
}
static const char *dotdot_at_root(void) {
    char p[600];
    NEED(chdir("/") == 0 && chdir("..") == 0 && cwd_is("/"));
    snprintf(p, sizeof p, "/../..%s/sub/../file", base);
    NEED(holds(p, "file"));
    return NULL;
}
static const char *dotdot_out_of_mount(void) { /* /proc is a mount everywhere */
    char p[600];
    NEED(chdir("/proc") == 0 && chdir("..") == 0 && cwd_is("/"));
    snprintf(p, sizeof p, "/proc/..%s/file", base);
    NEED(holds(p, "file"));
    NEED(chdir("/proc/self/../..") == 0);
    return NULL;
}
static const char *mount_name_is_whole(void) {
    struct stat st;
    FAILS(stat("/proc-none", &st), ENOENT);
    FAILS(stat("/proc-none/version", &st), ENOENT);
    return NULL;
}
static const char *descriptor_relative(void) {
    int d, fd;
    struct stat st;
    NEED((d = dir("sub/deep")) >= 0);
    NEED((fd = openat(d, "../../file", O_RDONLY)) >= 0 && close(fd) == 0);
    NEED(mkdirat(d, "../made", 0755) == 0 && stat(at("sub/made"), &st) == 0);
    NEED(faccessat(d, "../made", F_OK, 0) == 0);
    NEED(unlinkat(d, "../made", AT_REMOVEDIR) == 0 && absent(at("sub/made")));
    FAILS(openat(999, "file", O_RDONLY), EBADF);
    close(d);
    return NULL;
}
static const char *dot_as_last_name(void) {
    FAILS(mkdir(".", 0755), EEXIST);
    FAILS(mkdir("sub/..", 0755), EEXIST);
    FAILS(rmdir("sub/."), EINVAL);
    FAILS(mkdir("", 0755), ENOENT);
    return NULL;
}

/* The names kept for a directory follow it when it is renamed or removed. */
static const char *directory_renamed(void) {
    char buf[512];
    int d, e;
    NEED((d = dir("sub")) >= 0 && (e = dir("sub/deep")) >= 0 && chdir("sub/deep") == 0);
    NEED(rename(at("sub"), at("old")) == 0 && cwd_is(at("old/deep")));
    NEED(mkdir(at("sub"), 0755) == 0 && mkdir(at("sub/deep"), 0755) == 0);
    NEED(put(at("sub/f"), "keep") == 0 && put(at("old/f"), "old") == 0);
    NEED(unlinkat(d, "f", 0) == 0 && holds(at("sub/f"), "keep") && absent(at("old/f")));
    NEED(put("made", "x") == 0 && holds(at("old/deep/made"), "x") && unlink("made") == 0);
    NEED(mkdirat(e, "m", 0755) == 0 && rmdir(at("old/deep/m")) == 0);
    /* removed, and another one made with its name */
    NEED(rmdir(at("old/deep")) == 0 && mkdir(at("old/deep"), 0755) == 0);
    FAILS(openat(e, "f", O_WRONLY | O_CREAT, 0644), ENOENT);
    FAILS(open("f", O_WRONLY | O_CREAT, 0644), ENOENT);
    FAILS(syscall(SYS_getcwd, buf, sizeof buf), ENOENT);
    NEED(absent(at("old/deep/f")));
    close(d);
    close(e);
    return NULL;
}
/* A name with a slash after it is that of a directory. */
static const char *trailing_slash(void) {
    struct stat st;
    NEED(symlink("sub", "l") == 0);
    FAILS(unlink("l/"), ENOTDIR);
    FAILS(rmdir("l/"), ENOTDIR);
    FAILS(unlink("file/"), ENOTDIR);
    FAILS(rename("file/", "x"), ENOTDIR);
    FAILS(rename("file", "x/"), ENOTDIR);
    FAILS(symlink("sub", "new/"), ENOENT);
    FAILS(open("newf/", O_WRONLY | O_CREAT, 0644), EISDIR);
    FAILS(open("file/", O_WRONLY | O_CREAT, 0644), EISDIR);
    NEED(absent("x") && absent("new") && absent("newf") && holds("file", "file"));
    NEED(lstat("l", &st) == 0 && S_ISLNK(st.st_mode));
    NEED(mkdir("d/", 0755) == 0 && rename("d/", "e/") == 0 && rmdir("e/") == 0);
    return NULL;
}
static int unix_call(int bind_it, const char *name) { /* the socket, or -1 */
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    int s = socket(AF_UNIX, SOCK_STREAM, 0), r;
    strcpy(a.sun_path, name);
    r = bind_it ? bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 1)
                : connect(s, (struct sockaddr *)&a, sizeof a);
    if (r == 0) return s;
    r = errno;
    close(s);
    errno = r;
    return -1;
}
static const char *socket_names(void) {
    int a, b, c;
    NEED(chdir("sub") == 0 && (a = unix_call(1, "sock")) >= 0);
    NEED(chdir("deep") == 0);
    FAILS(unix_call(0, "sock"), ENOENT);
    NEED((b = unix_call(1, "sock")) >= 0); /* another name */
    NEED((c = unix_call(0, "../sock")) >= 0 && close(c) == 0);
    NEED(chdir("/") == 0 && (c = unix_call(0, at("sub/deep/sock"))) >= 0);
    close(a);
    close(b);
    close(c);
    return NULL;
}

/* ── symbolic links ──────────────────────────────────────────────────── */

static const char *symlink_order(void) {
    char buf[64];
    NEED(symlink("no-such-target", "ln") == 0);
    NEED(readlink(at("ln"), buf, sizeof buf) == 14 && memcmp(buf, "no-such-target", 14) == 0);
    NEED(readlinkat(AT_FDCWD, "ln", buf, 4) == 4);
    NEED(absent(at("no-such-target")));
    FAILS(symlink("x", "ln"), EEXIST);
    return NULL;
}
static const char *symlinkat_order(void) {
    char buf[64];
    int d;
    NEED((d = dir("sub")) >= 0);
    NEED(symlinkat("../file", d, "up") == 0);
    NEED(readlinkat(d, "up", buf, sizeof buf) == 7 && memcmp(buf, "../file", 7) == 0);
    NEED(holds(at("sub/up"), "file"));
    close(d);
    return NULL;
}
static const char *readlink_errors(void) {
    char buf[8];
    FAILS(readlink("none", buf, sizeof buf), ENOENT);
    FAILS(readlink("file", buf, sizeof buf), EINVAL);
    FAILS(readlink("sub", buf, sizeof buf), EINVAL);
    return NULL;
}
/* Every way to ask about the link itself, for a link to a directory. */
static const char *link_itself(void) {
    struct stat st;
    struct statx sx;
    int d;
    NEED(symlink("sub/deep", "dl") == 0 && (d = open(".", O_RDONLY)) >= 0);
    NEED(syscall(SYS_lstat, "dl", &st) == 0 && S_ISLNK(st.st_mode) && st.st_size == 8);
    NEED(fstatat(d, "dl", &st, NOFOLLOW) == 0 && S_ISLNK(st.st_mode) && st.st_size == 8);
    NEED(statx(d, "dl", NOFOLLOW, STATX_BASIC_STATS, &sx) == 0
         && S_ISLNK(sx.stx_mode) && sx.stx_size == 8);
    NEED(stat("dl", &st) == 0 && S_ISDIR(st.st_mode));
    NEED(fstatat(d, "dl", &st, 0) == 0 && S_ISDIR(st.st_mode));
    NEED(statx(d, "dl", 0, STATX_BASIC_STATS, &sx) == 0 && S_ISDIR(sx.stx_mode));
    NEED(lstat("dl/", &st) == 0 && S_ISDIR(st.st_mode)); /* a slash follows the link */
    close(d);
    return NULL;
}
/* The same for a link that was there before this program (no symlink(2) call). */
static const char *lstat_system_link(void) {
    struct stat st;
    char buf[256];
    NEED(lstat("/lib", &st) == 0 && S_ISLNK(st.st_mode));
    NEED(readlink("/lib", buf, sizeof buf) == st.st_size);
    return NULL;
}
static const char *dotdot_after_link(void) { /* the parent of the target */
    NEED(symlink("sub/deep", "dl") == 0);
    NEED(put(at("sub/in-sub"), "x") == 0);
    NEED(holds("dl/../in-sub", "x"));
    NEED(chdir("dl") == 0 && cwd_is(at("sub/deep")));
    return NULL;
}
static const char *create_through_link(void) {
    struct stat st;
    NEED(symlink("sub/target", "dl") == 0 && symlink("../dl", "sub/dl2") == 0);
    NEED(put("sub/dl2", "x") == 0 && holds(at("sub/target"), "x"));
    NEED(lstat("dl", &st) == 0 && S_ISLNK(st.st_mode));
    NEED(symlink("none/target", "dn") == 0);
    FAILS(open("dn", O_WRONLY | O_CREAT, 0644), ENOENT);
    return NULL;
}
static const char *link_loop(void) {
    struct stat st;
    NEED(symlink("l2", "l1") == 0 && symlink("l1", "l2") == 0);
    FAILS(stat("l1", &st), ELOOP);
    NEED(lstat("l1", &st) == 0);
    return NULL;
}

/* ── rename ──────────────────────────────────────────────────────────── */

static const char *rename_relative(void) {
    NEED(put(at("from"), "moved") == 0);
    NEED(rename("from", "to") == 0 && holds(at("to"), "moved") && absent(at("from")));
    NEED(rename("to", "sub/deep/../to") == 0 && holds(at("sub/to"), "moved"));
    FAILS(rename("none", "to"), ENOENT);
    return NULL;
}
static const char *rename_descriptors(void) {
    int a, b;
    NEED(put(at("sub/n"), "n") == 0 && (a = dir("sub")) >= 0 && (b = dir("sub/deep")) >= 0);
    NEED(rename2(a, "n", b, "m", 0) == 0 && holds(at("sub/deep/m"), "n") && absent(at("sub/n")));
    NEED(renameat(b, "m", a, "n") == 0 && holds(at("sub/n"), "n"));
    close(a);
    close(b);
    return NULL;
}
static const char *renameat2_flags(void) {
    NEED(put(at("a"), "a") == 0 && put(at("b"), "b") == 0);
    FAILS(rename2(AT_FDCWD, "a", AT_FDCWD, "b", 1 /* RENAME_NOREPLACE */), EEXIST);
    FAILS(rename2(AT_FDCWD, "a", AT_FDCWD, "b", 0x80), EINVAL);
    NEED(holds(at("a"), "a") && holds(at("b"), "b"));
    NEED(rename2(AT_FDCWD, "a", AT_FDCWD, "c", 1) == 0 && holds(at("c"), "a"));
    return NULL;
}
static const char *rename_keeps_data(void) {
    struct stat st;
    NEED(put(at("a"), "a") == 0 && put(at("sub/in-sub"), "x") == 0);
    NEED(rename(at("a"), at("a")) == 0);
    NEED(holds(at("a"), "a"));
    FAILS(rename("sub", "sub/deep/sub"), EINVAL);
    NEED(holds(at("sub/in-sub"), "x"));
    FAILS(rename("a", "sub"), EISDIR);
    FAILS(rename("sub", "a"), ENOTDIR);
    NEED(holds(at("a"), "a") && stat(at("sub/deep"), &st) == 0);
    return NULL;
}

/* ── files that are in use, and the two calls that remove ────────────── */

/* A file that loses its name, to rename or unlink, keeps its contents for those
 * who have it open or mapped, and what they write reaches no other file. */
static const char *lost_name(int by_rename) {
    char buf[8] = "";
    int r, w, m, st;
    pid_t pid;
    char *map;
    NEED(put("b", "old") == 0 && put("mapped", "map") == 0);
    NEED((r = open("b", O_RDONLY)) >= 0 && (w = open("b", O_WRONLY)) >= 0);
    NEED((m = open("mapped", O_RDONLY)) >= 0);
    map = mmap(NULL, 4096, PROT_READ, MAP_SHARED, m, 0);
    NEED(map != MAP_FAILED && close(m) == 0);
    if (by_rename) {
        NEED(put("a", "new") == 0 && rename("a", "b") == 0 && holds("b", "new"));
        NEED(put("a", "new") == 0 && rename("a", "mapped") == 0);
    } else {
        NEED(unlink("b") == 0 && unlink("mapped") == 0);
    }
    NEED(put("c", "CCCC") == 0 && put("d", "DDDD") == 0); /* may reuse what was freed */
    NEED(read(r, buf, sizeof buf) == 3 && memcmp(buf, "old", 3) == 0);
    /* in a child, which gets the signal if the file is gone */
    if ((pid = fork()) == 0) _exit(memcmp(map, "map", 3) != 0);
    NEED(pid > 0 && waitpid(pid, &st, 0) == pid && st == 0);
    NEED(write(w, "XXXX", 4) == 4 && holds("c", "CCCC") && holds("d", "DDDD"));
    NEED(lseek(r, 0, SEEK_SET) == 0 && read(r, buf, sizeof buf) == 4 && memcmp(buf, "XXXX", 4) == 0);
    NEED(!by_rename || holds("b", "new"));
    close(r);
    close(w);
    munmap(map, 4096);
    return NULL;
}
static const char *replaced_in_use(void) { return lost_name(1); }
static const char *unlinked_in_use(void) { return lost_name(0); }

static const char *rmdir_is_not_unlink(void) {
    struct stat st;
    int d;
    NEED(symlink("many", "l") == 0);
    FAILS(rmdir("file"), ENOTDIR);
    FAILS(unlinkat(AT_FDCWD, "file", AT_REMOVEDIR), ENOTDIR);
    FAILS(rmdir("l"), ENOTDIR);
    FAILS(unlink("many"), EISDIR);
    FAILS(unlinkat(AT_FDCWD, "many", 0), EISDIR);
    NEED(holds("file", "file") && lstat("l", &st) == 0 && stat("many", &st) == 0);
    NEED((d = dir("sub")) >= 0);
    FAILS(rmdir("sub"), ENOTEMPTY); /* open or not */
    NEED(stat("sub/deep", &st) == 0 && close(d) == 0);
    NEED(unlink("l") == 0 && rmdir("many") == 0 && unlink("file") == 0);
    return NULL;
}

/* ── statx and fstatat ───────────────────────────────────────────────── */

static const char *statx_fields(void) {
    struct stat st;
    struct statx sx;
    int d;
    NEED(put(at("sub/s"), "12345") == 0 && chmod(at("sub/s"), 0640) == 0 && (d = dir("sub")) >= 0);
    NEED(stat(at("sub/s"), &st) == 0);
    NEED(statx(d, "s", 0, STATX_BASIC_STATS, &sx) == 0);
    NEED((sx.stx_mask & STATX_BASIC_STATS) == STATX_BASIC_STATS);
    NEED(sx.stx_mode == (S_IFREG | 0640) && sx.stx_size == 5 && sx.stx_ino == st.st_ino);
    NEED(sx.stx_mtime.tv_sec == st.st_mtime && sx.stx_atime.tv_sec == st.st_atime
         && sx.stx_ctime.tv_sec == st.st_ctime);
    NEED(statx(AT_FDCWD, "sub", 0, STATX_TYPE | STATX_MODE, &sx) == 0);
    NEED(S_ISDIR(sx.stx_mode) && (sx.stx_mode & 0777) == 0755);
    close(d);
    return NULL;
}
static const char *empty_path(void) {
    struct stat st;
    struct statx sx;
    int fd, ends[2];
    NEED((fd = open("file", O_RDONLY)) >= 0);
    NEED(statx(fd, "", AT_EMPTY_PATH, STATX_BASIC_STATS, &sx) == 0
         && S_ISREG(sx.stx_mode) && sx.stx_size == 4);
    NEED(syscall(SYS_newfstatat, fd, "", &st, AT_EMPTY_PATH) == 0 && st.st_size == 4);
    NEED(syscall(SYS_newfstatat, AT_FDCWD, "", &st, AT_EMPTY_PATH) == 0 && S_ISDIR(st.st_mode));
    FAILS(statx(fd, "", 0, STATX_BASIC_STATS, &sx), ENOENT);
    FAILS(syscall(SYS_newfstatat, fd, "", &st, 0), ENOENT);
    FAILS(statx(AT_FDCWD, "file", 0x10, STATX_BASIC_STATS, &sx), EINVAL);
    FAILS(syscall(SYS_newfstatat, AT_FDCWD, "file", &st, 0x10), EINVAL);
    close(fd);
    /* An object that is in no directory: both calls name the same one. */
    NEED(pipe(ends) == 0 && fstat(ends[0], &st) == 0);
    NEED(statx(ends[0], "", AT_EMPTY_PATH, STATX_BASIC_STATS, &sx) == 0
         && S_ISFIFO(sx.stx_mode) && sx.stx_ino == st.st_ino
         && makedev(sx.stx_dev_major, sx.stx_dev_minor) == st.st_dev);
    close(ends[0]);
    close(ends[1]);
    return NULL;
}

/* ── directory listing ───────────────────────────────────────────────── */

struct dent { uint64_t ino; int64_t off; uint16_t len; uint8_t type; char name[]; };
#define FILES 150
static unsigned char seen[FILES];

static const char *entry(int i) {
    static char name[64];
    snprintf(name, sizeof name, "entry-with-a-long-enough-name-%03d", i);
    return name;
}
static int fill(int d) {
    for (int i = 0; i < FILES; i++) {
        int fd = openat(d, entry(i), O_WRONLY | O_CREAT, 0644);
        if (fd < 0) return -1;
        close(fd);
    }
    memset(seen, 0, sizeof seen);
    return 0;
}
/* The number in an entry's name, or -1 for a name fill() did not make. */
static int number(const char *name) {
    return strncmp(name, "entry-", 6) ? -1 : atoi(name + strlen(name) - 3);
}

static const char *remove_while_listing(void) { /* what rm -r does */
    union { char b[1024]; struct dent e; } u;
    struct dent *e;
    long n;
    int d;
    NEED((d = dir("many")) >= 0 && fill(d) == 0);
    while ((n = syscall(SYS_getdents64, d, u.b, sizeof u.b)) > 0)
        for (long o = 0; o < n; o += e->len) {
            e = (struct dent *)(u.b + o);
            int i = number(e->name);
            if (i < 0) continue;
            seen[i]++;
            NEED(unlinkat(d, e->name, 0) == 0);
        }
    NEED(n == 0);
    close(d);
    for (int i = 0; i < FILES; i++) NEED(seen[i] == 1);
    NEED(rmdir(at("many")) == 0);
    return NULL;
}
static const char *change_while_listing(void) { /* every other entry is removed */
    union { char b[1024]; struct dent e; } u;
    long n;
    int d, fd, round = 0;
    NEED((d = dir("many")) >= 0 && fill(d) == 0);
    while ((n = syscall(SYS_getdents64, d, u.b, sizeof u.b)) > 0) {
        for (long o = 0; o < n; o += ((struct dent *)(u.b + o))->len) {
            int i = number(((struct dent *)(u.b + o))->name);
            if (i >= 0) seen[i]++;
        }
        for (int i = 20 * round; i < 20 * (round + 1) && i < FILES; i += 2)
            NEED(unlinkat(d, entry(i), 0) == 0);
        char extra[32];
        snprintf(extra, sizeof extra, "added-%d", round++);
        NEED((fd = openat(d, extra, O_WRONLY | O_CREAT, 0644)) >= 0 && close(fd) == 0);
        NEED(round < 100); /* the listing must end */
    }
    NEED(n == 0);
    close(d);
    for (int i = 1; i < FILES; i += 2) NEED(seen[i] == 1); /* there throughout */
    for (int i = 0; i < FILES; i += 2) NEED(seen[i] <= 1);
    return NULL;
}
static const char *seek_in_listing(void) { /* back to a place, with other entries gone */
    union { char b[4096]; struct dent e; } u;
    struct dent *third;
    char next[64];
    int d;
    NEED((d = dir("many")) >= 0 && fill(d) == 0);
    NEED(syscall(SYS_getdents64, d, u.b, sizeof u.b) > 0);
    third = (struct dent *)(u.b + u.e.len);
    third = (struct dent *)((char *)third + third->len);
    strcpy(next, ((struct dent *)((char *)third + third->len))->name);
    int64_t back = third->off;
    for (int i = 0; i < FILES; i += 3)
        NEED(strcmp(entry(i), next) == 0 || unlinkat(d, entry(i), 0) == 0);
    NEED(lseek(d, back, SEEK_SET) == back);
    NEED(syscall(SYS_getdents64, d, u.b, sizeof u.b) > 0 && strcmp(u.e.name, next) == 0);
    close(d);
    return NULL;
}

/* ── exec ────────────────────────────────────────────────────────────── */

/* The exit status of a child that runs `path` (relative to `d`, with execveat,
 * unless it is AT_FDCWD). */
static int run(int d, const char *path, const char *arg) {
    int st;
    pid_t pid = fork();
    if (pid == 0) {
        char *argv[] = { "prog", (char *)arg, NULL }, *envp[] = { NULL };
        if (d == AT_FDCWD) execve(path, argv, envp);
        else syscall(SYS_execveat, d, path, argv, envp, 0);
        _exit(200 + (errno < 50 ? errno : 50));
    }
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}
/* An executable script that ends with status `code`: its interpreter is this
 * program, which also checks that it can open the script by the name given. */
static int script(const char *path, int code) {
    char text[400];
    snprintf(text, sizeof text, "#!%s --code-%d\n", self, code);
    return put(path, text) == 0 && chmod(path, 0755) == 0 ? 0 : -1;
}
static const char *exec_relative(void) {
    int in = open(self, O_RDONLY), out = open("prog", O_WRONLY | O_CREAT | O_TRUNC, 0755), d;
    char buf[4096];
    ssize_t n;
    NEED(in >= 0 && out >= 0);
    while ((n = read(in, buf, sizeof buf)) > 0) NEED(write(out, buf, (size_t)n) == n);
    close(in);
    close(out);
    NEED(run(AT_FDCWD, "prog", "--code-41") == 41);
    NEED(run(AT_FDCWD, "./prog", "--code-42") == 42);
    NEED(chdir("sub/deep") == 0 && run(AT_FDCWD, "../../prog", "--code-43") == 43);
    NEED((d = dir("sub")) >= 0 && chdir("/") == 0);
    NEED(run(d, "../prog", "--code-44") == 44);
    close(d);
    return NULL;
}
static const char *exec_script_relative(void) {
    NEED(script(at("sub/s1"), 45) == 0 && run(AT_FDCWD, "sub/s1", "x") == 45);
    NEED(chdir("sub") == 0 && run(AT_FDCWD, "./s1", "x") == 45);
    return NULL;
}
/* (absolute names, so that a kernel that cannot run relative ones still shows
 * which copy of the file it runs) */
static const char *exec_after_replacement(void) {
    char again[512];
    NEED(script(at("s"), 51) == 0 && run(AT_FDCWD, at("s"), "x") == 51);
    NEED(script(at("s.new"), 52) == 0 && rename(at("s.new"), at("s")) == 0);
    NEED(run(AT_FDCWD, at("s"), "x") == 52);
    NEED(unlink(at("s")) == 0 && script(at("s"), 53) == 0);
    NEED(run(AT_FDCWD, at("s"), "x") == 53);
    snprintf(again, sizeof again, "%s/./s", base); /* written by one name, run by another */
    NEED(run(AT_FDCWD, again, "x") == 53);
    NEED(script(at("s"), 54) == 0 && run(AT_FDCWD, again, "x") == 54);
    /* a directory, which may get the inode number of the file */
    NEED(unlink(at("s")) == 0 && mkdir(at("s"), 0755) == 0);
    NEED(run(AT_FDCWD, at("s"), "x") == 200 + EACCES);
    return NULL;
}

/* ── the two file systems ────────────────────────────────────────────── */

static const char *const *roots;

static const char *rename_across(void) {
    char p[2][300];
    for (int i = 0; i < 2; i++) snprintf(p[i], sizeof p[i], "%s/path_test.x%d", roots[i], i);
    for (int i = 0; i < 2; i++) {
        NEED(put(p[i], "stay") == 0);
        FAILS(rename(p[i], p[!i]), EXDEV);
        NEED(holds(p[i], "stay") && absent(p[!i]));
        NEED(unlink(p[i]) == 0);
    }
    return NULL;
}

static void wipe(const char *path) { /* by absolute name: works on any kernel */
    char p[600], names[200][64];
    int n = 0;
    struct dirent *e;
    DIR *d = opendir(path);
    while (d && (e = readdir(d)) && n < 200) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        snprintf(names[n++], sizeof names[0], "%.63s", e->d_name);
    }
    if (d) closedir(d);
    for (int i = 0; i < n; i++) {
        struct stat st;
        snprintf(p, sizeof p, "%.500s/%.63s", path, names[i]);
        if (unlink(p) == 0) continue;
        if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) wipe(p);
    }
    rmdir(path);
}

static const struct { const char *name; const char *(*run)(void); } checks[] = {
    { "chdir with a relative name", chdir_relative },
    { "getcwd after dots in chdir", chdir_dots },
    { "fchdir to a relative open", fchdir_relative },
    { "dot-dot inside a file system", dotdot_lookup },
    { "dot-dot at the root", dotdot_at_root },
    { "dot-dot out of a mount", dotdot_out_of_mount },
    { "mount name is a whole component", mount_name_is_whole },
    { "names relative to a descriptor", descriptor_relative },
    { "dot as the last component", dot_as_last_name },
    { "names of a renamed directory", directory_renamed },
    { "slash after the last component", trailing_slash },
    { "relative socket names", socket_names },
    { "symlink target and link name", symlink_order },
    { "symlinkat target, descriptor, link", symlinkat_order },
    { "readlink errors", readlink_errors },
    { "lstat, fstatat, statx of a link", link_itself },
    { "lstat of an existing link", lstat_system_link },
    { "dot-dot after a link", dotdot_after_link },
    { "create through a dangling link", create_through_link },
    { "link loop", link_loop },
    { "rename with relative names", rename_relative },
    { "renameat and renameat2 descriptors", rename_descriptors },
    { "renameat2 flags", renameat2_flags },
    { "rename that must not lose data", rename_keeps_data },
    { "rename over a file in use", replaced_in_use },
    { "unlink of a file in use", unlinked_in_use },
    { "rmdir and unlink are different", rmdir_is_not_unlink },
    { "statx fields", statx_fields },
    { "empty name and flags", empty_path },
    { "unlink while listing", remove_while_listing },
    { "unlink and create while listing", change_while_listing },
    { "seek in a listing", seek_in_listing },
    { "exec of a relative name", exec_relative },
    { "exec of a relative script", exec_script_relative },
    { "exec after the file was replaced", exec_after_replacement },
};

int main(int argc, char **argv) {
    if (argc > 1 && strncmp(argv[1], "--code-", 7) == 0) /* started by exec */
        return argc > 2 && access(argv[2], R_OK) != 0 ? 99 : atoi(argv[1] + 7);
    if (argc != 3) return 125;
    self = argv[0];
    roots = (const char *const *)argv + 1;
    umask(022);

    for (int r = 0; r < 2; r++) {
        fs = r == 0 ? "ram" : "disk";
        for (size_t i = 0; i < sizeof checks / sizeof *checks; i++) {
            const char *bad = NULL;
            snprintf(base, sizeof base, "%s/path_test.%zu", roots[r], i);
            wipe(base);
            if (mkdir(base, 0755) || mkdir(at("sub"), 0755) || mkdir(at("sub/deep"), 0755)
                || mkdir(at("many"), 0755) || put(at("file"), "file") || chdir(base))
                bad = why("set-up");
            else
                bad = checks[i].run();
            report(checks[i].name, bad == NULL, bad);
            chdir("/");
            wipe(base);
        }
    }
    fs = "both";
    const char *bad = rename_across();
    report("rename across file systems", bad == NULL, bad);
    return failures;
}
