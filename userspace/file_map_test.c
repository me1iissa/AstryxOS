/* file_map_test.c — a mapping shows the bytes of the file it was made of.
 *
 * Compiled by scripts/create-data-disk.sh (static), run by the kernel test runner.
 *
 *   file_map_test FILE gone [WAY]   FILE holds PAGES pages of its word numbers.  Map
 *       it, close it, take its name away (WAY 0: unlink, 1: rename another file over
 *       it), and make new files, which may get its inode number and its blocks.
 *       Then the mapping, its parts and those of a child must still show FILE.
 *   file_map_test FILE same   Read a page of a mapping, then compare all of it, and a
 *       new mapping, with read(2).
 *   file_map_test FILE touch  Read a page of a mapping and wait to be killed.
 *
 * Exit status: 0 all right, 1 wrong bytes, 2 a call failed.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

enum { PG = 4096, PAGES = 128, WORDS = PG / 8, NEAR = 32 };

static char path[256];
static uint64_t words[PAGES * WORDS];

static void need(int ok, const char *call) {
    if (ok) return;
    printf("[FILE_MAP] %s failed\n", call);
    fflush(stdout);
    _exit(2);
}

static const char *beside(const char *suffix) {
    static char name[2][300];
    static int turn;
    turn ^= 1;
    snprintf(name[turn], sizeof name[turn], "%s%s", path, suffix);
    return name[turn];
}

/* How many of `n` pages from page `first` on differ from the file as it was. */
static int wrong(volatile uint64_t *map, int first, int n, const char *what) {
    int bad = 0;
    for (int p = 0; p < n; p++)
        for (int i = 0; i < WORDS; i++)
            if (map[p * WORDS + i] != (uint64_t)((first + p) * WORDS + i)) { bad++; break; }
    if (bad) printf("[FILE_MAP] %s: %d of %d pages are wrong\n", what, bad, n);
    fflush(stdout);
    return bad;
}

static int gone(int way) {
    int fd = open(path, O_RDWR), bad = 0, status = 0;
    need(fd >= 0, "open");
    uint64_t *map = mmap(0, PAGES * PG, PROT_READ, MAP_PRIVATE, fd, 0);
    uint64_t *rw = mmap(0, PAGES * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    /* One more over an anonymous mapping, and one that MAP_FIXED takes away again. */
    char *over = mmap(0, 2 * PAGES * PG, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    need(map != MAP_FAILED && rw != MAP_FAILED && over != MAP_FAILED, "mmap");
    need(mmap(over, PAGES * PG, PROT_READ, MAP_PRIVATE | MAP_FIXED, fd, 0) == over, "MAP_FIXED");
    need(mmap(over, PG, PROT_READ, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0) == over, "MAP_FIXED");
    close(fd);

    memset(words, 0xEE, sizeof words);
    for (int i = 0; i < 3; i++) {
        /* The second and third file are made after the first lost its name. */
        fd = open(beside(i == 0 ? ".0" : i == 1 ? ".1" : ".2"), O_RDWR | O_CREAT | O_TRUNC, 0600);
        need(fd >= 0 && write(fd, words, sizeof words) == sizeof words, "write");
        close(fd);
        if (i == 0) need((way ? rename(beside(".0"), path) : unlink(path)) == 0, "unlink or rename");
    }
    pid_t child = fork();
    need(child >= 0, "fork");
    if (child == 0) {
        usleep(30000); /* the parent has let go of its mapping by then */
        if (wrong(map, 0, PAGES, "of a child")) _exit(1);
        execl("/disk/bin/file_map_test", "file_map_test", path, "none", NULL);
        _exit(2);
    }
    /* Leave two pieces of one mapping, split the other by its protection. */
    munmap(map, 40 * PG);
    munmap(map + 60 * WORDS, 20 * PG);
    bad += wrong(map + 40 * WORDS, 40, 20, "a piece") + wrong(map + 80 * WORDS, 80, 48, "the last piece");
    munmap(map, PAGES * PG);
    need(mprotect(rw + 32 * WORDS, 32 * PG, PROT_READ) == 0, "mprotect");
    bad += wrong(rw, 0, PAGES, "writable") + wrong((uint64_t *)(over + PG), 1, PAGES - 1, "MAP_FIXED");
    usleep(50000); /* the kernel test counts all the pieces */
    need(waitpid(child, &status, 0) == child, "waitpid");
    unlink(beside(".0"));
    unlink(beside(".1"));
    unlink(beside(".2"));
    return bad || status;
}

/* The kernel test changes the file while the first access reads it from the disk. */
static int same(void) {
    static char now[NEAR * PG];
    int fd = open(path, O_RDWR);
    char *before = mmap(0, NEAR * PG, PROT_READ, MAP_PRIVATE, fd, 0);
    need(fd >= 0 && before != MAP_FAILED, "open or mmap");
    (void)*(volatile char *)before;
    ssize_t n = pread(fd, now, sizeof now, 0);
    char *after = mmap(0, NEAR * PG, PROT_READ, MAP_PRIVATE, fd, 0);
    need(n > 0 && after != MAP_FAILED, "pread or mmap");
    int bad = 0;
    for (int at = 0; at < n; at += PG) {
        size_t len = n - at < PG ? n - at : PG;
        bad += memcmp(after + at, now + at, len) != 0 || memcmp(before + at, now + at, len) != 0;
    }
    if (bad) printf("[FILE_MAP] %d pages of a mapping are not like the file\n", bad);
    return bad;
}

static void touch(void) {
    volatile char *map = mmap(0, NEAR * PG, PROT_READ, MAP_PRIVATE, open(path, O_RDWR), 0);
    need(map != MAP_FAILED, "mmap");
    (void)map[0];
    for (;;) pause();
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    snprintf(path, sizeof path, "%s", argv[1]);
    if (!strcmp(argv[2], "none")) return 0; /* exec has taken the mappings away */
    if (!strcmp(argv[2], "touch")) touch();
    int r = !strcmp(argv[2], "same") ? same() : gone(argc > 3 && *argv[3] == '1');
    fflush(stdout);
    return r != 0;
}
