/* id_word_test.c — a thread ID word is stored and cleared wherever it lies.
 *
 * Compiled by scripts/create-data-disk.sh (static) and run by the kernel test
 * runner ("thread ID words that span two pages").
 *
 * clone(2) and clone3(2) store the new thread's ID at the addresses given with
 * CLONE_PARENT_SETTID and CLONE_CHILD_SETTID, and CLONE_CHILD_CLEARTID (also
 * set_tid_address(2)) clears a word when the thread exits.  The addresses need
 * not be aligned, so a word can have its bytes in two pages.  Then both pages
 * hold their part of it and nothing else in them changes.  If either page cannot
 * be written, the word is not stored at all.
 *
 * What the kernel writes to a page of a mapping leaves the rest of the page as
 * the program would see it: a private file mapping has the file's content, and a
 * shared mapping stays shared after fork(2) (mmap(2)).
 *
 * One "[ID_WORD] PASS|FAIL <case>" line per case; the exit status is the number
 * of failed cases.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define PG 0x1000UL
#define STACK (4 * PG)
#define FILL 0xA5
#define THREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND \
                      | CLONE_THREAD | CLONE_SYSVSEM)

enum second { TOUCHED, UNTOUCHED, AFTER_FORK, READ_ONLY, UNMAPPED, KINDS };
static const char *const kind_name[] = {
    "touched", "not present", "shared with a child", "read-only", "unmapped" };

static int failures;
static volatile int leave;              /* the new threads may exit */

static void report(int ok, const char *what, const char *detail) {
    printf("[ID_WORD] %s %s%s%s\n", ok ? "PASS" : "FAIL", what, *detail ? ": " : "", detail);
    failures += !ok;
}

static void *anon(size_t len) {
    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) _exit(100);
    return p;
}

/* The new thread has no thread-local storage, so it makes no libc calls: it waits
 * for `leave` and exits. */
static long new_thread(int use_clone3, unsigned long flags, void *parent, void *child, char *stack) {
    /* struct clone_args: flags, pidfd, child_tid, parent_tid, exit_signal,
     * stack, stack_size, tls. */
    unsigned long args[8] = { THREAD_FLAGS | flags, 0, (unsigned long)child, (unsigned long)parent,
                              0, (unsigned long)stack, STACK, 0 };
    long ret = use_clone3 ? SYS_clone3 : SYS_clone;
    unsigned long a1 = use_clone3 ? (unsigned long)args : args[0];
    unsigned long a2 = use_clone3 ? sizeof args : args[5] + args[6];
    register void *ctid __asm__("r10") = child;
    register unsigned long tls __asm__("r8") = 0;
    __asm__ volatile("syscall; test %%rax, %%rax; jnz 2f;"
                     "1: mov $24, %%eax; syscall; cmpl $0, %[leave]; je 1b;"    /* sched_yield */
                     "xor %%edi, %%edi; mov $60, %%eax; syscall; 2:"            /* exit */
                     : "+a"(ret)
                     : "D"(a1), "S"(a2), "d"(parent), "r"(ctid), "r"(tls), [leave] "m"(leave)
                     : "rcx", "r11", "memory");
    return ret;
}

/* The bytes of `page` (or zeroes in a page nobody touched) except the part of the
 * word at `word` that lies in it. */
static int rest_kept(const unsigned char *page, const unsigned char *word, int fill) {
    for (const unsigned char *p = page; p < page + PG; p++)
        if ((p < word || p >= word + 4) && *p != fill) return 0;
    return 1;
}

/* The parent word and the child word, each at `offset` in two pages of its own,
 * the second of them of the given kind. */
static void settid_case(int use_clone3, unsigned long offset, enum second kind) {
    unsigned char *area[2];
    char what[120], detail[200] = "";
    int fds[2], stored = kind != READ_ONLY && kind != UNMAPPED, ok = 1;
    int second_fill = kind == UNTOUCHED ? 0 : FILL;
    pid_t child = 0;

    snprintf(what, sizeof what, "%s, words at page offset %#lx, second page %s",
             use_clone3 ? "clone3" : "clone", offset, kind_name[kind]);
    for (int i = 0; i < 2; i++) {
        area[i] = anon(2 * PG);
        memset(area[i], FILL, kind == UNTOUCHED ? PG : 2 * PG);
        if (kind == READ_ONLY) mprotect(area[i] + PG, PG, PROT_READ);
        if (kind == UNMAPPED) munmap(area[i] + PG, PG);
    }
    if (kind == AFTER_FORK) {           /* the child looks at its own copy last */
        if (pipe(fds) != 0 || (child = fork()) < 0) _exit(101);
        if (child == 0) {
            char c;
            close(fds[1]);
            (void)!read(fds[0], &c, 1);
            _exit(!(rest_kept(area[0], area[0] + 2 * PG, FILL) && rest_kept(area[1], area[1] + 2 * PG, FILL)
                    && rest_kept(area[0] + PG, area[0] + 2 * PG, FILL)
                    && rest_kept(area[1] + PG, area[1] + 2 * PG, FILL)));
        }
        close(fds[0]);
    }

    char *stack = anon(STACK);
    leave = 0;
    /* CLONE_CHILD_CLEARTID, so that the thread's end can be seen. */
    int tid = (int)new_thread(use_clone3,
        CLONE_PARENT_SETTID | CLONE_CHILD_SETTID | (stored ? CLONE_CHILD_CLEARTID : 0),
        area[0] + offset, area[1] + offset, stack);
    unsigned char want[4];
    memcpy(want, &tid, 4);
    if (!stored) memset(want, FILL, 4);
    for (int i = 0; i < 2; i++) {
        size_t n = kind == UNMAPPED ? PG - offset : 4;
        unsigned char *word = area[i] + offset;
        int same = memcmp(word, want, n) == 0;
        int kept = rest_kept(area[i], word, FILL)
                   && (kind == UNMAPPED || rest_kept(area[i] + PG, word, second_fill));
        if (tid <= 0 || !same || !kept) {
            ok = 0;
            snprintf(detail, sizeof detail, "clone %d; %s word reads %02x %02x.., last byte %02x, want "
                     "%02x %02x.. %02x; the rest of the pages %s", tid, i ? "child" : "parent",
                     word[0], n > 1 ? word[1] : 0, word[n - 1], want[0], want[1], want[n - 1],
                     kept ? "kept" : "CHANGED");
        }
    }
    if (child) {
        int status = -1;
        close(fds[1]);
        if (waitpid(child, &status, 0) != child || status != 0) {
            ok = 0;
            snprintf(detail, sizeof detail, "the child's copy changed (status %#x)", status);
        }
    }

    leave = 1;
    if (stored && tid > 0) {            /* the whole word is cleared at the exit */
        static const unsigned char zero[4];
        struct timespec start, now;
        clock_gettime(CLOCK_MONOTONIC, &start);
        do {
            sched_yield();
            clock_gettime(CLOCK_MONOTONIC, &now);
        } while (memcmp(area[1] + offset, zero, 4) != 0 && now.tv_sec - start.tv_sec < 3);
        if (memcmp(area[1] + offset, zero, 4) != 0 || !rest_kept(area[1], area[1] + offset, FILL)
            || !rest_kept(area[1] + PG, area[1] + offset, second_fill)) {
            unsigned char *w = area[1] + offset;
            ok = 0;
            snprintf(detail + strlen(detail), sizeof detail - strlen(detail),
                     "; after the thread's exit the word is %02x %02x %02x %02x, want 0", w[0], w[1], w[2], w[3]);
        }
    }
    report(ok, what, detail);
    /* The memory stays: a thread that has not ended may still use its stack. */
}

/* fork(), with the child's ID stored at `word` in the child's memory. */
static pid_t fork_settid(void *word) {
    return (pid_t)syscall(SYS_clone, CLONE_CHILD_SETTID | SIGCHLD, 0, 0, word, 0);
}

static int in_child(pid_t pid) {        /* the exit status of the child, or -1 */
    int status = -1;
    return waitpid(pid, &status, 0) == pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* The kernel writes to a page of a private file mapping that nobody has touched:
 * the rest of the page is the file's content (mmap(2)).  What is written: a thread
 * ID, a new process's ID, a child's exit status (wait4) and data (read). */
static void file_page_cases(void) {
    static const char *const how[] = { "clone's parent word", "clone's word at page offset 0xffd",
                                       "clone's word at page offset 0xffe", "clone's word at page offset 0xfff",
                                       "fork's child word", "wait4's status", "read's buffer" };
    static const int at[] = { 0x800, 0xFFD, 0xFFE, 0xFFF, 0x800, 0x800, 0x800 };
    static unsigned char file[2 * PG];
    int fd = open("/disk/bin/id_word_test", O_RDONLY);
    if (fd < 0 || pread(fd, file, sizeof file, PG) != sizeof file) {
        report(0, "file mapping", "cannot read the file");
        return;
    }
    /* A thread ID is small, so the part of a word in the second page is zero.  Only
     * a page that has something else there can show that this part was stored. */
    report(file[PG] && file[PG + 1] && file[PG + 2], "file mapping: the second page starts with other bytes", "");
    for (int i = 0; i < 7; i++) {
        unsigned char *m = mmap(NULL, 2 * PG, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, PG), want[4];
        unsigned char *word = m + at[i];
        char detail[120], what[120];
        int value = 0, bad = 0;
        if (m == MAP_FAILED) _exit(102);
        leave = 1;
        if (i < 4) {
            value = (int)new_thread(0, CLONE_PARENT_SETTID, word, NULL, anon(STACK));
        } else if (i == 4) {
            pid_t pid = fork_settid(word);
            if (pid == 0) {             /* the child looks at its own copy */
                int me = (int)syscall(SYS_gettid);
                for (size_t k = 0; k < 2 * PG; k++)
                    if ((m + k < word || m + k >= word + 4) && m[k] != file[k]) _exit(1);
                _exit(memcmp(word, &me, 4) ? 2 : 0);
            }
            bad = in_child(pid);        /* 1: the rest of the page, 2: the word */
            memcpy(&value, file + (word - m), 4);       /* not stored in the parent */
        } else if (i == 5) {
            pid_t pid = fork();
            if (pid == 0) _exit(7);
            value = 7 << 8;
            if (waitpid(pid, (int *)word, 0) != pid) bad = -2;
        } else {
            value = 0x464C457F;         /* the first four bytes of an ELF file */
            if (pread(fd, word, 4, 0) != 4) bad = -3;
        }
        memcpy(want, &value, 4);
        int same = memcmp(word, want, 4) == 0, changed = 0;
        for (size_t k = 0; k < 2 * PG; k++)
            if ((m + k < word || m + k >= word + 4) && m[k] != file[k]) changed++;
        snprintf(what, sizeof what, "%s in an untouched page of a private file mapping", how[i]);
        snprintf(detail, sizeof detail, "word %s, %d other bytes differ from the file, child %d",
                 same ? "right" : "WRONG", changed, bad);
        report(same && !changed && !bad, what, detail);
    }
    close(fd);
}

/* After fork() a shared page is still one page: what the kernel writes for one
 * process, the other sees (mmap(2)). */
static void shared_page_cases(void) {
    int fd = open("/disk/bin/id_word_test", O_RDONLY);
    volatile int *m = mmap(NULL, PG, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    char detail[120];
    if (fd < 0 || m == MAP_FAILED) _exit(103);
    m[0] = m[1] = 1;
    m[2] = 2;
    pid_t pid = fork_settid((void *)m);
    if (pid == 0) { m[2] = (int)syscall(SYS_gettid); _exit(0); }
    in_child(pid);
    snprintf(detail, sizeof detail, "the parent reads %d, want the child's gettid, %d", m[0], m[2]);
    report(pid > 0 && m[0] == m[2], "fork's child word in a shared page", detail);
    pid = fork();
    if (pid == 0) _exit(pread(fd, (void *)(m + 1), 4, 0) != 4);
    int status = in_child(pid);
    snprintf(detail, sizeof detail, "child %d, the parent reads %#x, want 0x464c457f", status, m[1]);
    report(status == 0 && m[1] == 0x464C457F, "a child's read() into a shared page", detail);
    close(fd);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    for (int use_clone3 = 0; use_clone3 < 2; use_clone3++)
        for (unsigned long offset = 0xFFC; offset < PG; offset++)       /* 0xFFC: in one page */
            for (enum second kind = 0; kind < KINDS; kind++)
                if (offset > 0xFFC || kind == TOUCHED) settid_case(use_clone3, offset, kind);
    file_page_cases();
    shared_page_cases();
    printf("[ID_WORD] done failures=%d\n", failures);
    return failures;
}
