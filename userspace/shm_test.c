/* shm_test.c — a System V shared memory segment lasts as long as it is attached.
 * Compiled by scripts/create-data-disk.sh (static, -pthread) and run by the
 * kernel test runner ("shared memory ... (userspace)").
 *
 * POSIX.1-2017 shmat(), shmdt(), shmctl(), mmap(), munmap(), fork(), exec, and
 * shmat(2): however an attachment ends, the segment keeps its contents for the
 * others; shm_nattch counts the attachments; a segment removed with IPC_RMID
 * goes with the last of them; and an address in use is never given out again.
 *
 * The parts are named on the command line; without a name all of them run.
 * Exit status: 0, or the number of failed checks.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/shm.h>
#include <sys/wait.h>
#include <unistd.h>

#define PAGE  4096UL
#define PAGES 8UL
#define LEN   (PAGES * PAGE)
#define SELF  "/disk/bin/shm_test"
#define NONE  ((void *)-1)

static int bad;
#define CHECK(ok, ...) do { if (!(ok)) { __atomic_add_fetch(&bad, 1, __ATOMIC_SEQ_CST); \
    printf("[SHM] FAIL line %d: ", __LINE__); printf(__VA_ARGS__); puts(""); } } while (0)

static int create(void) {
    int id = shmget(IPC_PRIVATE, LEN, IPC_CREAT | 0600);
    CHECK(id >= 0, "shmget: errno %d", errno);
    return id;
}
static char *attach(int id) {
    char *p = shmat(id, NULL, 0);
    CHECK(p != NONE, "shmat: errno %d", errno);
    if (p == NONE) exit(100);
    return p;
}
static long attached(int id) {
    struct shmid_ds ds;
    return shmctl(id, IPC_STAT, &ds) ? -errno : (long)ds.shm_nattch;
}
static void fill(char *p, int seed) {
    for (unsigned long i = 0; i < LEN; i += 512) p[i] = (char)(seed + i / 512);
}
/* The segment holds what `fill` wrote, also after others asked for memory. */
static int wrong(const char *p, int seed) {
    enum { MORE = 1024 };
    int n = 0;
    char *m = mmap(NULL, MORE * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m != MAP_FAILED) {
        for (unsigned long i = 0; i < MORE; i++) memset(m + i * PAGE, 0xEE, PAGE);
        for (unsigned long i = 0; i < LEN; i += 512) n += p[i] != (char)(seed + i / 512);
        munmap(m, MORE * PAGE);
    }
    return m == MAP_FAILED ? -1 : n;
}
static int reap(pid_t pid) {
    int st = -1;
    return pid > 0 && waitpid(pid, &st, 0) == pid ? st : -1;
}
/* IPC_RMID, and the segment is gone once nothing is attached. */
static void removed(int id, int line) {
    if (shmctl(id, IPC_RMID, NULL)) printf("[SHM] FAIL line %d: IPC_RMID errno %d\n", line, errno), bad++;
}
static void gone(int id, int line) {
    long n = attached(id);
    if (n != -EINVAL) printf("[SHM] FAIL line %d: segment still there (%ld)\n", line, n), bad++;
}

/* The calls that end an attachment, or part of one, in one process. */
static void endings(void) {
    int id = create();
    char *a = attach(id), *b = attach(id);
    CHECK(a != b && attached(id) == 2, "two attachments: %p %p, nattch %ld", a, b, attached(id));
    fill(a, 1);
    CHECK(!munmap(b, LEN) && attached(id) == 1, "munmap: nattch %ld", attached(id));
    CHECK(!wrong(a, 1), "contents after munmap of the other attachment");

    /* A hole in the middle; the parts left still map the right pages. */
    b = attach(id);
    CHECK(!munmap(b + 2 * PAGE, 3 * PAGE), "partial munmap: errno %d", errno);
    CHECK(!madvise(b + 6 * PAGE, PAGE, MADV_DONTNEED), "madvise: errno %d", errno);
    CHECK(!memcmp(b, a, 2 * PAGE) && !memcmp(b + 5 * PAGE, a + 5 * PAGE, 3 * PAGE), "parts of an attachment");
    b[6 * PAGE + 1] = 'x';
    CHECK(a[6 * PAGE + 1] == 'x', "a store through a part is not shared");
    CHECK(!wrong(a, 1), "contents after a partial munmap");
    char *hole = mmap(b + 3 * PAGE, PAGE, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    CHECK(hole == b + 3 * PAGE, "mmap in the hole");
    hole[0] = 'h';
    CHECK(!shmdt(b) && attached(id) == 1 && hole[0] == 'h', "shmdt of the parts: nattch %ld", attached(id));
    CHECK(shmdt(b) == -1 && errno == EINVAL, "a second shmdt");
    munmap(hole, PAGE);

    /* Another segment, attached where the first page was, is not a part of it. */
    int small = shmget(IPC_PRIVATE, PAGE, IPC_CREAT | 0600);
    b = attach(id);
    CHECK(!munmap(b, PAGE) && shmat(small, b, 0) == b, "shmat in a hole: errno %d", errno);
    CHECK(!shmdt(b) && attached(small) == 0 && attached(id) == 2, "shmdt of another segment: nattch %ld", attached(id));
    CHECK(!shmdt(b) && attached(id) == 1, "shmdt of the rest: nattch %ld", attached(id));
    removed(small, __LINE__);

    /* mremap(2) that shrinks. */
    b = attach(id);
    CHECK(mremap(b, LEN, 2 * PAGE, 0) == b && !memcmp(a, b, 2 * PAGE), "mremap: errno %d", errno);
    CHECK(attached(id) == 2 && !shmdt(b) && !wrong(a, 1), "contents after mremap");

    /* A new mapping in its place. */
    b = attach(id);
    CHECK(mmap(b, LEN, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == b
          && b[0] == 0 && attached(id) == 1, "MAP_FIXED over an attachment: nattch %ld", attached(id));
    fill(b, 77);
    CHECK(!wrong(a, 1), "contents after MAP_FIXED over the other attachment");
    munmap(b, LEN);

    /* Pages given up come back with the same contents. */
    CHECK(!madvise(a, LEN, MADV_DONTNEED) && !wrong(a, 1), "contents after MADV_DONTNEED");
    int p[2];
    b = attach(id);
    CHECK(!pipe(p) && !madvise(a + PAGE, PAGE, MADV_DONTNEED) && write(p[1], "z", 1) == 1
          && read(p[0], a + PAGE + 1, 1) == 1, "read into a page given up: errno %d", errno);
    CHECK(b[PAGE + 1] == 'z' && b[PAGE] == a[PAGE] && !shmdt(b), "what read(2) stored is not shared");
    close(p[0]); close(p[1]);
    CHECK(!mprotect(a + PAGE, PAGE, PROT_READ) && !mprotect(a + PAGE, PAGE, PROT_READ | PROT_WRITE)
          && !wrong(a, 1), "contents after mprotect");
    b = attach(id);
    a[PAGE + 1] = 'y';
    CHECK(b[PAGE + 1] == 'y' && !shmdt(b), "a store after mprotect is not shared");

    /* An address in use, and one that was asked for by name. */
    CHECK(shmat(id, a + PAGE, 0) == NONE && errno == EINVAL, "shmat over a mapping");
    char *at = mmap(NULL, LEN, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(shmat(id, at, 0) == NONE && errno == EINVAL, "shmat over a private mapping");
    CHECK(shmat(id, at, SHM_REMAP) == at && !wrong(at, 1), "shmat(SHM_REMAP)");
    CHECK(!shmdt(at) && shmat(id, at, 0) == at && !shmdt(at), "shmat at a free address");

    /* Removed while attached: usable until the last attachment ends. */
    removed(id, __LINE__);
    CHECK(!wrong(a, 1), "contents after IPC_RMID");
    munmap(a, 3 * PAGE);
    CHECK(attached(id) == 1, "nattch %ld with a part left", attached(id));
    munmap(a + 3 * PAGE, LEN - 3 * PAGE);
    gone(id, __LINE__);
}

/* fork(2) attaches the child too; exit and exec detach. */
static void processes(void) {
    static const char *const what[] = { "munmap", "shmdt", "exit", "exec", "SIGKILL" };
    for (int how = 0; how < 5; how++) {
        int id = create(), go[2], done[2];
        char *a = attach(id), c = 0;
        fill(a, how);
        if (pipe2(go, O_CLOEXEC) || pipe2(done, O_CLOEXEC)) { CHECK(0, "pipe2"); return; }
        pid_t pid = fork();
        if (pid == 0) {
            a[1] = 'c';
            if (how == 0 && munmap(a, LEN)) _exit(1);
            if (how == 1 && shmdt(a)) _exit(1);
            if (write(done[1], "d", 1) != 1 || read(go[0], &c, 1) != 1) _exit(2);
            if (how == 3) execl(SELF, SELF, "exec", (char *)0);
            if (how == 4) for (;;) pause();
            _exit(0);
        }
        CHECK(pid > 0 && read(done[0], &c, 1) == 1, "the child did not start");
        CHECK(a[1] == 'c', "%s: the child's store is not shared", what[how]);
        CHECK(attached(id) == (how < 2 ? 1 : 2), "%s: nattch %ld", what[how], attached(id));
        CHECK(!wrong(a, how), "%s: contents with a child", what[how]);
        if (how == 4) kill(pid, 9);
        CHECK(write(go[1], "g", 1) == 1 && reap(pid) == (how == 4 ? 9 : 0), "%s: child status", what[how]);
        CHECK(attached(id) == 1 && !wrong(a, how), "%s: nattch %ld after the child", what[how], attached(id));
        removed(id, __LINE__);
        CHECK(!shmdt(a), "shmdt: errno %d", errno);
        gone(id, __LINE__);
        close(go[0]); close(go[1]); close(done[0]); close(done[1]);
    }
    /* The child is the last one attached. */
    int id = create();
    char *a = attach(id);
    fill(a, 9);
    pid_t pid = fork();
    if (pid == 0) {
        while (attached(id) != 1) usleep(1000);
        removed(id, __LINE__);
        _exit(wrong(a, 9) != 0 || attached(id) != 1);
    }
    CHECK(!munmap(a, LEN) && reap(pid) == 0, "the child as the last one attached");
    gone(id, __LINE__);
}

/* Two threads attach and detach their own segments at the same time. */
static pthread_barrier_t both;
static void *attacher(void *arg) {
    int seed = (int)(long)arg, id = create();
    pthread_barrier_wait(&both);
    for (int i = 0; i < 400; i++) {
        char *p = attach(id);
        fill(p, seed + i);
        for (unsigned long k = 0; k < LEN; k += 512)
            if (p[k] != (char)(seed + i + k / 512)) { CHECK(0, "round %d: %p is shared by two threads", i, p); break; }
        if (i % 2 ? munmap(p, LEN) : shmdt(p)) CHECK(0, "round %d: detach errno %d", i, errno);
    }
    CHECK(attached(id) == 0, "nattch %ld after all rounds", attached(id));
    removed(id, __LINE__);
    gone(id, __LINE__);
    return NULL;
}

static void threads(void) {
    pthread_t t[2];
    pthread_barrier_init(&both, NULL, 2);
    for (long i = 0; i < 2; i++) CHECK(!pthread_create(&t[i], NULL, attacher, (void *)(i * 100)), "pthread_create");
    for (int i = 0; i < 2; i++) pthread_join(t[i], NULL);
}

/* Two threads give up the same pages at the same time, by munmap() or madvise().
 * The segment and a second attachment have them still.  The other thread spins,
 * so that both start together; this part needs two CPUs. */
#define MANY 64UL
static char *volatile both_page;
static volatile int turn, taken;
static void give_up(char *p, int n) {
    if (n % 2 ? munmap(p, MANY * PAGE) : madvise(p, MANY * PAGE, MADV_DONTNEED)) CHECK(0, "errno %d", errno);
}
static void *partner(void *arg) {
    for (int n = 1; ; n++) {
        while (turn != n) ;
        if (!both_page) return arg;
        give_up(both_page, n);
        taken = n;
    }
}
static void together(void) {
    int id = shmget(IPC_PRIVATE, MANY * PAGE, IPC_CREAT | 0600), n = 1;
    char *kept = attach(id);
    for (unsigned long i = 0; i < MANY; i++) kept[i * PAGE] = (char)(i + 1);
    pthread_t t;
    if (pthread_create(&t, NULL, partner, NULL)) { CHECK(0, "pthread_create"); return; }
    for (int lost = 0; n <= 80 && !lost; n++) {
        char *p = attach(id);
        both_page = p;
        turn = n;
        give_up(p, n);
        while (taken != n) ;
        /* A frame that was freed goes to whoever asks for memory next. */
        char *m = mmap(NULL, 1024 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        for (unsigned long i = 0; m != MAP_FAILED && i < 1024; i++) m[i * PAGE] = (char)0xEE;
        for (unsigned long i = 0; i < MANY; i++) lost += kept[i * PAGE] != (char)(i + 1);
        CHECK(!lost, "round %d (%s): %d pages lost", n, n % 2 ? "munmap" : "madvise", lost);
        munmap(m, 1024 * PAGE);
        if (n % 2 == 0) munmap(p, MANY * PAGE);
    }
    both_page = NULL;
    turn = n;
    pthread_join(t, NULL);
    CHECK(attached(id) == 1 && !shmdt(kept), "nattch %ld after all rounds", attached(id));
    removed(id, __LINE__);
}

int main(int argc, char **argv) {
    static const struct { const char *name; void (*run)(void); } part[] = {
        { "endings", endings }, { "processes", processes }, { "threads", threads },
        { "together", together },
    };
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "exec")) return 0;
    for (int i = 0; i < 4; i++) {
        if (argc > 1 && strcmp(argv[1], part[i].name)) continue;
        int before = bad;
        part[i].run();
        printf("[SHM] %s %s\n", bad == before ? "PASS" : "FAIL", part[i].name);
    }
    printf("[SHM] done failures=%d\n", bad);
    return bad > 99 ? 99 : bad;
}
