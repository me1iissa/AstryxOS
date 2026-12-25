/*
 * elf_image_test - execve(2) of malformed ELF images, and long argument lists.
 *
 * A bad image is refused with an errno, the caller goes on, and no memory is
 * kept for it.  The headers are checked one by one by a test in the kernel; the
 * cases here need execve(2) itself or an interpreter from the file system.
 *
 * Specifications: execve(2), POSIX.1-2017 exec, ELF gABI ch. 5.
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/wait.h>
#include <unistd.h>

#define IMAGE  "/tmp/elf_image"
#define INTERP "/elf_image_interp"          /* the loader looks below /disk */
#define CODE   {PT_LOAD, PF_R | PF_X, 0x1000, 0x400000, 0, 64, 64, 0x1000}

static int failures;

static void report(int ok, const char *name, long got, long want)
{
    if (!ok) failures++;
    if (ok) printf("[ELFIMG] PASS %s\n", name);
    else printf("[ELFIMG] FAIL %s: got %ld, want %ld\n", name, got, want);
    fflush(stdout);
}

/* mov edi, 77; mov eax, 60; syscall */
static const unsigned char exit77[] = {0xbf, 77, 0, 0, 0, 0xb8, 60, 0, 0, 0, 0x0f, 5};

static void write_elf(const char *path, int type, unsigned long entry, const Elf64_Phdr *ph, int n)
{
    static unsigned char f[0x3000];
    Elf64_Ehdr eh = { .e_ident = "\177ELF\2\1\1", .e_type = type, .e_machine = EM_X86_64,
        .e_version = 1, .e_entry = entry, .e_phoff = 64, .e_ehsize = 64, .e_phentsize = 56, .e_phnum = n };
    memset(f, 0, sizeof f);
    memcpy(f, &eh, sizeof eh);
    memcpy(f + 64, ph, n * sizeof *ph);
    memcpy(f + 0x1000, exit77, sizeof exit77);
    strcpy((char *)f + 0x2000, INTERP);
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0755);
    if (fd < 0 || write(fd, f, sizeof f) != sizeof f) report(0, path, errno, 0);
    if (fd >= 0) close(fd);
}

/* What the image did: its exit status, 1000 + errno if execve(2) failed,
 * minus the signal that ended it. */
static long run(void)
{
    pid_t pid = fork();
    if (pid == 0) {
        char *argv[] = { IMAGE, 0 }, *envp[] = { 0 };
        execve(IMAGE, argv, envp);
        _exit(100 + errno);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFSIGNALED(st)) return -WTERMSIG(st);
    return WEXITSTATUS(st) >= 100 ? 1000 + WEXITSTATUS(st) - 100 : WEXITSTATUS(st);
}

static void expect(const char *name, long want)
{
    long got = run();
    report(got == want, name, got, want);
}

static long free_pages(void)
{
    struct sysinfo si;
    sysinfo(&si);
    return si.freeram * (si.mem_unit ? si.mem_unit : 1) / 4096;
}

static void interpreter(void)
{
    const Elf64_Phdr image[] = { CODE, {PT_INTERP, PF_R, 0x2000, 0, 0, sizeof INTERP, sizeof INTERP, 1} };
    Elf64_Phdr ip[] = { {PT_LOAD, PF_R | PF_X, 0x1000, 0, 0, 64, 64, 0x1000},
                        {PT_LOAD, PF_R | PF_W, 0, 0, 0, 0, 0, 0x1000} };
    static const struct { const char *name; unsigned long va, size; } bad[] = {
        { "interpreter segment beyond the user half", 1ul << 47, 16 },
        { "interpreter segment size wraps", 0x10000, ~0ul },
        { "interpreter segment larger than the user half", 0x10000, 1ul << 47 },
    };
    write_elf(IMAGE, ET_EXEC, 0x400000, image, 2);
    write_elf("/disk" INTERP, ET_DYN, 0, ip, 1);
    expect("well-formed interpreter", 77);
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        ip[1].p_vaddr = bad[i].va;
        ip[1].p_memsz = bad[i].size;
        write_elf("/disk" INTERP, ET_DYN, 0, ip, 2);
        expect(bad[i].name, 1000 + EINVAL);
    }
    write_elf("/disk" INTERP, ET_DYN, 1ul << 47, ip, 1);
    expect("interpreter entry point beyond the user half", 1000 + EINVAL);
    unlink("/disk" INTERP);
}

/* The second segment is refused after the first, of 256 pages, was mapped.  A
 * load uses at least 4 more for the page tables. */
static void refused_image_memory(void)
{
    enum { ROUNDS = 20 };
    const Elf64_Phdr ph[] = { {PT_LOAD, PF_R | PF_X, 0x1000, 0x400000, 0, 64, 0x100000, 0x1000},
                              {PT_LOAD, PF_R | PF_W, 0, 1ul << 47, 0, 0, 16, 0x1000} };
    write_elf(IMAGE, ET_EXEC, 0x400000, ph, 2);
    expect("segment beyond the user half", 1000 + EINVAL);
    long before = free_pages();
    for (int i = 0; i < ROUNDS; i++) run();
    long lost = before - free_pages();
    report(labs(lost) < 40, "a refused image keeps no memory (pages lost)", lost, 0);
}

/* 128000 bytes, more than the stack is given at first. */
static void long_arguments(char *self)
{
    static char arg[4000], *argv[44], *envp[] = { 0 };
    memset(arg, 'a', sizeof arg - 1);
    argv[0] = self;
    argv[1] = "args";
    for (int i = 2; i < 34; i++) argv[i] = arg;
    pid_t pid = fork();
    if (pid == 0) {
        execve("/disk/bin/elf_image_test", argv, envp);
        _exit(100);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    report(st == 7 << 8, "128000 bytes of arguments arrive (wait status)", st, 7 << 8);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "args")) {
        for (int i = 2; i < argc; i++)
            if (strspn(argv[i], "a") != 3999 || argv[i][3999]) return 8;
        return argc == 34 ? 7 : 9;
    }
    const Elf64_Phdr code[] = { CODE };
    write_elf(IMAGE, ET_EXEC, 0x400000, code, 1);
    expect("well-formed image", 77);
    write_elf(IMAGE, ET_EXEC, 0x7ffffffff000, code, 1);
    expect("entry point at the end of the user half", 1000 + EINVAL);
    interpreter();
    refused_image_memory();
    long_arguments(argv[0]);
    unlink(IMAGE);
    printf("[ELFIMG] done failures=%d\n", failures);
    return failures;
}
