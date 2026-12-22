#!/usr/bin/env python3
"""
Host-side tests for what guest programs are made of: scripts/check-isa.py (is a
file x86-64 baseline?), scripts/guest-libc.sh (the pinned C libraries) and the
part of scripts/create-data-disk.sh that stops when either refuses, and
scripts/install-glibc.sh.  Standard library, bash, binutils and (one test) gcc; no
network, no image is written.

    python3 -m unittest discover -s scripts/tests -v
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[2]
CHECK = REPO / "scripts" / "check-isa.py"
BASELINE = "main: endbr64\n addl %eax,%ebx\n paddd %xmm0,%xmm1\n jz main\n rep bsf %eax,%ecx\n ret\n"
NEWER = {"BMI1": "andn %eax,%ebx,%ecx", "BMI2": "shlx %eax,%ebx,%ecx",
         "AVX": "vaddps %ymm0,%ymm1,%ymm2", "LZCNT": "lzcnt %eax,%ebx",
         "MOVBE": "movbe (%rdi),%eax", "SSE4.1": "pextrw $1,%xmm0,(%rdi)"}
# "x86 ISA needed" property (x86-64 psABI) with the given level bits.
NOTE = ('.section .note.gnu.property,"a",@note\n .p2align 3\n .long 4, 16, 5\n .asciz "GNU"\n'
        " .long 0xc0008002, 4, %d, 0\n")
needs_as = unittest.skipUnless(shutil.which("as") and shutil.which("objdump"),
                               "NOT TESTED: binutils (as, objdump) is not installed")


class Tree(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="guest-libc-test-"))
        self.addCleanup(shutil.rmtree, self.root)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("ASTRYXOS_")}
        self.env["HOME"] = str(self.root)

    def asm(self, text, name="t.o"):
        out = self.root / name
        out.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["as", "-o", str(out), "-"], input=text + "\n", text=True, check=True)
        return out

    def script(self, path, text):
        path = self.root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o755)
        return path


class IsaTest(Tree):
    def check(self, *args, rc=0, env=None):
        r = subprocess.run([sys.executable, str(CHECK), *map(str, args)],
                           capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, rc, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        out = json.loads(r.stdout)
        self.assertEqual(out["ok"], rc == 0)
        return out["files"][0]

    @needs_as
    def test_baseline_passes_and_says_that_nothing_is_declared(self):
        f = self.check(self.asm(BASELINE))
        self.assertEqual((f["verdict"], f["method"], f["declared"]), ("ok", "scan", None))
        self.assertIn("no x86 ISA note", f["detail"])
        self.assertIn("tzcnt", f["ambiguous"][0]["insn"])       # how `rep bsf` disassembles
        f = self.check(self.asm(BASELINE + NOTE % 1))
        self.assertEqual((f["method"], f["declared"]), ("scan", ["x86-64-baseline"]))

    @needs_as
    def test_each_newer_instruction_is_refused_by_name(self):
        for ext, insn in NEWER.items():
            f = self.check(self.asm(BASELINE + insn), rc=3)
            self.assertEqual([e["insn"].split()[0] for e in f["evidence"]], [insn.split()[0]], ext)
        f = self.check(self.asm(BASELINE + "\n".join(NEWER.values()) + "\n" + NOTE % 1), rc=3)
        self.assertEqual({e["insn"].split()[0] for e in f["evidence"]},
                         {i.split()[0] for i in NEWER.values()})
        self.assertIn("andn %eax,%ebx,%ecx at 0x", f["detail"])
        self.assertIn(" in main", f["detail"])
        # Bytes that are no instruction at all are not waved through.
        self.assertEqual(self.check(self.asm(BASELINE + ".byte 6"), rc=3)["verdict"], "refused")

    @unittest.skipUnless(shutil.which("gcc") and shutil.which("objdump"),
                         "NOT TESTED: gcc or objdump is not installed")
    def test_a_relaxed_indirect_call_is_baseline(self):
        # The linker turns `call *f@GOTPCREL(%rip)` into `addr32 call f`.  The
        # target's address has a hexadecimal letter for at least one padding.
        seen = 0
        for pad in range(32, 257, 32):
            out = self.root / "relaxed"
            subprocess.run(["gcc", "-nostdlib", "-static", "-no-pie", "-x", "assembler", "-",
                            "-o", str(out)], check=True, text=True,
                           input=".globl _start, f\n_start: call *f@GOTPCREL(%rip)\n ret\n"
                                 f".skip {pad}, 0x90\n f: ret\n")
            text = subprocess.run(["objdump", "-d", "--no-show-raw-insn", str(out)],
                                  capture_output=True, text=True).stdout
            target = re.search(r"addr32 call ([0-9a-f]+)", text)
            self.assertTrue(target, text)
            seen += not target[1].isdigit()
            self.check(out)
        self.assertGreater(seen, 0)

    @needs_as
    def test_a_declared_higher_level_is_refused(self):
        obj = self.asm(BASELINE + NOTE % 5)
        for args in ((), ("--runtime",)):
            f = self.check(*args, obj, rc=3)
            self.assertEqual((f["verdict"], f["method"]), ("refused", "note"))
            self.assertIn("x86-64-v3", f["detail"])

    @needs_as
    def test_runtime_files(self):
        # libc.so.6: declares the baseline and holds AVX variants.
        obj = self.asm(BASELINE + NEWER["AVX"] + "\n" + NOTE % 1, "libc.o")
        f = self.check("--runtime", obj)
        self.assertEqual((f["verdict"], f["method"]), ("ok", "note"))
        self.assertIn("not scanned", f["detail"])
        self.check(obj, rc=3)
        # ld.so: no note, saves vector registers after a CPUID test.
        text = BASELINE + "xsave (%rsp)\nvmovdqa %ymm0,(%rsp)\n"
        f = self.check("--runtime", self.asm(text))
        self.assertEqual({t["insn"].split()[0] for t in f["tolerated"]}, {"xsave", "vmovdqa"})
        self.assertIn("nothing is declared", f["detail"])
        r = subprocess.run([sys.executable, str(CHECK), "--runtime", str(obj),
                            str(self.asm(text, "ld.o")), str(self.asm(BASELINE, "plain.o"))],
                           capture_output=True, text=True)
        self.assertIn("2 scanned (1 with instructions that such files select at run time); "
                      "1 accepted on their own declaration, not scanned", r.stderr)
        self.assertIn("not scanned", json.loads(r.stdout)["summary"])
        for ext in ("BMI1", "BMI2", "AVX", "LZCNT", "MOVBE"):
            self.check("--runtime", self.asm(text + NEWER[ext]), rc=3)

    @needs_as
    def test_what_cannot_be_checked_is_an_error(self):
        elf = self.asm(BASELINE + NOTE % 1).read_bytes()
        bad = self.root / "bad"
        for data, want in ((b"#!/bin/sh\n", "not an ELF file"), (b"", "not an ELF file"),
                           (elf[:40], "truncated"), (elf[:200], "truncated"),
                           (elf[:-1], "truncated"),
                           (elf[:40] + b"\xff" * 8 + elf[48:], "truncated"),   # e_shoff
                           (elf[:4] + b"\x01" + elf[5:], "not an ELF64 file for x86-64")):
            bad.write_bytes(data)
            f = self.check(bad, rc=3)
            self.assertEqual(f["verdict"], "error")
            self.assertIn(want, f["detail"])
        self.assertIn("No such file", self.check(self.root / "none", rc=3)["detail"])
        self.assertIn("no code", self.check(self.asm(".data\n.long 1\n"), rc=3)["detail"])
        f = self.check(self.asm(BASELINE), rc=3, env={**os.environ, "PATH": "/nonexistent"})
        self.assertIn("cannot run objdump", f["detail"])

    @needs_as
    def test_committed_test_programs_are_baseline(self):
        for name in ("mmap_test", "dynamic_hello", "dynamic_hello_pie", "clone_thread_test",
                     "socket_test", "alias_test", "vdso_probe"):
            self.check(REPO / "userspace" / name)


class GuestLibcTest(Tree):
    """scripts/guest-libc.sh with stand-ins for the helper, the musl build and
    the compilers.  All of them log to `log`."""

    def setUp(self):
        super().setUp()
        self.guest = self.script("scripts/guest-libc.sh",
                                 (REPO / "scripts/guest-libc.sh").read_text())
        self.locked, self.log = self.root / "locked", self.root / "log"
        self.locked.write_text("source v1")
        self.script("scripts/upstream-fetch.py",
                    "import os, sys\nprint(os.environ['LOCKED'])\n"
                    "sys.exit(int(os.environ.get('FETCH_RC', 0)))\n")
        self.script("scripts/build-musl.sh",
                    'echo "build $*" >> "$LOG"\n[ ! "$BUILD_FAILS" ] || exit 1\n'
                    'd="${*: -1}"; mkdir -p "$d/lib"; echo lib > "$d/lib/libc.a"\n')
        # Stands in for unpacking: what the packages hold is not looked at.
        self.script("bin/dpkg-deb", 'mkdir -p "$3/usr/lib"; echo x > "$3/usr/lib/f"\n')
        for cc in ("gcc", "musl-gcc", "x86_64-linux-musl-gcc"):
            self.script(f"bin/{cc}", f"""#!/bin/bash
case "$1" in --version) echo "${{CC_VERSION:-gcc 1}}"; exit ;; -print-file-name=*) echo /cc/include; exit ;; esac
echo "{cc} $*" >> "$LOG"
while [ "$1" != -o ]; do shift; done; echo prog > "$2"
""")
        self.env.update(PATH=f"{self.root}/bin:{self.env['PATH']}", LOG=str(self.log),
                        LOCKED=str(self.locked), BUILD_FAILS="")

    def cc(self, rc=0, libc="musl", **env):
        self.log.write_text("")
        out = self.root / "prog"
        out.unlink(missing_ok=True)
        r = subprocess.run(["bash", str(self.guest), "cc", libc, str(out), "prog.c", "-pthread"],
                           capture_output=True, text=True, env={**self.env, **env})
        self.assertEqual(r.returncode, rc, r.stderr)
        self.assertEqual(out.exists(), rc == 0)
        lines = self.log.read_text().splitlines()
        self.builds = [ln for ln in lines if ln.startswith("build ")]
        self.compiled = [ln for ln in lines if not ln.startswith("build ")]
        return r.stderr

    def test_only_the_pinned_library_is_linked(self):
        self.cc()
        line, = self.compiled
        self.assertTrue(line.startswith("gcc "))
        lib = f"{self.root}/.cache/astryxos-guest-libc/musl-"
        for want in ("-march=x86-64 ", "-mtune=generic", "-pthread", "-static", "-nostdlib",
                     "-nostdinc", lib):
            self.assertIn(want, line)
        inputs = [w for w in line.split() if w.endswith((".o", ".a")) or w.startswith("-l")]
        self.assertEqual([w.rsplit("/", 1)[1] for w in inputs if w.startswith(lib)],
                         ["crt1.o", "crti.o", "libc.a", "crtn.o"])
        self.assertEqual(len(inputs), 4)

    def test_glibc_programs_link_the_pinned_packages_only(self):
        self.cc(libc="glibc")
        line, = self.compiled
        self.assertTrue(line.startswith("gcc "))
        tree, = (self.root / ".cache/astryxos-guest-libc").glob("glibc-*[0-9a-f]")
        lib, rt = f"{tree}/usr/lib/x86_64-linux-gnu", f"{tree}/usr/lib/gcc/x86_64-linux-gnu/13"
        words = line.split()
        for want in ("-march=x86-64", "-mtune=generic", "-pthread", "-nostdlib", "-nostdinc",
                     f"--sysroot={tree}"):
            self.assertIn(want, words)
        self.assertEqual([w for w in words if w.endswith((".o", ".a")) or w[:2] in ("-l", "-L")],
                         [f"{lib}/Scrt1.o", f"{lib}/crti.o", f"{rt}/crtbeginS.o", f"-L{lib}", "-lc",
                          f"{rt}/libgcc.a", f"{rt}/crtendS.o", f"{lib}/crtn.o"])

    def test_the_run_time_files_have_no_escape(self):
        for env in ({}, {"ASTRYXOS_GUEST_ALLOW_HOST_LIBC": "1"}):
            r = subprocess.run(["bash", str(self.guest), "sysroot", "glibc"], capture_output=True,
                               text=True, env={**self.env, "FETCH_RC": "4", **env})
            self.assertEqual(r.returncode, 3)
            self.assertIn("REFUSED: guest-glibc", r.stderr)
            self.assertIn("always the pinned ones", r.stderr)
            self.assertNotIn("ASTRYXOS_GUEST_ALLOW_HOST_LIBC", r.stderr)

    def test_a_changed_tree_is_made_again(self):
        def sysroot():
            r = subprocess.run(["bash", str(self.guest), "sysroot", "glibc"], check=True,
                               capture_output=True, text=True, env=self.env)
            return Path(r.stdout.strip()), "(verified)" in r.stderr
        tree, _ = sysroot()
        self.assertEqual(sysroot(), (tree, True))
        def retarget():
            (tree / "lib").unlink()
            (tree / "lib").symlink_to("/usr/lib")
        for change in (retarget, (tree / "lib64").unlink, lambda: (tree / "new").write_text(""),
                       (tree / "usr/lib/f").unlink, lambda: (tree / "usr/lib/f").write_text("y")):
            change()
            self.assertEqual(sysroot(), (tree, False))
            self.assertEqual(sysroot(), (tree, True))

    def test_refuses_without_the_pinned_library(self):
        for env in ({"FETCH_RC": "3"}, {"FETCH_RC": "4"}, {"BUILD_FAILS": "1"}):
            err = self.cc(rc=3, **env)
            self.assertEqual(self.compiled, [])
            self.assertIn("REFUSED:", err)
            self.assertIn("ASTRYXOS_GUEST_ALLOW_HOST_LIBC=1", err)
            self.assertNotIn("WARNING", err)

    def test_the_escape_uses_the_host_library_and_says_so(self):
        err = self.cc(FETCH_RC="4", ASTRYXOS_GUEST_ALLOW_HOST_LIBC="1")
        self.assertIn("WARNING: HOST C LIBRARY: prog is linked by", err)
        line, = self.compiled
        self.assertTrue(line.startswith("x86_64-linux-musl-gcc "))
        self.assertIn("-march=x86-64 ", line)
        self.cc(rc=3, FETCH_RC="4", ASTRYXOS_GUEST_ALLOW_HOST_LIBC="0")

    def test_the_library_is_built_once_per_source_flags_and_compiler(self):
        self.cc()
        self.assertEqual(len(self.builds), 1)
        self.assertIn("--cflags -O2 -fno-stack-protector -march=x86-64 -mtune=generic", self.builds[0])
        self.assertIn("(verified)", self.cc())
        self.assertEqual(self.builds, [])
        def rebuilt(**env):
            self.cc(**env)
            self.assertEqual(len(self.builds), 1)
            self.cc(**env)
            self.assertEqual(self.builds, [])
        self.locked.write_text("source v2")             # the lock was bumped
        rebuilt()
        self.guest.write_text(self.guest.read_text().replace('MUSL_CFLAGS="-O2', 'MUSL_CFLAGS="-Os'))
        rebuilt()
        rebuilt(CC_VERSION="gcc 2")
        lib = next((self.root / ".cache/astryxos-guest-libc").glob("musl-*/lib/libc.a"))
        for f in lib.parent.parent.parent.glob("musl-*/lib/libc.a"):
            f.write_text("altered")
        self.assertIn("does not match its manifest", self.cc())
        self.assertEqual(len(self.builds), 1)


@unittest.skipUnless(shutil.which("gcc") and shutil.which("readelf"),
                     "NOT TESTED: gcc or readelf is not installed")
class InstallGlibcTest(Tree):
    """scripts/install-glibc.sh with small stand-ins for the pinned libraries."""

    SONAMES = ("ld-linux-x86-64.so.2", "libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2",
               "librt.so.1", "libresolv.so.2", "libstdc++.so.6", "libgcc_s.so.1")

    def setUp(self):
        super().setUp()
        self.install = self.script("scripts/install-glibc.sh",
                                   (REPO / "scripts/install-glibc.sh").read_text())
        self.script("scripts/guest-libc.sh",
                    '[ "$*" = "sysroot glibc" ] || exit 2\necho "$(dirname "$0")/../pinned"\n')
        self.src = self.root / "pinned/usr/lib/x86_64-linux-gnu"
        self.src.mkdir(parents=True)
        for soname in self.SONAMES:
            self.lib(self.src / soname, versions=("GLIBC_2.38", "GLIBC_2.39")
                     if soname == "libc.so.6" else ())
        (self.src / "libstdc++.so.6").rename(self.src / "libstdc++.so.6.0.33")
        (self.src / "libstdc++.so.6").symlink_to("libstdc++.so.6.0.33")
        self.dirs = [self.root / "build/disk" / d for d in ("lib64", "lib/x86_64-linux-gnu")]

    def lib(self, out, versions=(), needs=()):
        """A library that defines f1, f2.. in VERSIONS, or calls NEEDS from libc.so.6."""
        text = "".join(f".globl f{i}\n.type f{i},@function\nf{i}: ret\n"
                       for i, _ in enumerate(versions))
        text += "".join(f".globl g{i}\ng{i}: call f{i}@PLT\n" for i, _ in enumerate(needs))
        args = [f"-Wl,-soname,{out.name}"]
        if needs:       # link against a libc.so.6 that has the versions
            libc = self.root / "newer/libc.so.6"
            libc.parent.mkdir(exist_ok=True)
            self.lib(libc, versions=needs)
            args.append(str(libc))
        if versions:
            script = self.root / "versions"
            script.write_text("".join(f"{v} {{ global: f{i}; }};\n"
                                      for i, v in enumerate(versions)))
            args.append(f"-Wl,--version-script={script}")
        src = self.root / "lib.s"
        src.write_text(text + f'.section .comment\n.asciz "{out.name} {out.parent.name}"\n')
        subprocess.run(["gcc", "-shared", "-nostdlib", "-o", str(out), str(src), *args], check=True)

    def run_it(self, *args, rc=0, **env):
        r = subprocess.run(["bash", str(self.install), *args], capture_output=True, text=True,
                           env={**self.env, **env})
        self.assertEqual(r.returncode, rc, r.stdout + r.stderr)
        self.assertEqual("REFUSED:" in r.stderr, rc == 3)
        return r.stdout + r.stderr

    def test_the_staged_files_are_the_pinned_ones(self):
        for d in self.dirs:         # what an older build left
            d.mkdir(parents=True)
            (d / "libstdc++.so.6.0.35").write_text("host")
            (d / "libstdc++.so.6").symlink_to("libstdc++.so.6.0.35")
            (d / "libc.so.6").write_text("host")
        self.run_it()
        for d in self.dirs:
            for soname in self.SONAMES:
                self.assertEqual((d / soname).read_bytes(), (self.src / soname).read_bytes())
            self.assertFalse((d / "libstdc++.so.6.0.35").exists())
            self.assertEqual(os.readlink(d / "libstdc++.so.6"), "libstdc++.so.6.0.33")
        self.assertIn("are the pinned ones", self.run_it("--check"))

    def test_a_replaced_or_missing_file_is_refused(self):
        for d in self.dirs:
            self.run_it()
            (d / "libgcc_s.so.1").write_bytes(b"another build")
            self.assertIn(f"{d}/libgcc_s.so.1 is missing or is not", self.run_it("--check", rc=3))
            (d / "libgcc_s.so.1").unlink()
            self.assertIn(f"{d}/libgcc_s.so.1 is missing or is not", self.run_it("--check", rc=3))

    def test_a_library_that_would_not_load_is_refused(self):
        self.run_it()
        for d in self.dirs:
            self.lib(d / "libok.so.1", needs=("GLIBC_2.38",))
            self.run_it("--check")
            for version in ("GLIBC_2.43", "GLIBC_ABI_NEW"):
                self.lib(d / "libnew.so.1", needs=("GLIBC_2.38", version))
                self.assertIn(f"{d}/libnew.so.1 needs {version} of libc.so.6\n",
                              self.run_it("--check", rc=3))
                self.assertIn(f"needs {version}",
                              self.run_it("--check", ASTRYXOS_GUEST_ALLOW_NEWER_HOST_LIBS="1"))
            (d / "libnew.so.1").unlink()

    def test_versions_that_cannot_be_read_are_refused(self):
        self.run_it()
        self.script("bin/readelf", "exit 127\n")
        self.assertIn("cannot read", self.run_it("--check", rc=3,
                                                 PATH=f"{self.root}/bin:{self.env['PATH']}"))


@needs_as
class DataDiskTest(Tree):
    """create-data-disk.sh must not build an image from what is refused."""

    # The programs, from the script itself.  One that this pattern misses is still
    # staged by the script, and test_every_staged_program_is_checked then fails.
    MUSL, GLIBC = (re.findall(rf"^ *build_test_prog {libc} (\w+)",
                              (REPO / "scripts/create-data-disk.sh").read_text(), re.M)
                   for libc in ("musl", "glibc"))
    # create-data-disk.sh's status for content it refuses; 3 is for protecting an image.
    REFUSED = 5

    def setUp(self):
        super().setUp()
        for name in ("create-data-disk.sh", "check-isa.py"):
            self.script(f"scripts/{name}", (REPO / "scripts" / name).read_text())
        # Stands in for the image writer: reaching it is the "accepted" outcome.
        self.script("bin/mke2fs", '#!/bin/sh\n[ "$1" = -V ] || touch "$REACHED"\n')
        self.reached = self.root / "reached"
        self.env.update(PATH=f"{self.root}/bin:{self.env['PATH']}", REACHED=str(self.reached))
        # Every source in the repository, so that a step for a program that is not
        # in MUSL or GLIBC runs here too; and compilers that work and are not to be used.
        for src in (REPO / "userspace").glob("*.c"):
            self.script(f"userspace/{src.name}", "")
        for cc in ("cc", "gcc", "clang", "musl-gcc", "x86_64-linux-musl-gcc"):
            self.script(f"bin/{cc}", f"""#!/bin/bash
echo "HOST COMPILER {cc} $*" >> "$LOG"
while [ $# -gt 1 ] && [ "$1" != -o ]; do shift; done; [ $# = 1 ] || cp "$GOOD" "$2"
""")
        self.script("scripts/install-glibc.sh", 'echo "install-glibc $*" >> "$LOG"\n')
        self.log = self.root / "log"
        self.env["LOG"] = str(self.log)
        self.good, self.bad = self.asm(BASELINE, "good"), self.asm(BASELINE + NEWER["BMI1"], "bad")
        self.env["GOOD"] = str(self.good)
        self.compiler(f'cp {self.good} "$3"')
        for lib in InstallGlibcTest.SONAMES:
            for d in ("lib64", "lib/x86_64-linux-gnu"):
                shutil.copy(self.good, self.script(f"build/disk/{d}/{lib}", ""))

    def build(self, rc, *wants, variant="glibc"):
        self.reached.unlink(missing_ok=True)
        self.log.write_text("")
        r = subprocess.run(["bash", str(self.root / "scripts/create-data-disk.sh"), "--force", "1"],
                           capture_output=True, text=True,
                           env={**self.env, "ASTRYXOS_FIREFOX_VARIANT": variant})
        self.assertEqual(r.returncode, rc, r.stdout + r.stderr)
        self.assertEqual(self.reached.exists(), rc == 0)
        self.assertEqual((self.root / "build/data.img").exists(), rc == 0)
        for want in wants:
            self.assertIn(want, r.stdout + r.stderr)
        if rc == 0:
            (self.root / "build/data.img").unlink()

    def compiler(self, action):
        self.script("scripts/guest-libc.sh", 'echo "guest-libc $1 $2 ${3##*/}" >> "$LOG"\n'
                    + action + "\n")

    def test_every_program_is_made_from_the_pinned_libraries(self):
        musl = [f"guest-libc cc musl {p}" for p in self.MUSL]
        glibc = [f"guest-libc cc glibc {p}" for p in self.GLIBC]
        self.build(0, f"ISA check: test programs: {len(musl + glibc)} files accepted",
                   "ISA check: glibc C library: 18 files accepted", "18 scanned",
                   "no musl C library on this image")
        self.assertEqual(self.log.read_text().splitlines(), [
            "install-glibc ", *musl, *glibc, "install-glibc --check"])
        self.assertTrue((self.root / "build/disk/bin/glibc_hello").exists())
        # An image without a glibc does not need the glibc packages.
        self.build(0, f"ISA check: test programs: {len(musl)} files accepted", variant="musl")
        self.assertEqual(self.log.read_text().splitlines(), musl)
        self.assertFalse((self.root / "build/disk/bin/glibc_hello").exists())

    def test_every_staged_program_is_checked(self):
        for name in ("mmap_test", "vdso_probe"):        # committed as binaries
            shutil.copy(self.good, self.script(f"userspace/{name}", ""))
        for variant, compiled in (("glibc", self.MUSL + self.GLIBC), ("musl", self.MUSL)):
            self.build(0, variant=variant)
            staged = {p.name for p in (self.root / "build/disk/bin").iterdir()}
            self.assertEqual(staged, {*compiled, "mmap_test", "vdso_probe"})
            report = json.loads((self.root / "build/isa-programs.json").read_text())
            self.assertEqual({Path(f["path"]).name for f in report["files"]}, staged)

    def test_a_missing_source_stops_the_image(self):
        self.build(0)       # leaves build/wait_test, which must not be used
        (self.root / "userspace/wait_test.c").unlink()
        self.build(1, "FATAL:", "wait_test.c is missing")

    def test_a_refused_program_stops_the_image(self):
        self.compiler(f'cp {self.bad} "$3"')
        self.build(self.REFUSED, "REFUSED:", "bin/hello: contains instructions outside the baseline: andn")

    def test_a_refused_committed_binary_stops_the_image(self):
        shutil.copy(self.bad, self.script("userspace/mmap_test", ""))
        self.build(self.REFUSED, "REFUSED:", "bin/mmap_test: contains", "andn", variant="musl")

    def test_a_refused_runtime_file_stops_the_image(self):
        for name in ("lib64/ld-linux-x86-64.so.2", "lib/x86_64-linux-gnu/libc.so.6"):
            lib = self.root / "build/disk" / name
            shutil.copy(self.bad, lib)
            self.build(self.REFUSED, "REFUSED:", f"{name}: contains", "andn")
            lib.unlink()
            self.build(self.REFUSED, "REFUSED:", f"{name}: No such file")
            shutil.copy(self.good, lib)
        self.build(0)
        # musl has no code that it selects at run time, so nothing is tolerated.
        text = self.asm(BASELINE + "vmovdqa %ymm0,(%rsp)", "avx")
        for name, variant in (("lib/ld-musl-x86_64.so.1", "glibc"), ("usr/lib/libc.so", "glibc"),
                              ("lib/ld-musl-x86_64.so.1", "musl"), ("lib/libc.so", "musl")):
            lib = self.script(f"build/disk/{name}", "")
            shutil.copy(text, lib)
            self.build(self.REFUSED, "REFUSED:", f"{name}: contains", "vmovdqa", variant=variant)
            shutil.copy(self.good, lib)
            self.build(0, "ISA check: musl C library: 1 files accepted", variant=variant)
            lib.unlink()

    def test_browser_libraries_from_this_machine(self):
        # Compiled here: refused.
        for d in ("build/firefox-stubs", "build/disk/lib64"):
            shutil.copy(self.bad, self.script(f"{d}/libstub.so.1", ""))
        self.build(self.REFUSED, "REFUSED:", "lib64/libstub.so.1: contains")
        # Replaced by a real library: not a stub any more.
        shutil.copy(self.good, self.root / "build/disk/lib64/libstub.so.1")
        self.build(0, "no browser stub libraries")
        # Copied from this machine's packages: named, and the image is built.
        self.script("scripts/install-fonts-real.sh",
                    f'cp {self.bad} "$ASTRYXOS_BUILD_DIR/disk/lib64/libz.so.1.3"\n'
                    'echo libz.so.1.3 >> "$ASTRYXOS_BUILD_DIR/host-libs.txt"\n')
        self.build(0, "copied from this machine's packages, not pinned: libz.so.1.3\n",
                   "above the baseline:", "lib64/libz.so.1.3: contains", "WARNING: the files named above")

    def test_an_unusable_c_library_stops_the_image(self):
        self.compiler("exit 3")
        self.build(self.REFUSED, "REFUSED: compiling hello.c (musl)")
        self.compiler("exit 1")
        self.build(1, "FATAL: compiling hello.c (musl) failed")
        self.compiler(f'cp {self.good} "$3"')
        self.script("scripts/install-glibc.sh", '[ "$1" != --check ] || exit 3\n')
        self.build(self.REFUSED, "REFUSED: install-glibc.sh --check")
        self.script("scripts/install-glibc.sh", "exit 3\n")
        self.build(self.REFUSED, "REFUSED: install-glibc.sh:")
        (self.root / "scripts/install-glibc.sh").unlink()
        self.build(1, "FATAL: install-glibc.sh failed")

    def test_the_harness_reports_refused_content_as_a_failed_build(self):
        # Status 3 makes the harness say "refused for safety, not a build failure".
        self.compiler(f'cp {self.bad} "$3"')
        with mock.patch.dict(os.environ, self.env, clear=True):
            spec = importlib.util.spec_from_file_location("qh", REPO / "scripts/qemu-harness.py")
            harness = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(harness)
            r = harness._regen_data_img(self.root)
        self.assertEqual((r["ok"], r["refused"], r["rc"]), (False, False, self.REFUSED), r["tail"])
        self.assertIn("REFUSED: a file for the guest needs more", r["tail"][-400:])
        self.assertFalse(self.reached.exists())

    def test_later_steps_do_not_replace_the_pinned_files(self):
        # The oracle's library walk must leave to install-glibc.sh what that stages.
        text = (REPO / "scripts/install-oracle.sh").read_text()
        skip = re.search(r"^GLIBC_BASE_SKIP_RE='(.*)'$", text, re.M)[1]
        for soname in InstallGlibcTest.SONAMES:
            self.assertTrue(re.match(skip, soname), soname)
        self.assertFalse(re.match(skip, "libssl.so.3"))


if __name__ == "__main__":
    unittest.main()
