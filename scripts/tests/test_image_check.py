#!/usr/bin/env python3
"""
Host-side tests for scripts/image-check.py and the program-set manifests: small
ext2 images are built here with mke2fs from hand-made ELF files.  Standard library
and e2fsprogs; no network, nothing is mounted.

    python3 -m unittest discover -s scripts/tests -v
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CHECK = REPO / "scripts" / "image-check.py"
MANIFESTS = REPO / "scripts" / "image-manifests"
LD = "/lib/ld-musl-x86_64.so.1"
GLIBC = "/lib64/ld-linux-x86-64.so.2"


def elf(interp=None, needed=(), runpath=None, vaddr=0x1000, tag=29):
    """A 64-bit x86-64 ELF file that has a program header table and little else."""
    strings, at = b"\0", {}
    for s in [*needed, *([runpath] if runpath else [])]:
        at[s] = len(strings)
        strings += s.encode() + b"\0"
    tags = [(1, at[s]) for s in needed] + ([(tag, at[runpath])] if runpath else [])
    path = (interp or "").encode() + b"\0"
    body = 64 + 3 * 56
    dynamic = body + len(path) + len(strings)
    tags += [(5, vaddr + body + len(path)), (10, len(strings)),
             (0, 0), (1, 0xffff)]                       # the last is after the end
    dyn = b"".join(struct.pack("<QQ", *t) for t in tags)
    end = dynamic + len(dyn)

    def ph(kind, off, size):
        return struct.pack("<IIQQQQQQ", kind, 5, off, vaddr + off, vaddr + off, size, size, 1)
    return (b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, 3, 0, 0, 0)
        + ph(1, 0, end) + ph(2, dynamic, len(dyn)) + ph(3 if interp else 4, body, len(path))
        + path + strings + dyn)


@unittest.skipUnless(shutil.which("mke2fs"), "NOT TESTED: e2fsprogs is not installed")
class ImageCheckTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="image-check-test-"))
        self.addCleanup(shutil.rmtree, self.root)
        self.tree = self.root / "tree"
        self.put("lib/ld-musl-x86_64.so.1", elf())
        self.put("usr/lib/libb.so.2.0", elf())
        self.link("usr/lib/libb.so.2", "libb.so.2.0")
        self.put("usr/lib/liba.so.1", elf(needed=["libb.so.2"]))
        self.put("bin/prog", elf(LD, ["liba.so.1"]), 0o755)
        self.put("etc/shells", b"/bin/sh\n")
        self.good = ("# a comment\nfile /etc/shells\ndir /usr/lib   # and one here\n"
                     f"prog /bin/prog interp={LD} needs=liba.so.1\nlib /usr/lib/liba.so.1 interp={LD} needs=libb.so.2\n")

    def put(self, path, data, mode=0o644):
        p = self.tree / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        p.chmod(mode)

    def link(self, path, target):
        (self.tree / path).parent.mkdir(parents=True, exist_ok=True)
        (self.tree / path).symlink_to(target)

    def check(self, manifest, rc, *mkfs, tool=(str(CHECK),), kb=4096):
        image, listing = self.root / "t.img", self.root / "t.txt"
        listing.write_text(manifest)
        image.unlink(missing_ok=True)
        subprocess.run(["mke2fs", "-q", "-F", "-t", "ext2", *mkfs, "-d", str(self.tree), str(image),
                        str(kb)], check=True, capture_output=True)
        image.chmod(0o444)
        before = hashlib.sha256(image.read_bytes()).digest(), image.stat().st_mtime_ns
        r = subprocess.run([sys.executable, *tool, str(image), "--manifest", str(listing)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, rc, r.stdout + r.stderr)
        self.assertEqual((hashlib.sha256(image.read_bytes()).digest(), image.stat().st_mtime_ns),
                         before, "the image was written")
        out = json.loads(r.stdout)
        self.assertEqual(out["ok"], rc == 0)
        return out

    def problems(self, line):
        out = self.check(line + "\n", 1)
        self.assertEqual((out["missing"], out["wrong_type"]), ([], []))
        return [(p["problem"], p["name"], p["needed_by"]) for p in out["programs"]]

    def test_complete_image_passes_with_every_block_and_inode_size(self):
        for block, inode in (("1024", "128"), ("4096", "256")):
            self.assertEqual(self.check(self.good, 0, "-b", block, "-I", inode)["entries"], 4)

    def test_through_the_harness(self):
        harness = str(REPO / "scripts/qemu-harness.py"), "image-check"
        self.check(self.good, 0, tool=harness)
        self.assertEqual(self.check("file /nope\n", 1, tool=harness)["missing"], ["/nope"])

    def test_missing_paths_are_listed(self):
        self.link("usr/bin/dangling", "/bin/gone")
        out = self.check(self.good + "file /etc/gone\nprog /usr/bin/dangling\ndir /no/such\n"
                         "file /etc/shells/below\n", 1)
        self.assertEqual(out["missing"], ["/etc/gone", "/usr/bin/dangling", "/no/such",
                                          "/etc/shells/below"])

    def test_wrong_and_empty_types(self):
        self.put("etc/empty", b"")
        (self.tree / "var").mkdir()
        out = self.check("file /usr\ndir /etc/shells\nprog /usr\nfile /etc/empty\ndir /var\n", 1)
        self.assertEqual([(w["path"], w["want"], w["got"]) for w in out["wrong_type"]], [
            ("/usr", "file", "dir"), ("/etc/shells", "dir", "file"), ("/usr", "file", "dir"),
            ("/etc/empty", "file", "empty file"), ("/var", "dir", "empty dir")])

    def test_symbolic_links_stay_inside_the_image(self):
        self.link("bin/abs", "/usr/bin/../../bin/prog")
        self.link("usr/bin/rel", "../../bin/abs")
        self.link("usr/bin/long", "/" + "./" * 60 + "bin/prog")
        self.link("bin/loop", "loop")
        self.link("bin/host", "/etc/hostname")          # exists here, not in the image
        out = self.check("".join(f"prog {p} interp={LD} needs=liba.so.1\n" for p in (
            "/usr/bin/rel", "/usr/bin/long")) + "file /bin/loop\nfile /bin/host\n", 1)
        self.assertEqual((out["missing"], out["programs"]), (["/bin/loop", "/bin/host"], []))

    def test_missing_interpreter(self):
        self.put("bin/other", elf("/lib/ld-other.so.1"), 0o755)
        self.assertEqual(self.problems("prog /bin/other interp=/lib/ld-other.so.1"),
                         [("interpreter", "/lib/ld-other.so.1", "/bin/other")])

    def test_missing_library_at_any_depth_names_who_needs_it(self):
        line = f"prog /bin/prog interp={LD} needs=liba.so.1"
        (self.tree / "usr/lib/libb.so.2.0").unlink()
        self.assertEqual(self.problems(line), [("library", "libb.so.2", "/usr/lib/liba.so.1")])
        self.put("usr/lib/libb.so.2.0", b"not an ELF file, although it has the name of one" * 9)
        self.assertEqual(self.problems(line), [("library", "libb.so.2", "/usr/lib/liba.so.1")])
        (self.tree / "usr/lib/liba.so.1").unlink()
        self.assertEqual(self.problems(line), [("library", "liba.so.1", "/bin/prog")])

    def test_library_search_follows_runpath_origin_and_the_linker_s_own_directories(self):
        self.put("opt/app/priv/libp.so", elf(needed=["libq.so"]))
        self.put("opt/app/priv/libq.so", elf())
        for tag in (15, 29):
            self.put("opt/app/run", elf(LD, ["libp.so"], "/none:$ORIGIN/priv", tag=tag), 0o755)
            self.check(f"prog /opt/app/run interp={LD} needs=libp.so\n", 0)
        self.put("opt/app/run", elf(LD, ["libp.so"]), 0o755)
        self.assertEqual(self.problems(f"prog /opt/app/run interp={LD} needs=libp.so"),
                         [("library", "libp.so", "/opt/app/run")])
        # A glibc program does not find a library where only musl's linker looks, and
        # the other way round.
        self.put(GLIBC[1:], elf())
        self.put("lib64/libg.so", elf())
        self.put("bin/g", elf(GLIBC, ["libg.so"]), 0o755)
        self.check(f"prog /bin/g interp={GLIBC} needs=libg.so\n", 0)
        self.put("bin/m", elf(LD, ["libg.so"]), 0o755)
        self.assertEqual(self.problems(f"prog /bin/m interp={LD} needs=libg.so"),
                         [("library", "libg.so", "/bin/m")])

    def test_a_plug_in_is_searched_for_as_its_programs_linker_does(self):
        # It names no libc itself: only a library it needs does.
        self.put("usr/lib/plug/p.so", elf(needed=["libr.so"]))
        self.put("usr/lib/libr.so", elf(needed=["libc.musl-x86_64.so.1"]))
        line = "lib /usr/lib/plug/p.so interp=%s needs=libr.so"
        self.check(line % LD + "\n", 0)
        self.put(GLIBC[1:], elf())
        self.assertEqual(self.problems(line % GLIBC),
                         [("library", "libc.musl-x86_64.so.1", "/usr/lib/libr.so")])
        (self.tree / "usr/lib/libr.so").rename(self.tree / "lib64/libr.so")
        self.assertEqual(self.problems(line % LD), [("library", "libr.so", "/usr/lib/plug/p.so")])
        (self.tree / GLIBC[1:]).unlink()
        self.assertIn(("interpreter", GLIBC, "/usr/lib/plug/p.so"), self.problems(line % GLIBC))

    def test_which_libraries_a_search_path_serves(self):
        # /opt/lib1.so needs lib2.so, which is only in /opt: glibc passes DT_RPATH on
        # and DT_RUNPATH not, musl passes on both.  A DT_RUNPATH of lib1.so itself
        # switches the inherited DT_RPATH off for glibc.
        self.put(GLIBC[1:], elf())
        self.put("opt/lib2.so", elf())
        missing = [("library", "lib2.so", "/opt/lib1.so")]
        for ld, tag, own, want in ((GLIBC, 15, None, []), (GLIBC, 29, None, missing),
                                   (GLIBC, 15, "/none", missing), (LD, 15, None, []),
                                   (LD, 29, None, []), (LD, 15, "/none", [])):
            with self.subTest(ld=ld, tag=tag, own=own):
                self.put("opt/lib1.so", elf(needed=["lib2.so"], runpath=own))
                self.put("bin/p", elf(ld, ["lib1.so"], "/opt", tag=tag), 0o755)
                line = f"prog /bin/p interp={ld} needs=lib1.so"
                if want:
                    self.assertEqual(self.problems(line), want)
                else:
                    self.check(line + "\n", 0)

    def test_the_first_file_of_the_name_decides(self):
        self.put(GLIBC[1:], elf())
        self.put("second/libz.so", elf())
        other = bytearray(elf())
        other[18] = 3                                   # EM_386
        missing = [("library", "libz.so", "/bin/p")]
        for ld, first, want in ((LD, b"junk" * 50, missing), (GLIBC, b"junk" * 50, missing),
                                (LD, b"", missing), (GLIBC, b"", missing),
                                (LD, bytes(other), missing), (GLIBC, bytes(other), [])):
            with self.subTest(ld=ld, first=first[:8]):
                self.put("first/libz.so", first)
                self.put("bin/p", elf(ld, ["libz.so"], "/first:/second"), 0o755)
                line = f"prog /bin/p interp={ld} needs=libz.so"
                if want:
                    self.assertEqual(self.problems(line), want)
                else:
                    self.check(line + "\n", 0)
        (self.tree / "first/libz.so").unlink()
        (self.tree / "first/libz.so").mkdir()
        self.assertEqual(self.problems(line), missing)

    def test_origin_is_where_a_library_was_found_not_what_a_link_names(self):
        self.put("opt/app/libr.so", elf(needed=["libs.so"], runpath="$ORIGIN/priv"))
        self.put("opt/app/priv/libs.so", elf())
        self.link("usr/lib/libr.so", "/opt/app/libr.so")
        self.put("bin/p", elf(LD, ["libr.so"]), 0o755)
        self.assertEqual(self.problems(f"prog /bin/p interp={LD} needs=libr.so"),
                         [("library", "libs.so", "/opt/app/libr.so")])

    def test_musl_s_linker_is_its_c_library(self):
        self.put("bin/m", elf(LD, ["libc.musl-x86_64.so.1", "libm.so"]), 0o755)
        self.check(f"prog /bin/m interp={LD} needs=libc.musl-x86_64.so.1,libm.so\n", 0)
        self.put(GLIBC[1:], elf())
        self.put("bin/g", elf(GLIBC, ["libc.so.6"]), 0o755)
        self.assertEqual(self.problems(f"prog /bin/g interp={GLIBC} needs=libc.so.6"),
                         [("library", "libc.so.6", "/bin/g")])

    def test_manifest_must_say_what_the_elf_file_says(self):
        self.assertEqual(self.problems("prog /bin/prog interp=/lib/x needs=liba.so.1,libz.so"),
                         [("manifest", f"interp={LD}", None), ("manifest", "needs=liba.so.1", None)])
        self.put("bin/static", elf(), 0o755)
        self.check("prog /bin/static\n", 0)

    def test_not_executable_and_not_elf(self):
        self.put("bin/plain", elf(), 0o644)
        self.assertEqual(self.problems("prog /bin/plain"), [("not-executable", None, None)])
        self.put("bin/script", b"#!/bin/sh\n" * 20, 0o755)
        self.assertEqual(self.problems("prog /bin/script"),
                         [("not-elf", "not an x86-64 ELF file", None)])

    def test_large_directories_and_files_are_read_through_indirect_blocks(self):
        # With 1 KiB blocks: a dynamic section behind the single and the double
        # indirect range, in a directory that itself needs an indirect block.
        for i in range(900):
            self.put(f"many/{i:04d}-{'x' * 40}", b"x")
        whole = elf(LD, ["liba.so.1"])
        cut = 64 + 3 * 56
        for name, pad in (("single", 100 << 10), ("double", 700 << 10)):
            headers = bytearray(whole[:cut])
            for i in range(3):
                kind, _, off = struct.unpack_from("<IIQ", headers, 64 + 56 * i)
                if kind != 1:
                    struct.pack_into("<Q", headers, 64 + 56 * i + 8, off + pad)
            struct.pack_into("<QQ", headers, 64 + 8, pad, 0x1000)       # PT_LOAD: offset, vaddr
            self.put(f"many/z-{name}", bytes(headers) + bytes(pad) + whole[cut:], 0o755)
        self.check("".join(f"prog /many/z-{n} interp={LD} needs=liba.so.1\n"
                           for n in ("single", "double")) + "file /many/0899-" + "x" * 40 + "\n",
                   0, "-b", "1024", "-N", "2000", kb=8192)

    def test_unusable_image_or_manifest_is_status_2(self):
        for text in ("", "file\n", "prog relative/path\n", "thing /x\n", "file /x needs=y\n",
                     "lib /usr/lib/liba.so.1 needs=libb.so.2\n"):
            self.assertIn("error", self.check(text, 2))
        listing = self.root / "m.txt"
        listing.write_text("file /x\n")
        for name, data in (("empty", b""), ("zero", bytes(1 << 20)), ("cut", None)):
            if data is None:
                data = (self.root / "t.img").read_bytes()[:3000]
            (self.root / name).write_bytes(data)
            r = subprocess.run([sys.executable, str(CHECK), str(self.root / name), "--manifest",
                                str(listing)], capture_output=True, text=True)
            self.assertEqual((r.returncode, json.loads(r.stdout)["ok"]), (2, False), name)

    def test_ext4_image_is_refused(self):
        out = self.check(self.good, 2, "-O", "extents")
        self.assertIn("ext2", out["error"])


class ProgramSetTest(unittest.TestCase):
    """The manifests, the library walker and the options of create-data-disk.sh."""

    def manifest(self, name):
        return [ln.split() for ln in (MANIFESTS / f"{name}.txt").read_text().splitlines()
                if ln.strip() and not ln.startswith("#")]

    def test_the_sets_hold_what_they_are_for(self):
        term = {w[1] for w in self.manifest("terminal")}
        for t in ("linux", "vt100", "xterm", "xterm-256color", "screen", "screen-256color",
                  "tmux", "tmux-256color"):
            self.assertIn(f"/usr/share/terminfo/{t[0]}/{t}", term)
        progs = {w[1].rsplit("/", 1)[1] for n in ("terminal", "x-apps")
                 for w in self.manifest(n) if w[0] == "prog"}
        self.assertLessEqual({"bash", "less", "nano", "vim", "htop", "tmux", "xterm", "twm",
                              "xclock", "xev", "xdpyinfo", "xsetroot", "xmessage", "gtk3-demo"},
                             progs)

    def test_library_walker_always_leaves_the_c_library_out(self):
        # It decided this with a pipe into `grep -q`, which under pipefail said the
        # opposite about twice in a hundred runs, so two builds could differ.
        root = Path(tempfile.mkdtemp(prefix="closure-test-"))
        self.addCleanup(shutil.rmtree, root)
        for d in ("rootfs/lib", "rootfs/usr/lib", "disk/lib", "disk/usr/lib"):
            (root / d).mkdir(parents=True)
        (root / "rootfs/lib/ld-musl-x86_64.so.1").write_bytes(elf())
        (root / "rootfs/lib/libc.musl-x86_64.so.1").symlink_to("ld-musl-x86_64.so.1")
        (root / "rootfs/usr/lib/liba.so.1").write_bytes(elf(needed=["libc.musl-x86_64.so.1"]))
        (root / "prog").write_bytes(elf(LD, ["libc.musl-x86_64.so.1", "liba.so.1"]))
        subprocess.run(["bash", "-euo", "pipefail", "-c", """
            LOG_TAG=T ROOTFS=$1/rootfs DISK_DIR=$1/disk DISK_USR_LIB=$1/disk/usr/lib DISK_LIB=$1/disk/lib
            . "$2"
            for i in {1..200}; do STAGED_SOS=(); walk_dt_needed_closure p "$1/prog"; done""",
                        "-", str(root), str(REPO / "scripts/musl-closure.sh")],
                       check=True, capture_output=True)
        self.assertEqual([p.name for p in (root / "disk").glob("**/*") if p.is_file()], ["liba.so.1"])

    def run_builder(self, *args, staged=None, **env):
        root = Path(tempfile.mkdtemp(prefix="program-set-test-"))
        self.addCleanup(shutil.rmtree, root)
        (root / "scripts").mkdir()
        shutil.copy(REPO / "scripts/create-data-disk.sh", root / "scripts")
        for name, text in (staged or {}).items():
            (root / "build/disk").mkdir(parents=True, exist_ok=True)
            (root / "build/disk" / name).write_text(text)
        clean = {k: v for k, v in os.environ.items() if not k.startswith("ASTRYXOS_")}
        r = subprocess.run(["bash", str(root / "scripts/create-data-disk.sh"), "--force", "1", *args],
                           env={**clean, "HOME": str(root), **env}, capture_output=True, text=True)
        self.assertEqual(list(root.glob("**/*.img*")), [], "an image was built")
        return r.returncode, r.stdout + r.stderr

    def test_x_apps_and_a_glibc_browser_do_not_mix(self):
        for args, env in ((["--x-apps", "--firefox-variant=glibc"], {}),
                          ([], {"ASTRYXOS_X_APPS": "1", "ASTRYXOS_FIREFOX_VARIANT": "glibc"}),
                          (["--x-apps", "--latest"], {})):
            rc, out = self.run_builder(*args, **env)
            self.assertEqual(rc, 1, out)
            self.assertIn("--x-apps needs", out)

    def test_a_set_left_by_an_earlier_build_is_reported(self):
        # The variant record makes the builder stop before it stages anything.
        staged = {".astryxos-variant": "variant=musl\n",
                  ".astryxos-program-sets": "terminal\nx-apps\n"}
        rc, out = self.run_builder(staged=staged)
        self.assertEqual(rc, 1, out)
        self.assertIn("WARNING: build/disk still holds the program set(s) terminal x-apps", out)
        rc, out = self.run_builder("--terminal", staged=staged)
        self.assertEqual(rc, 1, out)
        self.assertIn("still holds the program set(s) x-apps", out)
        del staged[".astryxos-program-sets"]
        self.assertNotIn("still holds", self.run_builder(staged=staged)[1])

    def test_sets_refuse_another_staging_directory(self):
        for args in (["--terminal"], ["--x-apps"]):
            rc, out = self.run_builder(*args, "--build-dir=/nonexistent/elsewhere")
            self.assertEqual(rc, 1, out)
            self.assertIn("--build-dir", out)


if __name__ == "__main__":
    unittest.main()
