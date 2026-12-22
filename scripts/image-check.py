#!/usr/bin/env python3
"""
image-check.py - does a data-disk image hold what a manifest says it must?

    image-check.py IMAGE --manifest FILE
    qemu-harness.py image-check IMAGE --manifest FILE        (the same)

Reads the ext2 file system in IMAGE directly: nothing is mounted and the file is
opened read-only, so it can be used on an image that a guest is running from.
Python standard library only.

A manifest is a text file, one entry per line ('#' starts a comment):

    file PATH                             a regular file that is not empty
    dir  PATH                             a directory that is not empty
    prog PATH interp=PATH needs=LIB,...   an executable, its ELF interpreter and
                                          the libraries it names (DT_NEEDED)
    lib  PATH interp=PATH needs=LIB,...   a shared object, for example a plug-in,
                                          and the interpreter of the programs that
                                          load it at run time

PATH is a guest path; symbolic links are followed inside the image.  What prog and
lib entries list must be what the ELF file itself says (a static program has neither
interp= nor needs=; a plug-in does not name its interpreter, so interp= is required
and says whose rules apply).  The interpreter and every library, with the libraries
those need in turn, must be in the image where that dynamic linker looks:
DT_RPATH/DT_RUNPATH, then the default directories.  The first file of the right name
counts: if it cannot be loaded, the linker stops there.  scripts/image-manifests/
has one manifest per program set of create-data-disk.sh.

Prints one JSON object:
    ok, image, manifest, entries
    missing     [PATH, ...]
    wrong_type  [{path, want, got}, ...]
    programs    [{path, problem, name, needed_by}, ...]     problem is one of
                interpreter, library: `name` is not where it is looked for, or the
                                      file found there is no x86-64 ELF file
                manifest:             the ELF file says `name`, not what is listed
                not-executable, not-elf

Exit status: 0 everything is there; 1 something is not; 2 usage, or the image or
the manifest cannot be read.

Refs: ELF gABI (dynamic section, shared object dependencies), elf(5), ld.so(8),
the ext2 on-disk layout (https://www.nongnu.org/ext2-doc/ext2.html).
"""
import argparse
import json
import mmap
import struct
import sys
from pathlib import Path

REG, DIR, LNK = 0x8, 0x4, 0xA
KIND = {REG: "file", DIR: "dir", LNK: "link"}
PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
DT_NEEDED, DT_STRTAB, DT_RPATH, DT_RUNPATH = 1, 5, 15, 29
# Where each dynamic linker looks when nothing else says so.
MUSL_DIRS = ["/lib", "/usr/local/lib", "/usr/lib"]
# musl's dynamic linker is the C library as well; it never opens a file for these.
MUSL_SELF = tuple(f"lib{n}." for n in "c pthread rt m dl util xnet".split())
GLIBC_DIRS = ["/lib64", "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/lib", "/usr/lib"]


class Bad(Exception):
    """The image or the manifest cannot be used."""


class OtherMachine(ValueError):
    """An ELF file, but for another machine or word size."""


class Node:
    """An inode of the image."""

    def __init__(self, fs, number):
        group, index = divmod(number - 1, fs.per_group)
        table = fs.u32(fs.groups + 32 * group + 8)
        self.fs, self.at = fs, table * fs.block + index * fs.inode_size
        self.number = number
        self.mode = struct.unpack_from("<H", fs.data, self.at)[0]
        self.kind = self.mode >> 12
        self.size = fs.u32(self.at + 4)
        if self.kind == REG:
            self.size |= fs.u32(self.at + 108) << 32

    def _block(self, n):
        """Number of the block that holds block n of the file; 0 is a hole."""
        per = self.fs.block // 4
        if n < 12:
            return self.fs.u32(self.at + 40 + 4 * n)
        n -= 12
        for depth in (1, 2, 3):
            if n < per ** depth:
                block = self.fs.u32(self.at + 40 + 4 * (11 + depth))
                for level in range(depth - 1, -1, -1):
                    if not block:
                        break
                    block = self.fs.u32(block * self.fs.block + 4 * (n // per ** level % per))
                return block
            n -= per ** depth
        raise Bad("a file is larger than ext2 allows")

    def read(self, offset=0, length=None):
        end = self.size if length is None else min(self.size, offset + length)
        out = bytearray()
        while offset < end:
            n, skip = divmod(offset, self.fs.block)
            part, block = min(self.fs.block - skip, end - offset), self._block(n)
            at = block * self.fs.block + skip
            out += self.fs.data[at:at + part] if block else bytes(part)
            offset += part
        return bytes(out)

    def link(self):
        """Target of a symbolic link; a short one is stored in the inode."""
        if self.size < 60:
            return self.fs.data[self.at + 40:self.at + 40 + self.size].decode()
        return self.read().decode()

    def names(self):
        """{name: inode number} of a directory."""
        data, at, out = self.read(), 0, {}
        while at + 8 <= len(data):
            inode, length, size = struct.unpack_from("<IHB", data, at)
            if length < 8:
                raise Bad("a directory is damaged")
            if inode:
                out[data[at + 8:at + 8 + size].decode(errors="replace")] = inode
            at += length
        return out


class Ext2:
    def __init__(self, path):
        with open(path, "rb") as f:
            self.data = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        if len(self.data) < 2048 or self.data[1080:1082] != b"\x53\xef":
            raise Bad("not an ext2 image")
        self.block = 1024 << self.u32(1048)
        self.per_group = self.u32(1064)
        self.inode_size = struct.unpack_from("<H", self.data, 1112)[0] if self.u32(1100) else 128
        if self.u32(1120) & ~0x2:           # other than "directory entries have a type"
            raise Bad("not an ext2 image: unknown incompatible features")
        self.groups = (self.u32(1044) + 1) * self.block

    def u32(self, at):
        return struct.unpack_from("<I", self.data, at)[0]

    def find(self, path):
        """(real path, Node) with every symbolic link followed, or (None, None)."""
        todo, real, node, links = [p for p in path.split("/") if p][::-1], [], Node(self, 2), 0
        above = []
        while todo:
            name = todo.pop()
            if name == ".":
                continue
            if name == "..":
                if above:
                    node = above.pop()
                    real.pop()
                continue
            number = node.names().get(name) if node.kind == DIR else None
            if not number:
                return None, None
            child = Node(self, number)
            if child.kind == LNK:
                links += 1
                target = child.link()
                if links > 40:
                    return None, None
                if target.startswith("/"):
                    node, real, above = Node(self, 2), [], []
                todo += [p for p in target.split("/") if p][::-1]
                continue
            above.append(node)
            real.append(name)
            node = child
        return "/" + "/".join(real), node


class Elf:
    """Interpreter, DT_NEEDED and search path of an x86-64 ELF file."""

    def __init__(self, node):
        head = node.read(0, 64)
        if len(head) < 64 or head[:4] != b"\x7fELF" or head[5] != 1:
            raise ValueError("not an x86-64 ELF file")
        if head[4] != 2 or head[18:20] != b"\x3e\0":
            raise OtherMachine("not an x86-64 ELF file")
        offset, size, count = *struct.unpack_from("<Q", head, 32), *struct.unpack_from("<HH", head, 54)
        self.interp, loads, dynamic = None, [], b""
        for i in range(count):
            kind, _, at, vaddr, _, length = struct.unpack("<IIQQQQ", node.read(offset + i * size, 40))
            if kind == PT_INTERP:
                self.interp = node.read(at, length).split(b"\0")[0].decode()
            elif kind == PT_DYNAMIC:
                dynamic = node.read(at, length)
            elif kind == PT_LOAD:
                loads.append((vaddr, at, length))
        tags = list(struct.iter_unpack("<QQ", dynamic[:len(dynamic) // 16 * 16]))
        # Only what is before DT_NULL counts.
        tags = tags[:next((i for i, t in enumerate(tags) if not t[0]), len(tags))]
        table = next((v for t, v in tags if t == DT_STRTAB), 0)
        table = next((at + table - v for v, at, n in loads if v <= table < v + n), None)

        def text(value):
            if table is None:
                raise ValueError("its dynamic section has no string table")
            return node.read(table + value, 4096).split(b"\0")[0].decode()
        self.needed = [text(v) for t, v in tags if t == DT_NEEDED]
        # The directories of each tag; None if the file does not have it.
        self.rpath, self.runpath = (
            next(([d for d in text(v).split(":") if d] for t, v in tags if t == tag), None)
            for tag in (DT_RPATH, DT_RUNPATH))


def read_manifest(path):
    out = []
    for n, line in enumerate(Path(path).read_text().splitlines(), 1):
        words = line.split("#")[0].split()
        if not words:
            continue
        kind, keys = words[0], dict(w.partition("=")[::2] for w in words[2:])
        allowed = {"file": set(), "dir": set(), "lib": {"interp", "needs"},
                   "prog": {"interp", "needs"}}
        if len(words) < 2 or kind not in allowed or words[1][0] != "/" or \
                set(keys) - allowed[kind] or kind == "lib" and not keys.get("interp"):
            raise Bad(f"{path}:{n}: cannot read this line: {line.strip()}")
        out.append((kind, words[1], keys))
    if not out:
        raise Bad(f"{path}: no entries")
    return out


def search_path(elf, origin, inherited, musl):
    """(directories for the libraries elf needs, those its libraries inherit).

    glibc, ld.so(8): DT_RPATH also serves the libraries of a library, DT_RUNPATH only
    the object that has it, and it switches off every DT_RPATH for that object.
    musl: whichever tag there is serves the libraries of a library too.
    """
    def expand(dirs):
        return [d.replace("${ORIGIN}", "$ORIGIN").replace("$ORIGIN", origin) for d in dirs or []]
    if musl:
        down = expand(elf.rpath if elf.runpath is None else elf.runpath) + inherited
        return down + MUSL_DIRS, down
    if elf.runpath is not None:
        return expand(elf.runpath) + GLIBC_DIRS, inherited
    down = expand(elf.rpath) + inherited
    return down + GLIBC_DIRS, down


def load(fs, name, dirs, musl):
    """(path, real path, Elf) of the library the linker takes for name, or None."""
    for where in [name] if "/" in name else [f"{d}/{name}" for d in dirs]:
        real, node = fs.find(where)
        if not node:
            continue
        try:
            return (where, real, Elf(node)) if node.kind == REG else None
        except OtherMachine:
            if musl:                    # glibc's linker passes over such a file
                return None
        except (ValueError, struct.error):
            return None
    return None


def check_program(fs, kind, path, real, node, keys):
    """Problems of one prog or lib entry."""
    out = []

    def add(problem, name=None, needed_by=None):
        out.append({"path": path, "problem": problem, "name": name, "needed_by": needed_by})
    if kind == "prog" and not node.mode & 0o111:
        add("not-executable")
    try:
        elf = Elf(node)
    except (ValueError, struct.error) as e:
        add("not-elf", str(e))
        return out
    listed = [n for n in keys.get("needs", "").split(",") if n]
    if kind == "prog" and elf.interp != keys.get("interp"):
        add("manifest", f"interp={elf.interp or ''}")
    if sorted(elf.needed) != sorted(listed):
        add("manifest", "needs=" + ",".join(elf.needed))
    interp = elf.interp if kind == "prog" else keys["interp"]
    if interp:
        try:
            _, linker = fs.find(interp)
            Elf(linker) if linker and linker.kind == REG else add("interpreter", interp, real)
        except (ValueError, struct.error):
            add("interpreter", interp, real)
    musl = "ld-musl" in (interp or "")
    # Breadth first, as the linker loads them.  $ORIGIN is the directory a library was
    # found in, also when it is a link there.
    queue, seen = [(real, real, elf, [])], set()
    while queue:
        found, user, elf, inherited = queue.pop(0)
        dirs, down = search_path(elf, found.rsplit("/", 1)[0], inherited, musl)
        for name in elf.needed:
            if name in seen or musl and name.startswith(MUSL_SELF):
                continue
            seen.add(name)
            lib = load(fs, name, dirs, musl)
            if lib:
                queue.append((*lib, down))
            else:
                add("library", name, user)
    return out


def check(image, manifest):
    fs, entries = Ext2(image), read_manifest(manifest)
    missing, wrong, programs = [], [], []
    for kind, path, keys in entries:
        real, node = fs.find(path)
        want = "dir" if kind == "dir" else "file"
        if not node:
            missing.append(path)
        elif KIND.get(node.kind) != want:
            wrong.append({"path": path, "want": want, "got": KIND.get(node.kind, "other")})
        elif not (set(node.names()) - {".", ".."} if want == "dir" else node.size):
            wrong.append({"path": path, "want": want, "got": f"empty {want}"})
        elif kind in ("prog", "lib"):
            programs += check_program(fs, kind, path, real, node, keys)
    return {"ok": not (missing or wrong or programs), "image": str(image),
            "manifest": str(manifest), "entries": len(entries), "missing": missing,
            "wrong_type": wrong, "programs": programs}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="image-check", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image")
    ap.add_argument("--manifest", required=True)
    a = ap.parse_args(argv)
    try:
        result = check(a.image, a.manifest)
    except (Bad, OSError, ValueError, struct.error) as e:
        print(json.dumps({"ok": False, "image": a.image, "manifest": a.manifest,
                          "error": str(e)}))
        return 2
    print(json.dumps(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
