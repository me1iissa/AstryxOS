#!/usr/bin/env python3
"""
check-isa.py - does an ELF file need more than the x86-64 baseline CPU?

The guest runs on the baseline level of the x86-64 psABI (CMOV, CX8, FPU, FXSR,
MMX, SCE, SSE, SSE2).  A program built for x86-64-v2 or later dies there with an
invalid-opcode fault, which looks like a kernel bug.  One non-interactive
invocation, JSON on stdout; on stderr one message per refused file, or one line
that says how the files were judged.

  check-isa.py [--runtime] FILE...

There are two sources of evidence, and each result says which one was used:

  note  What the file DECLARES: "x86 ISA needed" in its GNU property note (x86-64
        psABI, "Program Property"; `readelf -n`).  Anything above the baseline is
        always refused.  Many files carry no such note.
  scan  What the file CONTAINS: its code is disassembled and handed back to the
        GNU assembler, restricted to -march=generic64.  Whatever the assembler
        does not accept is refused, so an instruction this script has never heard
        of is refused too.

Default (test programs, object files): the scan decides, and a declared level
above the baseline is refused as well.

--runtime (the C library's shared objects, which legitimately contain newer code
that they select at run time): the note decides, and a file that declares the
baseline is not scanned.  A file without a note is scanned, and only instructions
on the short list SELECTED below are tolerated.  They are reported ("tolerated"):
this script cannot prove that a CPUID test guards them.

Limits: the disassembly is a linear sweep, so data placed between instructions can
be misread; that normally refuses a good file, but could hide the instruction right
after the data.  A scan finds what a file contains, not whether it runs.  "tzcnt" is not evidence: compilers
write it for the baseline as `rep bsf`, which an older CPU runs as BSF; it is
reported in "ambiguous".  Code generated or loaded at run time is not seen.

Exit status: 0 every file is ok; 2 usage; 3 a file is refused or could not be
checked (not ELF, truncated, no objdump/as).
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
from pathlib import Path

LEVELS = ("x86-64-baseline", "x86-64-v2", "x86-64-v3", "x86-64-v4")
ISA_1_NEEDED = 0xC0008002           # GNU_PROPERTY_X86_ISA_1_NEEDED
GNU_PROPERTY = 5                    # NT_GNU_PROPERTY_TYPE_0
# Encoded in the reserved-NOP space, or a prefix that older CPUs ignore.  The
# linker writes `addr32 call f` where it relaxes `call *f@GOTPCREL(%rip)`.
NOPS = {"endbr64", "endbr32", "rdsspq", "rdsspd"}
PREFIX = re.compile(r"^(?:(?:data16|notrack|bnd|rex(?:\.\w+)?|addr32)\s+)+")
AMBIGUOUS = {"tzcnt"}
# What a baseline build of ld.so, libgcc_s and libstdc++ contains behind CPUID
# tests: saving vector registers in the lazy-binding trampolines and comparing
# strings with them, shadow-stack unwinding, std::random_device.  No BMI, LZCNT
# or MOVBE: code built for a higher level is full of those.
SELECTED = re.compile(r"vmovdqa(?:64)?|vpcmpeqb|vpmovmskb|xgetbv|xsavec?|xrstor|"
                      r"incsspq|rstorssp|saveprevssp|rdrand|rdseed")
INSN = re.compile(r"^\s*([0-9a-f]+):\s+(\S.*?)\s*$")
BRANCH = re.compile(r"^((?:repz |repnz )?(?:j\w+|callq?|loop\w*|xbegin)(?:,p[nt])?)\s+[0-9a-f]+(?:\s+<.*>)?$")


class Bad(Exception):
    pass


def declared(data):
    """Levels in the file's x86 ISA note, or None if it has no such note."""
    if data[:4] != b"\x7fELF":
        raise Bad("not an ELF file")
    try:
        if data[4:6] != b"\x02\x01" or struct.unpack_from("<H", data, 18)[0] != 62:
            raise Bad("not an ELF64 file for x86-64")
        phoff, shoff = struct.unpack_from("<QQ", data, 32)
        phsize, phnum, shsize, shnum = struct.unpack_from("<HHHH", data, 54)
        areas = []                                      # offset, size, alignment
        for i in range(phnum):
            kind, _, off, _, _, size, _, align = struct.unpack_from("<IIQQQQQQ", data,
                                                                    phoff + i * phsize)
            areas.append((kind in (4, 0x6474E553), off, size, align))   # PT_NOTE, PT_GNU_PROPERTY
        for i in range(shnum):
            _, kind, _, _, off, size, _, _, align, _ = struct.unpack_from(
                "<IIQQQQIIQQ", data, shoff + i * shsize)
            if kind != 8:                               # SHT_NOBITS takes no room in the file
                areas.append((kind == 7, off, size, align))             # SHT_NOTE
        bits = None
        for is_note, off, size, align in areas:
            end, align = off + size, max(align, 4)
            if end > len(data):
                raise Bad("truncated ELF file")
            while is_note and off + 12 <= end:
                namesz, descsz, kind = struct.unpack_from("<III", data, off)
                start = off + 12
                desc = off + (12 + namesz + align - 1) // align * align
                off = desc + (descsz + align - 1) // align * align
                if desc + descsz > end:
                    raise Bad("malformed ELF note")
                if kind != GNU_PROPERTY or data[start:start + namesz] != b"GNU\0":
                    continue
                at = desc
                while at + 8 <= desc + descsz:
                    prop, n = struct.unpack_from("<II", data, at)
                    if prop == ISA_1_NEEDED:
                        bits = (bits or 0) | struct.unpack_from("<I", data, at + 8)[0]
                    at += 8 + (n + 7) // 8 * 8
    except (struct.error, OverflowError):       # the latter: an offset beyond 2^63
        raise Bad("truncated ELF file") from None
    if bits is None:
        return None
    return [lv for i, lv in enumerate(LEVELS) if bits >> i & 1] + (
        [f"unknown level bits {bits >> 4 << 4:#x}"] if bits >> 4 else [])


def tool(*cmd, stdin=None):
    try:
        return subprocess.run(cmd, input=stdin, capture_output=True, text=True, errors="replace",
                              env={**os.environ, "LC_ALL": "C"})
    except OSError as e:
        raise Bad(f"cannot run {cmd[0]}: {e.strerror}") from None


def scan(path):
    """(instructions, [{insn, addr, in}]) - one entry per distinct instruction
    outside the baseline, and one for each mnemonic in AMBIGUOUS."""
    r = tool("objdump", "-dw", "--no-show-raw-insn", "--", str(path))
    if r.returncode:
        raise Bad(f"objdump failed: {r.stderr.strip()[:200]}")
    count, first, where, odd = 0, {}, "", {}
    for line in r.stdout.splitlines():
        if line.endswith(">:"):
            where = line.split("<", 1)[1][:-2]
        m = INSN.match(line)
        if not m or "file format" in line:
            continue
        count += 1
        text = PREFIX.sub("", m[2])
        b = BRANCH.match(text)
        # Branch targets become "here"; symbol comments are not assembler syntax.
        text = f"{b[1]} ." if b else re.sub(r"\s*(?:#.*|<[^>]*>)$", "", text)
        text = re.sub(r"\s+", " ", text)
        name = text.split()[0] if text else m[2]
        hit = {"insn": text, "addr": f"0x{m[1]}", "in": where}
        if name in AMBIGUOUS or name.startswith(".") or "(bad)" in text:
            odd.setdefault(name, hit)
        elif text and name not in NOPS and not PREFIX.match(name + " "):
            first.setdefault(text, hit)
    if not count:
        raise Bad("no code found to check")
    hits = list(first.values())
    r = tool("as", "-march=generic64", "-o", os.devnull, "-", stdin="\n".join(first) + "\n")
    lines = {int(n) for n in re.findall(r"^\{standard input\}:(\d+): Error", r.stderr, re.M)}
    if bool(r.returncode) != bool(lines):
        raise Bad(f"as failed: {r.stderr.strip()[:200]}")
    return count, [hits[n - 1] for n in sorted(lines)] + list(odd.values())


def check(path, runtime):
    out = {"path": str(path), "verdict": "ok", "declared": None, "method": None}
    try:
        try:
            data = Path(path).read_bytes()
        except OSError as e:
            raise Bad(e.strerror) from None
        out["declared"] = level = declared(data)
        above = [lv for lv in level or () if lv != LEVELS[0]]
        if above:
            return {**out, "verdict": "refused", "method": "note",
                    "detail": f"declares that it needs {', '.join(above)}"}
        if runtime and level:
            return {**out, "method": "note", "detail":
                    "declares the baseline; its code was not scanned"}
        out["method"] = "scan"
        out["instructions"], hits = scan(path)
    except Bad as e:
        return {**out, "verdict": "error", "detail": str(e)}
    groups = {"evidence": {}, "tolerated": {}, "ambiguous": {}}
    for h in hits:
        name = h["insn"].split()[0]
        kind = ("ambiguous" if name in AMBIGUOUS else
                "tolerated" if runtime and SELECTED.fullmatch(name) else "evidence")
        groups[kind].setdefault(name, h)
    out.update({k: list(v.values()) for k, v in groups.items() if v})
    if groups["evidence"]:
        return {**out, "verdict": "refused", "detail": "contains instructions outside the baseline: "
                + ", ".join(f"{h['insn']} at {h['addr']}" + (f" in {h['in']}" if h["in"] else "")
                            for h in list(groups["evidence"].values())[:6])}
    said = "no x86 ISA note, so nothing is declared; " if level is None else ""
    return {**out, "detail": said + (
        "the scan found only instructions that this kind of file selects at run time"
        if groups["tolerated"] else "the scan found baseline instructions only")}


def summary(got):
    """One line that says how the accepted files were judged."""
    scanned = [g for g in got if g["method"] == "scan"]
    parts = [f"{len(scanned)} scanned"]
    tolerated = sum("tolerated" in g for g in scanned)
    if tolerated:
        parts[0] += f" ({tolerated} with instructions that such files select at run time)"
    if len(scanned) < len(got):
        parts.append(f"{len(got) - len(scanned)} accepted on their own declaration, not scanned")
    return "; ".join(parts)


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runtime", action="store_true",
                    help="C library files: trust a declared baseline, tolerate run-time dispatch")
    ap.add_argument("files", nargs="+")
    a = ap.parse_args()
    got = [check(f, a.runtime) for f in a.files]
    bad = [g for g in got if g["verdict"] != "ok"]
    out = {"ok": not bad, "baseline": "x86-64", "files": got}
    if not bad:
        out["summary"] = summary(got)
        print(f"[check-isa] {len(got)} files ok: {out['summary']}", file=sys.stderr)
    print(json.dumps(out, indent=1))
    for g in bad:
        print(f"[check-isa] {g['verdict'].upper()}: {g['path']}: {g['detail']}", file=sys.stderr)
    return 3 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
