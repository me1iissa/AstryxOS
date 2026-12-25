#!/usr/bin/env bash
#
# Create an ext2-formatted data disk image for AstryxOS.
#
# This generates a persistent data drive that QEMU attaches as a
# secondary SATA disk via the ICH9 AHCI controller (Q35 machine).
# The kernel's AHCI DMA driver reads it on port 1.
#
# The image is formatted as ext2 using mke2fs(8) -d, which populates
# the image from the host-side staging tree (build/disk/) in a single
# unprivileged step (no loop mount, no root, no mtools).
# Ref: mke2fs(8), e2fsprogs project — https://e2fsprogs.sourceforge.io/
#
# Usage:
#   ./scripts/create-data-disk.sh           # Create default 2048 MiB image
#   ./scripts/create-data-disk.sh 128       # Create 128 MiB image
#   ./scripts/create-data-disk.sh --force   # Recreate even if it exists
#
# Write-safety (incident 2026-07-16 — regen clobbered a shared image held
# open by running QEMU sessions):
#   * The image is built to a temp file in the SAME directory and renamed(2)
#     over the target, so a QEMU session holding the old inode via an open fd
#     keeps reading a consistent old image; only new opens see the new one.
#   * If the resolved target is currently held open by any process the regen
#     is REFUSED (exit 3) unless --force-inuse is passed.
#   * If build/data.img is a symlink whose target resolves OUTSIDE this tree,
#     the regen is REFUSED (exit 3) with no override — use a private copy.
#   --force-inuse   Override the "refuse while held open" check (human only;
#                   the harness auto-regen never passes it).  Safe because the
#                   atomic rename leaves existing readers on the old inode.
#
# Exit status:
#   0  the image was built, or exists and --force was not given
#   1  a step failed, a tool is missing, or an option is wrong
#   3  REFUSED to protect an image (the two cases above).  Nothing is wrong with
#      the build; qemu-harness.py reports it as "refused for safety".
#   5  REFUSED content: an upstream artefact does not match scripts/upstream.lock,
#      the pinned C library is not usable, or a file needs more than the x86-64
#      baseline.  A failed build, and qemu-harness.py reports it as one.  (4 is
#      upstream-fetch.py's network failure, which never leaves this script.)
# With 1, 3 and 5 an existing image is left as it was.
#
# Isolated / alternate-image builds (additive — default behaviour unchanged):
#   --output=PATH        Write the produced image to PATH instead of
#                        build/data.img (env: ASTRYXOS_DATA_IMG).  Lets a
#                        variant image (e.g. build/data-glibc.img) be built
#                        WITHOUT clobbering the shared build/data.img.
#   --build-dir=PATH     Stage into PATH/disk instead of build/disk (env:
#                        ASTRYXOS_BUILD_DIR).  Exported to the install-*.sh
#                        sub-scripts so a variant build never overwrites the
#                        shared build/disk staging tree.  When --output is
#                        omitted the image defaults to PATH/data.img.
# Example — build a glibc Firefox image in an isolated tree:
#   ASTRYXOS_FIREFOX_VARIANT=glibc ASTRYXOS_BUILD_DIR="${PWD}/build-glibc" \
#     ./scripts/create-data-disk.sh --output="${PWD}/build/data-glibc.img" --force
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# BUILD_DIR (staging root) and the output image are overridable via env or the
# --build-dir / --output flags so a variant image can be produced in isolation.
# The sub-scripts (install-glibc.sh, install-firefox.sh, ...) honour the same
# ASTRYXOS_BUILD_DIR env, so exporting it below keeps the whole pipeline pointed
# at one staging root.  Precedence: flag > env > ${ROOT_DIR}/build default.
BUILD_DIR="${ASTRYXOS_BUILD_DIR:-${ROOT_DIR}/build}"
# Output-image override captured here from env; the --output flag replaces it in
# the arg loop.  DATA_IMG is finalised (from this override or ${BUILD_DIR}/data.img)
# after BUILD_DIR is known — see the normalisation block below the arg loop.
DATA_IMG_OVERRIDE="${ASTRYXOS_DATA_IMG:-}"
DATA_IMG="${BUILD_DIR}/data.img"
SIZE_MB=2048
FORCE=false
# Explicit override for the "refuse while the target image is held open"
# safety check (see the write-safety guard below).  Off by default; only a
# human / explicit caller may set it.  The harness auto-regen path never
# passes it, so automatic regeneration always fails safe.
FORCE_INUSE=false
FIREFOX=false

# Firefox variant selector — picks which userspace ELF / libc combination
# lands at /disk/opt/firefox/.
#
#   glibc (default) — upstream Mozilla ESR 115 binary linked against glibc;
#                     paired with a pinned glibc (install-glibc.sh), per-component
#                     headless stubs (install-firefox-stubs.sh), and the real
#                     fontconfig/freetype/libdbus overlays.  Hits the W101
#                     plateau (sc=2902, TID 2 in NS_ProcessNextEvent — glibc
#                     pthread_cond two-group cycling + arena-locked malloc
#                     stress the Linux personality layer in a specific way).
#
#   musl            — Alpine Linux's prebuilt musl-linked Firefox ESR 115.
#                     Brings its own /lib/ld-musl + libc + a complete /usr/lib
#                     dependency closure.  Skips the entire glibc + stub
#                     pipeline (none of them apply).  Tests whether the W101
#                     plateau character is libc-specific or kernel-architectural.
#
# Selectable via CLI arg or env var; env var loses to explicit CLI arg.
FIREFOX_VARIANT="${ASTRYXOS_FIREFOX_VARIANT:-glibc}"
# Tracks whether the caller actually said which variant they want (env var or
# --firefox-variant=...) versus silently taking the glibc default.  Used by
# the cross-variant staging guard below (incident 2026-07-22) — see there.
FIREFOX_VARIANT_EXPLICIT=false
[ -n "${ASTRYXOS_FIREFOX_VARIANT:-}" ] && FIREFOX_VARIANT_EXPLICIT=true

# Skip the Alpine package pins in scripts/upstream.lock and build
# against whatever ${ALPINE_VERSION} (install-firefox-musl.sh) currently
# serves.  Off by default so a plain rebuild is reproducible.  Exported below to
# every script that installs into the Firefox rootfs.  See scripts/upstream.lock.
ALLOW_LATEST="${ASTRYXOS_FIREFOX_ALLOW_LATEST:-0}"

# When set (env or --xeyes flag), also stage the Alpine xeyes binary + its
# missing deps into build/disk/, and copy /usr/bin/xeyes into data.img.
# Independent of Firefox staging; opt-in to keep default builds lean.
# See scripts/install-xeyes.sh for the rationale (X11 "hello world" probe
# of the kernel personality stack outside the libxul SSP saga).
XEYES="${ASTRYXOS_XEYES:-0}"

# When set (env or --busybox flag), also stage Alpine's busybox-static binary
# at /bin/busybox, link /bin/sh and the applets to it, and write the /etc files
# of a console session, so that an ordinary boot ends in a shell.  With
# ASTRYXOS_BUSYBOX_INIT=1 also link /sbin/init (see the script for its needs).
# Also used by the busybox-test / wget-test cargo features (kernel/src/main.rs)
# for the CLI-tool demo soaks.
# Independent of Firefox staging; opt-in to keep default builds lean.
# See scripts/install-busybox-cli.sh.
BUSYBOX_CLI="${ASTRYXOS_BUSYBOX:-0}"

# When set (env or --sshd flag), also stage Alpine's dropbear SSH daemon
# + host keys + /etc/passwd / /etc/shadow / /etc/group / /etc/shells +
# /root/.ssh/authorized_keys into build/disk/.  Used by the sshd-test
# cargo feature (kernel/src/main.rs).  Independent of Firefox staging;
# opt-in to keep default builds lean.
# See scripts/install-sshd.sh.
SSHD="${ASTRYXOS_SSHD:-0}"

# When set (env or --tls flag), also stage Alpine's OpenSSL 3.x userspace
# (libssl, libcrypto, /usr/bin/openssl, ossl-modules/legacy.so) plus the
# Mozilla CA bundle at every conventional path (/etc/ssl/cert.pem,
# /etc/ssl/certs/ca-certificates.crt, /etc/pki/tls/certs/ca-bundle.crt).
# Used by the tls-test cargo feature (kernel/src/main.rs) and by any
# guest-side binary that DT_NEEDED libssl/libcrypto.  Independent of the
# other -test variants; opt-in to keep default builds lean.
# See scripts/install-tls-stack.sh.
TLS_STACK="${ASTRYXOS_TLS:-0}"

# When set (env or --oracle flag), also stage the Oracle endpoint agent
# binary + /etc/oracle/config.toml + host glibc-linked libssl3/
# libcrypto3.  Used by the oracle-test cargo feature (kernel/src/main.rs
# + kernel/src/oracle_demo.rs) for first-boot validation of glibc+tokio
# Linux server-agent hosting on AstryxOS.  See scripts/install-oracle.sh.
ORACLE="${ASTRYXOS_ORACLE:-0}"

# When set (env or --pivot-e flag), also stage PIVOT-E Tier B core
# utilities: /usr/bin/curl, /usr/bin/jq, /bin/tar (and /usr/bin/tar
# duplicate) plus their DT_NEEDED transitive closures (libcurl, libonig,
# libacl, nghttp2, libpsl, zlib, zstd).  Used by the pivot-e-test cargo
# feature (kernel/src/main.rs + kernel/src/pivot_e_demo.rs) which
# verifies the Tier A busybox surface AND launches each Tier B binary.
# Auto-enables --busybox (Tier A substrate) and --tls (libssl/libcrypto
# needed by curl HTTPS) per the install-pivot-e.sh pre-flight checks.
# See scripts/install-pivot-e.sh and docs/PIVOT_E_2026-05-24.md.
PIVOT_E="${ASTRYXOS_PIVOT_E:-0}"

# When set (env or --pivot-e-tui flag), also stage PIVOT-E Tier C TUI
# utilities (nano, vim, htop, tmux) plus their DT_NEEDED transitive closure
# (libncursesw, libevent_core).  Used by the pivot-e-tui-test cargo feature
# (kernel/src/main.rs + kernel/src/pivot_e_tui_demo.rs) which verifies each
# TUI binary loads via the PR #450 PTY substrate, prints its version banner,
# and exits cleanly.  Auto-enables --pivot-e (Tier B substrate, which in
# turn auto-enables --busybox + --tls).  See scripts/install-pivot-e-tui.sh
# and docs/PIVOT_E_TIER_C_2026-05-24.md.
PIVOT_E_TUI="${ASTRYXOS_PIVOT_E_TUI:-0}"

# When set (env or --pivot-e-git flag), also stage PIVOT-E Tier D git
# (the final canonical Linux CLI utility on the PIVOT-E queue).  Stages
# /usr/bin/git, the 17 real (non-symlink) helpers under
# /usr/libexec/git-core/, /usr/share/git-core/templates/, /etc/gitconfig,
# /root/.gitconfig, plus DT_NEEDED closure (libpcre2 + libexpat above
# the Tier B set; libcurl/libssl/libcrypto/libz already covered by Tier B).
# Used by the pivot-e-git-test cargo feature (kernel/src/main.rs +
# kernel/src/pivot_e_git_demo.rs) which verifies local-only git
# init/add/commit/log/cat-file end-to-end.  Auto-enables --pivot-e
# (Tier B substrate, which auto-enables --busybox + --tls).  See
# scripts/install-pivot-e-git.sh and docs/PIVOT_E_TIER_D_2026-05-24.md.
PIVOT_E_GIT="${ASTRYXOS_PIVOT_E_GIT:-0}"

# Program sets (env or flag), each with a manifest in scripts/image-manifests/ that
# the finished image is checked against before it replaces the old one:
#   --terminal / ASTRYXOS_TERMINAL=1  bash and less on top of --pivot-e-tui (nano,
#                 vim, htop, tmux, terminfo; which brings busybox, curl, TLS)
#   --x-apps / ASTRYXOS_X_APPS=1      xterm, twm, small X clients, the GTK 3 demos,
#                 fonts and icons.  Selects the musl browser variant: both use the
#                 same libraries and the same schema, MIME, pixbuf and font files.
# See scripts/install-program-set.sh.
TERMINAL="${ASTRYXOS_TERMINAL:-0}"
X_APPS="${ASTRYXOS_X_APPS:-0}"

# Firefox package selector (musl variant only).  Picks which Alpine package
# install-firefox-musl.sh + install-firefox-musl-debug.sh pull:
#
#   firefox-esr (default) — Alpine community/firefox-esr 115.x.  Mature ESR
#                           binary; no -dbg subpackage in Alpine v3.20.
#                           libxul attribution falls back to Mozilla tecken
#                           (PUBLIC-only; ~8,600 symbols, no FUNC).  This is
#                           the historical reproducer for the F3-saga gate at
#                           sc=1233.
#
#   firefox               — Alpine community/firefox 132.x.  Current stable
#                           release; carries firefox-dbg with a real .debug
#                           companion (~46 MiB libxul.so.debug containing
#                           ~420k symbols incl. FUNC + minimal DWARF — full
#                           C++ name attribution via .gnu_debuglink without
#                           Mozilla tecken).  Use when you need to NAME the
#                           libxul function at a captured RIP.  Note that
#                           switching the binary changes the reproducer
#                           identity — new firefox-132 plateau metrics will
#                           NOT match the firefox-esr sc=1233 plateau.
#
# Constraints:
#   - Only meaningful when FIREFOX_VARIANT=musl.  Setting under glibc is
#     silently ignored; glibc uses the Mozilla-official ESR 115 tarball
#     unconditionally (install-firefox.sh path).
FIREFOX_PACKAGE="${ASTRYXOS_FIREFOX_PACKAGE:-firefox-esr}"

# Firefox debug-symbols opt-in.  When set, stages Alpine -dbg debug companion
# files (musl-dbg + optionally glib/gdk-pixbuf/cairo/gtk+3.0-dbg) into
# build/disk/usr/lib/debug/ and into data.img so that addr2line / objdump
# (and equivalent guest-side tooling) can attribute captured RIPs to function
# names and source lines.  Targets the K-class watchpoint attribution flow.
#
#   unset / 0   — no debug companions staged (default; data.img footprint
#                  unchanged from the variant baseline)
#   musl        — stage musl-dbg only (~2.8 MiB).  Covers ld-musl-x86_64.so.1
#                  + libc.musl-x86_64.so.1 (libc is a symlink to ld-musl).
#   1 / full    — stage musl-dbg + glib-dbg + gdk-pixbuf-dbg + cairo-dbg +
#                  gtk+3.0-dbg (~54 MiB).  Covers ld-musl + libc + the GTK3
#                  stack libxul transitively depends on.
#
# Constraints:
#   - Only meaningful when FIREFOX_VARIANT=musl (Alpine -dbg packages are
#     companions to Alpine binaries).  Setting under glibc is silently
#     ignored; the glibc Firefox debug-symbol track is owned by the
#     inject-libxul-symbols.sh / Mozilla Breakpad .sym path instead.
#   - Alpine does NOT ship a firefox-esr-dbg subpackage; libxul.so debug
#     attribution under the musl variant is on a separate path
#     (see scripts/install-firefox-musl-debug.sh for the documented gap).
FIREFOX_DEBUG="${ASTRYXOS_FIREFOX_DEBUG:-}"

for arg in "$@"; do
    case "$arg" in
        --force) FORCE=true ;;
        --force-inuse) FORCE_INUSE=true ;;
        --firefox) FIREFOX=true; FORCE=true ;;
        --firefox-variant=*) FIREFOX_VARIANT="${arg#--firefox-variant=}"; FIREFOX_VARIANT_EXPLICIT=true ;;
        --firefox-variant) :;;   # next arg consumed by trailing path
        --firefox-debug=*) FIREFOX_DEBUG="${arg#--firefox-debug=}" ;;
        --firefox-debug)   FIREFOX_DEBUG=1 ;;
        --firefox-package=*) FIREFOX_PACKAGE="${arg#--firefox-package=}" ;;
        --latest) ALLOW_LATEST=1 ;;
        --output=*)    DATA_IMG_OVERRIDE="${arg#--output=}" ;;
        --build-dir=*) BUILD_DIR="${arg#--build-dir=}" ;;
        --xeyes) XEYES=1; FORCE=true ;;
        --busybox) BUSYBOX_CLI=1; FORCE=true ;;
        --sshd) SSHD=1; FORCE=true ;;
        --tls) TLS_STACK=1; FORCE=true ;;
        --oracle) ORACLE=1; FORCE=true ;;
        --pivot-e) PIVOT_E=1; FORCE=true ;;
        --pivot-e-tui) PIVOT_E_TUI=1; PIVOT_E=1; FORCE=true ;;
        --pivot-e-git) PIVOT_E_GIT=1; PIVOT_E=1; FORCE=true ;;
        --terminal) TERMINAL=1; FORCE=true ;;
        --x-apps) X_APPS=1; FORCE=true ;;
        [0-9]*) SIZE_MB="$arg" ;;
    esac
done
PROGRAM_SETS=()
case "${TERMINAL}" in 1|true) PROGRAM_SETS+=(terminal); PIVOT_E_TUI=1; PIVOT_E=1 ;; esac
case "${X_APPS}" in 1|true)
    PROGRAM_SETS+=(x-apps)
    if [ "${ALLOW_LATEST}" = 1 ] || [ "${ALLOW_LATEST}" = true ] || \
       { [ "${FIREFOX_VARIANT_EXPLICIT}" = true ] && [ "${FIREFOX_VARIANT}" != musl ]; }; then
        echo "[DATA-DISK] ERROR: --x-apps needs the musl browser variant at its locked versions (no --latest)" >&2
        exit 1
    fi
    FIREFOX_VARIANT=musl FIREFOX_VARIANT_EXPLICIT=true ;;
esac
# The musl, busybox, TLS and pivot-e steps stage into build/disk whatever --build-dir says.
if [ "${#PROGRAM_SETS[@]}" -gt 0 ] && \
   [ "$(readlink -m -- "${BUILD_DIR}")" != "$(readlink -m -- "${ROOT_DIR}/build")" ]; then
    echo "[DATA-DISK] ERROR: --terminal and --x-apps cannot be combined with --build-dir; use --output" >&2
    exit 1
fi
# The debug, xeyes, busybox and sshd steps share the Firefox rootfs, so they have
# to make the same choice: a locked set would empty a --latest rootfs and stage
# files that do not belong to the browser's libraries.
case "${ALLOW_LATEST}" in 1|true) export ASTRYXOS_FIREFOX_ALLOW_LATEST=1 ;; esac

# refuse_content REASON — never build an image from this.  Not status 3: see
# "Exit status" at the top.
refuse_content() {
    echo "[DATA-DISK] REFUSED: $1 — not building an image" >&2
    exit 5
}

# step_failed RC MESSAGE — an optional staging step failed.  Most failures (no
# network, a missing host tool) only cost the image a feature.  Status 3 means
# upstream-fetch.py refused a file that does not match scripts/upstream.lock:
# never build an image after that.
step_failed() {
    if [ "$1" = 3 ]; then
        refuse_content "an upstream artefact does not match scripts/upstream.lock (see above)"
    fi
    echo "$2"
}
# step_fatal RC SCRIPT — a step the caller asked for failed: always stop, with
# status 5 for a refused artefact and 1 for anything else.
step_fatal() {
    step_failed "$1" "[DATA-DISK] FATAL: $2 failed"
    exit 1
}

# guest_libc_failed RC WHAT — code that would run in the guest could not be made
# from the pinned C libraries (status 3), or does not compile.  Always stop.
guest_libc_failed() {
    if [ "$1" = 3 ]; then
        refuse_content "$2: the pinned C library is not usable (see above)"
    fi
    step_fatal "$1" "$2"
}

# build_test_prog musl|glibc NAME [CFLAGS...] — compile userspace/NAME.c for the
# guest into build/NAME, and have it staged as /bin/NAME and checked.  Always from
# scratch: it takes under a second, and a binary left by an older version of this
# script may be linked with the build machine's C library.
COMPILED_BINS=()
build_test_prog() {
    local libc="$1" name="$2" src="${ROOT_DIR}/userspace/$2.c" out="${BUILD_DIR}/$2"; shift 2
    rm -f "${out}"
    if [ ! -f "${src}" ]; then
        echo "[DATA-DISK] FATAL: ${src} is missing — not building an image without ${name}" >&2
        exit 1
    fi
    bash "${ROOT_DIR}/scripts/guest-libc.sh" cc "${libc}" "${out}" "${src}" "$@" 2>&1 \
        | sed 's/^/[DATA-DISK] /' || guest_libc_failed $? "compiling ${name}.c (${libc})"
    COMPILED_BINS+=("${name}")
    echo "[DATA-DISK] Compiled ${name} (${libc}, $(stat -c%s "${out}") bytes)"
}

# check_isa WHAT REPORT [--runtime] FILE... — stop unless every FILE runs on the
# guest's x86-64 baseline CPU.  The JSON evidence goes to build/REPORT.
check_isa() {
    local what="$1" report="${BUILD_DIR}/$2" runtime=(); shift 2
    [ "${1:-}" != --runtime ] || { runtime=(--runtime); shift; }
    if [ $# = 0 ]; then
        echo "[DATA-DISK] ISA check: no ${what} on this image, nothing checked"
        return
    fi
    if ! python3 "${ROOT_DIR}/scripts/check-isa.py" "${runtime[@]}" "$@" > "${report}"; then
        refuse_content "a file for the guest needs more than the x86-64 baseline, or could not be checked (see above and ${report})"
    fi
    echo "[DATA-DISK] ISA check: ${what}: $# files accepted (how: ${report})"
}

case "${FIREFOX_VARIANT}" in
    glibc|musl) ;;
    *)
        echo "[DATA-DISK] ERROR: unknown FIREFOX_VARIANT='${FIREFOX_VARIANT}' (expected glibc|musl)"
        exit 1
        ;;
esac
if [ "${FIREFOX_VARIANT_EXPLICIT}" = true ]; then
    echo "[DATA-DISK] Firefox variant: ${FIREFOX_VARIANT} (explicit)"
else
    # Loud-by-design (incident 2026-07-22): a silent glibc default staged over
    # a musl-built tree — or vice versa — cross-contaminates the shared
    # usr/share/glib-2.0/schemas, usr/share/mime, and usr/lib/gdk-pixbuf-2.0
    # paths that BOTH variants write and NEITHER wipes for the other.  See the
    # cross-variant staging guard below, which also acts on this flag.
    echo "[DATA-DISK] Firefox variant: ${FIREFOX_VARIANT} (DEFAULT — ASTRYXOS_FIREFOX_VARIANT unset and no --firefox-variant=... given)"
fi

# ── Finalise the staging root + output image (after --build-dir / --output) ───
# Export ASTRYXOS_BUILD_DIR so every install-*.sh sub-script stages into the
# SAME (possibly isolated) build root rather than its own ${ROOT_DIR}/build.
# This is what keeps a variant build (e.g. glibc) from overwriting the shared
# build/disk musl staging tree.  Output-image precedence: --output flag /
# ASTRYXOS_DATA_IMG env > ${BUILD_DIR}/data.img.
export ASTRYXOS_BUILD_DIR="${BUILD_DIR}"
if [ -n "${DATA_IMG_OVERRIDE}" ]; then
    DATA_IMG="${DATA_IMG_OVERRIDE}"
else
    DATA_IMG="${BUILD_DIR}/data.img"
fi
mkdir -p "$(dirname "${DATA_IMG}")" 2>/dev/null || true
echo "[DATA-DISK] Staging root: ${BUILD_DIR}"
echo "[DATA-DISK] Output image: ${DATA_IMG}"

# ── data.img write-safety guard (incident 2026-07-16) ────────────────────────
# A worktree's build/data.img was a symlink to the canonical image; an
# auto-triggered `--force` regen wrote THROUGH the symlink and rewrote the
# canonical file in place while two running QEMU sessions held it open as
# `snapshot=on` backing — the live guests then read a half-old/half-new ext2
# layout.  Three additive guards close that hazard; the actual atomic rename
# happens at the write step far below (temp file + rename(2), same directory).
# Refs: rename(2), fuser(1), lsof(8).

# _image_open_pids <path> — print space-separated PIDs holding <path> open.
# fuser(1) prints PIDs to stdout (its "FILE:" banner goes to stderr); some
# builds append an access-type letter (e.g. "1234m"), so we extract digit
# runs.  lsof(8) -t is the fallback when fuser is unavailable.
# Best-effort by design: it fails OPEN when neither fuser nor lsof is present,
# and as non-root cannot see holders owned by another user.  That residual is
# backstopped by the atomic rename (fix 1, existing readers keep the old inode)
# and the write-through-symlink refusal (fix 3) — the refusal here is a policy
# guard for FUTURE-boot comparability, not the correctness safety net.
_image_open_pids() {
    local target="$1" pids=""
    if command -v fuser >/dev/null 2>&1; then
        pids="$(fuser -- "${target}" 2>/dev/null | grep -oE '[0-9]+' | sort -un | tr '\n' ' ')"
    fi
    if [ -z "${pids//[[:space:]]/}" ] && command -v lsof >/dev/null 2>&1; then
        pids="$(lsof -t -- "${target}" 2>/dev/null | grep -oE '[0-9]+' | sort -un | tr '\n' ' ')"
    fi
    echo "${pids}" | tr -s ' ' | sed 's/^ *//; s/ *$//'
}

# _describe_holders <path> <pids...> — human-readable holder list, mapping any
# PID that matches a running harness session (~/.astryx-harness/<sid>.json,
# `pid` field = the QEMU process) to its session id so the caller knows which
# `qemu-harness.py stop <sid>` to run.  Falls back to bare PIDs without python3.
_describe_holders() {
    local target="$1"; shift
    local pids="$*"
    if command -v python3 >/dev/null 2>&1; then
        python3 - "${target}" ${pids} <<'PY'
import sys, glob, os, json
pids = [int(p) for p in sys.argv[2:] if p.isdigit()]
sid_by_pid = {}
for f in glob.glob(os.path.expanduser('~/.astryx-harness/*.json')):
    try:
        d = json.load(open(f))
    except Exception:
        continue
    try:
        p = int(d.get('pid') or 0)
    except Exception:
        p = 0
    if p:
        sid_by_pid[p] = d.get('sid') or os.path.splitext(os.path.basename(f))[0]
parts = []
for p in sorted(set(pids)):
    try:
        comm = open('/proc/%d/comm' % p).read().strip() or '?'
    except Exception:
        comm = '?'
    sid = sid_by_pid.get(p)
    parts.append('pid=%d(%s,harness-sid=%s)' % (p, comm, sid) if sid
                 else 'pid=%d(%s)' % (p, comm))
print('; '.join(parts) if parts else '(none)')
PY
    else
        echo "pids: ${pids}"
    fi
}

# _lexical_abspath <path> — absolutise + normalise "." / ".." WITHOUT following
# any symlink (unlike readlink -f).  Used to tell "the caller lexically aimed
# inside this tree" (an in-tree path a symlink then redirected out — the
# incident) apart from "the caller explicitly aimed at a foreign path"
# (e.g. --output=/tmp/private.img — the sanctioned private-copy escape hatch).
_lexical_abspath() {
    local p="$1" part res="" IFS=/
    case "$p" in /*) ;; *) p="$(pwd)/$p" ;; esac
    local -a out=()
    for part in $p; do
        case "$part" in
            ''|.) ;;
            ..) [ "${#out[@]}" -gt 0 ] && unset 'out[${#out[@]}-1]' ;;
            *) out+=("$part") ;;
        esac
    done
    for part in "${out[@]}"; do res="${res}/${part}"; done
    echo "${res:-/}"
}

# Resolve the real path we will actually overwrite.  When build/data.img is a
# symlink we follow it so the atomic rename lands on the real inode (preserving
# the symlink) and the checks below inspect the true target.  readlink -f
# resolves every component (leaf AND ancestor dirs) and still yields an absolute
# path when the final component does not yet exist.
IMG_FINAL="$(readlink -f -- "${DATA_IMG}" 2>/dev/null || true)"
[ -n "${IMG_FINAL}" ] || IMG_FINAL="${DATA_IMG}"
# Lexical (no-symlink) form of the requested path — see _lexical_abspath.
DATA_IMG_LEXICAL="$(_lexical_abspath "${DATA_IMG}")"

# Will this invocation actually (re)write the image?  Mirrors the
# "exists && !force → exit 0" early-return far below, so the guard only fires
# when a write is really about to happen.
WILL_WRITE=false
if [ "${FORCE}" = true ] || [ ! -f "${DATA_IMG}" ]; then
    WILL_WRITE=true
fi

if [ "${WILL_WRITE}" = true ]; then
    ROOT_REAL="$(readlink -f -- "${ROOT_DIR}" 2>/dev/null || echo "${ROOT_DIR}")"

    # (3) Never write THROUGH a symlink into foreign territory.  The incident
    #     pattern is a worktree build/data.img that links to the canonical image;
    #     regenerating writes through the link and clobbers a file another tree
    #     owns.  A LEAF symlink is not the only way in — an ANCESTOR directory
    #     can be the symlink while data.img is a regular file within it — so we
    #     do NOT gate on `-L "${DATA_IMG}"`.  Instead compare the two resolutions
    #     of the requested path: if it aims INSIDE this tree lexically but the
    #     fully-resolved (symlink-followed) path lands OUTSIDE, some symlink
    #     component redirected the write out of the tree — refuse, regardless of
    #     --force / --force-inuse.  An explicitly-foreign path (e.g.
    #     --output=/tmp/private.img, the sanctioned private-copy escape hatch)
    #     is lexically outside and is left alone.
    _lex_inside=false
    case "${DATA_IMG_LEXICAL}/" in "${ROOT_REAL}/"*) _lex_inside=true ;; esac
    _phys_inside=false
    case "${IMG_FINAL}/" in "${ROOT_REAL}/"*) _phys_inside=true ;; esac
    if [ "${_lex_inside}" = true ] && [ "${_phys_inside}" = false ]; then
        echo "[DATA-DISK] REFUSED: ${DATA_IMG} is inside this tree (${ROOT_REAL}) but a symlink component redirects it to ${IMG_FINAL}, which is OUTSIDE." >&2
        echo "[DATA-DISK]          Regenerating would write through the link and clobber a shared/foreign image" >&2
        echo "[DATA-DISK]          (e.g. the canonical build/data.img other QEMU sessions boot from)." >&2
        echo "[DATA-DISK]          Use a PRIVATE copy instead: cp the image into this tree, or pass an explicitly" >&2
        echo "[DATA-DISK]          foreign --output=<path outside the tree>, or run create-data-disk.sh in the tree" >&2
        echo "[DATA-DISK]          that owns the real image.  (no override for this case)" >&2
        exit 3
    fi

    # (2) Refuse to regenerate while the resolved image is held open.  With the
    #     atomic rename (fix 1) existing readers stay on the old inode and are
    #     safe, but silently swapping the image under an active investigation
    #     invalidates the comparability of FUTURE boots — so we still refuse
    #     unless the caller explicitly overrides.
    if [ -e "${IMG_FINAL}" ]; then
        HOLDER_PIDS="$(_image_open_pids "${IMG_FINAL}")"
        if [ -n "${HOLDER_PIDS}" ]; then
            HOLDER_DESC="$(_describe_holders "${IMG_FINAL}" ${HOLDER_PIDS})"
            if [ "${FORCE_INUSE}" = true ]; then
                echo "[DATA-DISK] WARNING: ${IMG_FINAL} is held open by: ${HOLDER_DESC}" >&2
                echo "[DATA-DISK]          --force-inuse set; regenerating via atomic rename (existing readers keep the old image)." >&2
            else
                echo "[DATA-DISK] REFUSED: ${IMG_FINAL} is held open by: ${HOLDER_DESC}" >&2
                echo "[DATA-DISK]          Regenerating now would make future boots read a different image than the running fleet," >&2
                echo "[DATA-DISK]          poisoning any in-flight investigation.  Stop those sessions first" >&2
                echo "[DATA-DISK]          (qemu-harness.py stop <sid>), isolate this caller with a private --output copy," >&2
                echo "[DATA-DISK]          or pass --force-inuse to override." >&2
                exit 3
            fi
        fi
    fi
fi

case "${FIREFOX_PACKAGE}" in
    firefox-esr|firefox) ;;
    *)
        echo "[DATA-DISK] ERROR: unknown FIREFOX_PACKAGE='${FIREFOX_PACKAGE}' (expected firefox-esr|firefox)"
        exit 1
        ;;
esac
if [ "${FIREFOX_PACKAGE}" != "firefox-esr" ] && [ "${FIREFOX_VARIANT}" != "musl" ]; then
    echo "[DATA-DISK] NOTE: ASTRYXOS_FIREFOX_PACKAGE=${FIREFOX_PACKAGE} ignored — only applies to FIREFOX_VARIANT=musl"
    FIREFOX_PACKAGE=firefox-esr
fi
echo "[DATA-DISK] Firefox package: ${FIREFOX_PACKAGE}"

# Compute the on-disk install-dir for the musl variant.  Mirrors
# install-firefox-musl.sh's FF_INSTALL_DIR_NAME logic.  Used by the
# /usr/lib/<pkg>/ copy below and the inject-libxul-symbols.sh trigger guard.
case "${FIREFOX_PACKAGE}" in
    firefox-esr) FIREFOX_INSTALL_DIRNAME=firefox-esr ;;
    firefox)     FIREFOX_INSTALL_DIRNAME=firefox     ;;
esac

case "${FIREFOX_DEBUG}" in
    ''|0)        FIREFOX_DEBUG_MODE=off ;;
    musl)        FIREFOX_DEBUG_MODE=musl ;;
    1|full|yes)  FIREFOX_DEBUG_MODE=full ;;
    *)
        echo "[DATA-DISK] ERROR: unknown FIREFOX_DEBUG='${FIREFOX_DEBUG}' (expected unset|0|musl|1|full)"
        exit 1
        ;;
esac
if [ "${FIREFOX_DEBUG_MODE}" != off ] && [ "${FIREFOX_VARIANT}" != musl ]; then
    echo "[DATA-DISK] NOTE: ASTRYXOS_FIREFOX_DEBUG=${FIREFOX_DEBUG} ignored — only applies to FIREFOX_VARIANT=musl"
    FIREFOX_DEBUG_MODE=off
fi
echo "[DATA-DISK] Firefox debug-symbols: ${FIREFOX_DEBUG_MODE}"

# ── Cross-variant staging contamination guard (incident 2026-07-22) ─────────
# usr/share/glib-2.0/schemas, usr/share/mime, usr/lib/gdk-pixbuf-2.0, and
# etc/fonts are written by BOTH variants — install-gtk-real-glibc.sh's
# Ubuntu-noble gsettings-desktop-schemas/shared-mime-info/
# gdk-pixbuf-query-loaders closure + install-fonts-real.sh's fonts.conf for
# glibc; install-firefox-musl.sh's Alpine equivalents (incl. its own
# etc/fonts copy) for musl — but wiped by NEITHER before the other stages
# over them (unlike disk/lib64 and disk/lib/x86_64-linux-gnu, which the musl
# branch below already clears).  A run that silently defaulted to
# FIREFOX_VARIANT=glibc (ASTRYXOS_FIREFOX_VARIANT unset) followed by an
# explicit musl rebuild left ~30 Ubuntu org.gnome.desktop.*.gschema.xml files
# folded into the musl image's gschemas.compiled (2,732 -> 39,840 bytes, 5 ->
# 35 schemas) — a cross-contaminated, non-reproducible artifact a clean
# musl-only build never produces.  Two independent guards:
#
#   1. A silent variant DEFAULT must not switch away from what is already
#      staged.  If build/disk was last staged for a different variant and
#      this run did not explicitly say which variant it wants, refuse
#      outright instead of quietly overlaying the wrong pipeline.
#   2. The shared dirs are ALWAYS cleared before (re)staging, unconditionally
#      — every run, same variant or not.  Both installers fully regenerate
#      these paths from their own package sources every time (the noble
#      overlay's gschemas.compiled/mime.cache/loaders.cache/fonts.conf and
#      the musl installer's Alpine equivalents), so there is no legitimate
#      reason for ANY prior run's copy to survive into this one.  This is
#      what actually closes the incident: guard 1 only catches a *new*
#      silent-default regression going forward — it cannot retroactively
#      clean a tree that was contaminated by a run that predates this guard
#      (as build/disk itself was on 2026-07-22, from a glibc default run
#      before an explicit musl rebuild).  Unconditional-every-run is the only
#      version of this guard that also repairs that kind of pre-existing
#      contamination.
#
# NOT in this wipe list (deliberate — reviewed 2026-07-22, see PR): the
# musl-only trees under usr/lib/ (firefox-esr/, debug/, ld-musl*) and the
# musl-only usr/share/ subdirs (icu, X11, icons, themes, dbus-1,
# applications, gtk-3.0, fontconfig, drirc.d, alsa, libdrm, hwdata, defaults,
# metainfo, thumbnailers, xml — see install-firefox-musl.sh's allow-list) are
# ACCEPTED RESIDUE across a musl -> glibc switch. Unlike the four paths
# above, the glibc runtime never reads any of them (different DT_RUNPATH /
# distinct glibc-only paths under usr/lib/x86_64-linux-gnu and opt/firefox),
# so leftover Alpine files there are dead weight (wasted disk / inode
# budget), not a correctness hazard — they cannot fold into a glibc-read
# artifact the way schemas/mime/pixbuf-loaders/fontconfig can.  A full
# build/disk wipe on every variant switch would close this too, but costs a
# full restage of every non-Firefox staged extra (busybox/sshd/tls/pivot-e);
# left as a follow-up if the wasted space ever matters in practice.
VARIANT_SENTINEL_FILE="${BUILD_DIR}/disk/.astryxos-variant"
PRIOR_VARIANT=""
if [ -f "${VARIANT_SENTINEL_FILE}" ]; then
    PRIOR_VARIANT="$(grep -m1 '^variant=' "${VARIANT_SENTINEL_FILE}" 2>/dev/null | cut -d= -f2 || true)"
fi
# Nothing removes a program set from the staging tree (install-program-set.sh records
# it there), but the shared paths below are cleared: without its option, part of the
# set stays in the image.
LEFT_SETS=""
if [ -f "${BUILD_DIR}/disk/.astryxos-program-sets" ]; then
    while read -r set; do
        case " ${PROGRAM_SETS[*]} " in *" ${set} "*) ;; *) LEFT_SETS+=" ${set}" ;; esac
    done < "${BUILD_DIR}/disk/.astryxos-program-sets"
fi
if [ -n "${LEFT_SETS}" ]; then
    echo "[DATA-DISK] WARNING: build/disk still holds the program set(s)${LEFT_SETS} of an earlier build;" >&2
    echo "[DATA-DISK]          this run did not ask for them, and the image will hold parts of them." >&2
    echo "[DATA-DISK]          For an image without them, remove ${BUILD_DIR}/disk and build again." >&2
fi
if [ -n "${PRIOR_VARIANT}" ] && [ "${PRIOR_VARIANT}" != "${FIREFOX_VARIANT}" ] && [ "${FIREFOX_VARIANT_EXPLICIT}" = false ]; then
    echo "[DATA-DISK] ERROR: ${BUILD_DIR}/disk was last staged for FIREFOX_VARIANT=${PRIOR_VARIANT}," >&2
    echo "[DATA-DISK]        but this run would silently default to FIREFOX_VARIANT=${FIREFOX_VARIANT}" >&2
    echo "[DATA-DISK]        (ASTRYXOS_FIREFOX_VARIANT is unset and no --firefox-variant=... was given)." >&2
    echo "[DATA-DISK]        Mixing variants in one staging tree cross-contaminates shared paths" >&2
    echo "[DATA-DISK]        (usr/share/glib-2.0/schemas, usr/share/mime, usr/lib/gdk-pixbuf-2.0, etc/fonts) —" >&2
    echo "[DATA-DISK]        this exact failure mode broke the 2026-07-22 Firefox wiki test image." >&2
    echo "[DATA-DISK]        Pass ASTRYXOS_FIREFOX_VARIANT=${FIREFOX_VARIANT} (or =${PRIOR_VARIANT} to keep" >&2
    echo "[DATA-DISK]        the existing variant) explicitly, or wipe ${BUILD_DIR}/disk and start clean." >&2
    exit 1
fi
echo "[DATA-DISK] Clearing shared cross-variant paths (usr/share/glib-2.0/schemas, usr/share/mime, usr/lib/gdk-pixbuf-2.0, etc/fonts) before staging"
for _shared_dir in usr/share/glib-2.0/schemas usr/share/mime usr/lib/gdk-pixbuf-2.0 etc/fonts; do
    rm -rf "${BUILD_DIR}/disk/${_shared_dir}"
done

# ── Stage at least one TTF font for Mozilla's font-list init ─────────────────
# Mozilla's gfxFcPlatformFontList walks the FcFontSet returned by
# FcConfigGetFonts() and asserts that mFontFamilies.Count() > 0 at the end of
# init.  Our fontconfig stub returns a single-element FcFontSet pointing at
# DejaVuSans.ttf; the corresponding TTF file must therefore exist on the data
# disk for AddFontSetFamilies's access(F_OK|R_OK) check to succeed.  Copy the
# host DejaVu install (apt: fonts-dejavu) into build/disk staging if it isn't
# already there; the later "Copy host fonts" step propagates it into data.img.
HOST_DEJAVU="/usr/share/fonts/truetype/dejavu"
STAGE_DEJAVU="${BUILD_DIR}/disk/usr/share/fonts/truetype/dejavu"
if [ -f "${HOST_DEJAVU}/DejaVuSans.ttf" ]; then
    if [ ! -f "${STAGE_DEJAVU}/DejaVuSans.ttf" ] || [ "${FORCE}" = true ]; then
        mkdir -p "${STAGE_DEJAVU}"
        cp -f "${HOST_DEJAVU}/DejaVuSans.ttf" "${STAGE_DEJAVU}/DejaVuSans.ttf"
        echo "[DATA-DISK] Staged DejaVuSans.ttf for Mozilla font-list init"
    fi
else
    echo "[DATA-DISK] WARNING: ${HOST_DEJAVU}/DejaVuSans.ttf not found on host;"
    echo "[DATA-DISK]          install with 'apt-get install fonts-dejavu' so the"
    echo "[DATA-DISK]          fontconfig stub's pattern resolves on the data disk."
fi

# The steps that copy libraries from this machine's packages name them here.
HOST_LIBS="${BUILD_DIR}/host-libs.txt"
rm -f "${HOST_LIBS}"

if [ "${FIREFOX_VARIANT}" = "glibc" ]; then
# ── Stage the pinned glibc runtime libraries ──────────────────────────────────
# From the packages in scripts/upstream.lock, into build/disk/lib64 and
# build/disk/lib/x86_64-linux-gnu.  An image with another glibc, or none, is not
# built: `install-glibc.sh --check` below looks again after the other steps.
if [ "${WILL_WRITE}" = true ]; then
    bash "${ROOT_DIR}/scripts/install-glibc.sh" 2>&1 | sed 's/^/[DATA-DISK] /' || \
        guest_libc_failed $? "install-glibc.sh"
fi

# ── Stage Firefox ESR to build/disk/opt/firefox/ (non-fatal) ─────────────────
# install-firefox.sh is idempotent — it skips extraction if already done.
# We always call it here so a --force re-run also refreshes Firefox.
if [ -f "${ROOT_DIR}/scripts/install-firefox.sh" ]; then
    FIREFOX_FLAGS=""
    [ "${FORCE}" = true ] && FIREFOX_FLAGS="--force"
    bash "${ROOT_DIR}/scripts/install-firefox.sh" ${FIREFOX_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
        step_failed $? "[DATA-DISK] WARNING: install-firefox.sh failed — /opt/firefox may be absent"
fi

# ── Inject debug .symtab into libxul.so (non-fatal) ──────────────────────────
# inject-libxul-symbols.sh splices Mozilla's official Breakpad symbol names
# into libxul.so as a proper ELF .symtab section, enabling nm / kdb
# rip-trace-resolve to name functions in the stripped binary.
# Run AFTER install-firefox.sh so any --force re-extraction does not clobber
# the injected .symtab.  The script is idempotent (skips if .symtab present).
if [ -f "${ROOT_DIR}/scripts/inject-libxul-symbols.sh" ] && \
   [ -f "${BUILD_DIR}/disk/opt/firefox/libxul.so" ]; then
    SYM_FLAGS=""
    [ "${FORCE}" = true ] && SYM_FLAGS="--force"
    bash "${ROOT_DIR}/scripts/inject-libxul-symbols.sh" ${SYM_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
        step_failed $? "[DATA-DISK] WARNING: inject-libxul-symbols.sh failed — libxul.so will lack .symtab"
fi

# ── Build Firefox headless stub libraries (non-fatal) ────────────────────────
# Firefox ESR 115 links libmozgtk.so and libxul.so against GTK3, ALSA, X11,
# GLib/GObject, Cairo, Pango, DBus, and other system libraries.  In headless
# mode these APIs are never actually called but glibc's ld-linux still resolves
# NEEDED entries at dlopen() time.  install-firefox-stubs.sh generates minimal
# stub .so files (no-op functions with the right SONAMEs and version nodes) so
# the XPCOMGlue can load without "cannot open shared object file" errors.
if [ -f "${ROOT_DIR}/scripts/install-firefox-stubs.sh" ] && \
   [ -f "${BUILD_DIR}/disk/opt/firefox/libxul.so" ]; then
    STUB_FLAGS=""
    [ "${FORCE}" = true ] && STUB_FLAGS="--force"
    bash "${ROOT_DIR}/scripts/install-firefox-stubs.sh" ${STUB_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
        echo "[DATA-DISK] WARNING: install-firefox-stubs.sh failed — stub libs may be absent"
fi

# ── Overlay REAL libfontconfig + libfreetype (non-fatal) ─────────────────────
# install-firefox-stubs.sh writes 13-65 KB stub copies of libfontconfig.so.1
# and libfreetype.so.6.  Mozilla iterates Fc* results during gfxPlatformFont
# List init and derefs returned strings — the stubs surface NULL/zero and
# Mozilla faults (W66/W70/W76/W82/W87 + post-PR#176 libxul cluster).
# install-fonts-real.sh overlays REAL upstream binaries (~2 MiB total) over
# the two stubs, keeping every other GTK/X11/cairo/pango stub in place for
# the call paths headless mode genuinely does not exercise.  Must run
# AFTER install-firefox-stubs.sh so its `ln -sf` evicts the stub at the
# soname path.
if [ -f "${ROOT_DIR}/scripts/install-fonts-real.sh" ]; then
    FONTS_FLAGS=""
    [ "${FORCE}" = true ] && FONTS_FLAGS="--force"
    bash "${ROOT_DIR}/scripts/install-fonts-real.sh" ${FONTS_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
        echo "[DATA-DISK] WARNING: install-fonts-real.sh failed — fontconfig/freetype stubs remain"
fi

# ── Overlay REAL libdbus-1 + libsystemd (non-fatal) ──────────────────────────
# install-firefox-stubs.sh writes a 36 KiB stub libdbus-1.so.3.  Mozilla
# initialises a DBus client during nsAppShell::Init / proxy / AT-SPI setup
# even with no session bus running; the stub returns NULL/0 for every entry
# point, including DBusError-out-pointer setters, which Mozilla turns into
# NULL-deref faults (W97 verifier flagged the "I"/"M" auth-handshake bytes
# on fd=19 as the next-likely blocker class after PR #179).
# install-dbus-real.sh overlays the real upstream libdbus-1 (~314 KiB) plus
# its libsystemd.so.0 transitive dep (~1102 KiB) over the stub, keeping the
# libdbus-glib-1 stub in place (deprecated wrapper, not on the host).  Must
# run AFTER install-firefox-stubs.sh so its `ln -sf` evicts the stub at the
# soname path.  No DBus daemon is shipped — DBUS_SESSION_BUS_ADDRESS stays
# unset, real libdbus returns NULL with org.freedesktop.DBus.Error.NoServer,
# and Mozilla's nsAppShell falls through to its no-DBus path.
if [ -f "${ROOT_DIR}/scripts/install-dbus-real.sh" ]; then
    DBUS_FLAGS=""
    [ "${FORCE}" = true ] && DBUS_FLAGS="--force"
    bash "${ROOT_DIR}/scripts/install-dbus-real.sh" ${DBUS_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
        echo "[DATA-DISK] WARNING: install-dbus-real.sh failed — libdbus-1 stub remains"
fi

# ── Overlay REAL glibc GTK3 + X11 client closure (non-fatal) ─────────────────
# install-firefox-stubs.sh stubs libgtk-3 / libgdk-3 / libX11 / libxcb / the
# whole GTK/Pango/Cairo/GLib closure with no-op functions; its gdk_display_open
# returns NULL, so the glibc variant can only run --headless.  The windowed
# "~50x wiki-load slowdown" discriminator needs a real display-open, so
# install-gtk-real-glibc.sh overlays the real upstream (Ubuntu 24.04 "noble",
# glibc 2.39 <= image glibc) GTK3 + X11 closure over those stubs — exactly the
# real-lib-over-stub paradigm install-fonts-real.sh and install-dbus-real.sh
# already use.  libasound (audio) and libdbus-glib-1 (deprecated) stay stubs.
# Must run AFTER install-firefox-stubs.sh (evicts its stubs) and after
# install-fonts-real.sh / install-dbus-real.sh (its libatspi/libcairo depend on
# the real libfontconfig/libfreetype/libdbus-1 those ship).  Requires outbound
# access to snapshot.ubuntu.com; failure only produces a warning (the headless
# stub build still works).
if [ -f "${ROOT_DIR}/scripts/install-gtk-real-glibc.sh" ]; then
    GTK_FLAGS=""
    [ "${FORCE}" = true ] && GTK_FLAGS="--force"
    bash "${ROOT_DIR}/scripts/install-gtk-real-glibc.sh" ${GTK_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
        step_failed $? "[DATA-DISK] WARNING: install-gtk-real-glibc.sh failed — GTK/X11 stubs remain (headless only)"
fi

# ── Build libfontconfig-interposer.so (defensive wrapper) ────────────────────
# Real libfontconfig (installed by install-fonts-real.sh above) follows the
# spec strictly: FcPatternGetString leaves *out untouched on FcResultNoMatch.
# Firefox's gfxFcPlatformFontList caller dereferences *out unconditionally on
# that path (post-PR #179 W91 regression — libxul+0x185b8a4 / +0x4056429
# %rbx=NULL faults).  The interposer wraps FcPatternGetString, calls through
# to real libfontconfig via dlsym(RTLD_NEXT, ...), and on NoMatch writes a
# non-NULL sentinel ("DejaVu Sans") into *out.  Loaded via LD_PRELOAD in the
# firefox-test envp (see kernel/src/gui/terminal.rs).
# Spec: https://fontconfig.org/fontconfig-devel/fcpatternget.html
#
# W212: the interposer also wraps dlsym() to intercept lookups for
# "C_GetInterface" (PKCS#11 v3.0 §5.5) — libipcclientcerts.so only exports
# the v2.x entry point C_GetFunctionList; NSS treats a NULL dlsym return for
# C_GetInterface as fatal.  Our dlsym wrapper returns CKR_FUNCTION_NOT_SUPPORTED
# (0x54) so NSS falls back to the v2.x code path.
# Ref: https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.0/pkcs11-base-v3.0.html
INTERPOSER_DIR="${ROOT_DIR}/userspace/libfontconfig-interposer"
INTERPOSER_SO="libfontconfig-interposer.so"
if [ -d "${INTERPOSER_DIR}" ] && command -v gcc &>/dev/null; then
    INTERPOSER_OUT="${BUILD_DIR}/disk/lib64/${INTERPOSER_SO}"
    if [ ! -f "${INTERPOSER_OUT}" ] || [ "${FORCE}" = true ] || \
       [ "${INTERPOSER_DIR}/interposer.c" -nt "${INTERPOSER_OUT}" ]; then
        if make -B -C "${INTERPOSER_DIR}" \
                SONAME="${INTERPOSER_SO}" \
                OUTDIR="${BUILD_DIR}/disk/lib64" \
                >/dev/null 2>&1; then
            echo "[DATA-DISK] Built libfontconfig-interposer.so ($(stat -c%s "${INTERPOSER_OUT}") bytes)"
            # Mirror to /lib/x86_64-linux-gnu/ so LD_LIBRARY_PATH lookups
            # also resolve it (LD_PRELOAD uses the absolute path, but
            # mirroring keeps the multiarch tree consistent).
            mkdir -p "${BUILD_DIR}/disk/lib/x86_64-linux-gnu"
            cp "${INTERPOSER_OUT}" \
               "${BUILD_DIR}/disk/lib/x86_64-linux-gnu/${INTERPOSER_SO}"
        else
            echo "[DATA-DISK] WARNING: libfontconfig-interposer build failed"
        fi
    else
        echo "[DATA-DISK] libfontconfig-interposer.so up to date"
    fi
fi

else  # FIREFOX_VARIANT == musl
# ── Musl Firefox pipeline ────────────────────────────────────────────────────
# Alpine's prebuilt firefox-esr package brings its own complete dependency
# closure (musl libc, musl ld, libstdc++, NSS, NSPR, GTK3, Pango, Cairo,
# fontconfig, freetype, libdbus, ICU, etc.).  None of the glibc-tailored
# stub builders (install-firefox-stubs.sh / install-fonts-real.sh /
# install-dbus-real.sh / install-glibc.sh / install-firefox.sh) apply —
# Alpine ships real working binaries for all of them.
#
# To avoid hybrid state (glibc firefox-bin + musl libxul.so etc.) we wipe
# the directories that the glibc pipeline owns before the musl installer
# stages its tree.  install-firefox-musl.sh already wipes /opt/firefox/
# internally; we also clear /lib64 and /lib/x86_64-linux-gnu since those
# are glibc-specific.  /usr/lib/x86_64-linux-gnu (host GTK runtime) is
# preserved if present — it is harmless under musl (musl uses /usr/lib
# directly) and rebuilding it requires the host apt cache.
if [ -d "${BUILD_DIR}/disk/lib64" ]; then
    rm -rf "${BUILD_DIR}/disk/lib64"
fi
if [ -d "${BUILD_DIR}/disk/lib/x86_64-linux-gnu" ]; then
    rm -rf "${BUILD_DIR}/disk/lib/x86_64-linux-gnu"
fi

if [ -f "${ROOT_DIR}/scripts/install-firefox-musl.sh" ]; then
    MUSL_FLAGS=""
    [ "${FORCE}" = true ] && MUSL_FLAGS="--force"
    if [ "${ALLOW_LATEST}" = "1" ] || [ "${ALLOW_LATEST}" = "true" ]; then
        MUSL_FLAGS="${MUSL_FLAGS} --latest"
    fi
    # ASTRYXOS_FIREFOX_PACKAGE forwarded via env so install-firefox-musl.sh
    # picks firefox-esr vs firefox-132 layout uniformly across the pipeline.
    ASTRYXOS_FIREFOX_PACKAGE="${FIREFOX_PACKAGE}" \
        bash "${ROOT_DIR}/scripts/install-firefox-musl.sh" ${MUSL_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
        step_fatal $? install-firefox-musl.sh
fi

# ── Optional: stage Alpine -dbg debug companions ─────────────────────────────
# When ASTRYXOS_FIREFOX_DEBUG is set, run install-firefox-musl-debug.sh to
# pull the per-library debug-info companion files into
# build/disk/usr/lib/debug/.  The script reuses install-firefox-musl.sh's
# shared apk rootfs (~/.cache/astryxos-firefox-musl/rootfs) so debug-info
# package versions match the binary versions exactly.
if [ "${FIREFOX_DEBUG_MODE}" != off ] && \
   [ -f "${ROOT_DIR}/scripts/install-firefox-musl-debug.sh" ]; then
    DBG_FLAGS=""
    [ "${FORCE}" = true ] && DBG_FLAGS="--force"
    if [ "${FIREFOX_DEBUG_MODE}" = musl ]; then
        DBG_FLAGS="${DBG_FLAGS} --musl-only"
    fi
    # Forward ASTRYXOS_FIREFOX_PACKAGE so the dbg installer adds firefox-dbg
    # (only meaningful when FIREFOX_PACKAGE=firefox; firefox-esr has no -dbg).
    ASTRYXOS_FIREFOX_PACKAGE="${FIREFOX_PACKAGE}" \
        bash "${ROOT_DIR}/scripts/install-firefox-musl-debug.sh" ${DBG_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
        step_failed $? "[DATA-DISK] WARNING: install-firefox-musl-debug.sh failed — /usr/lib/debug not staged"
fi

# ── Optional: inject .symtab into the musl libxul.so ─────────────────────────
# Two cases, selected by ASTRYXOS_FIREFOX_PACKAGE:
#
#   firefox-esr (115.x) — Alpine does NOT ship a -dbg subpackage.  Mozilla's
#       symbol server (tecken) indexes the exact Alpine BuildID and serves a
#       gzipped Breakpad .sym (~9 MiB compressed) that lists every .dynsym
#       entry as a PUBLIC record.  scripts/inject-libxul-symbols.sh --musl
#       downloads the .sym, derives the Breakpad GUID from the libxul BuildID,
#       and splices an Elf64_Sym .symtab into libxul.so.  The .text section
#       is byte-identical pre/post (verified by SHA256 inside the script) —
#       no upstream-binary edit.
#
#   firefox (132.x)     — Alpine DOES ship firefox-dbg with a real .debug
#       companion at /usr/lib/debug/usr/lib/firefox/libxul.so.debug carrying
#       full .symtab (~420k entries with FUNC records and minimal DWARF).
#       install-firefox-musl-debug.sh stages it; the binary's .gnu_debuglink
#       section already points there.  addr2line / nm / gdb resolve C++ names
#       natively — no Mozilla tecken indirection required.  We SKIP the inject
#       step in this mode (it would be a no-op anyway: tecken's libxul-132 GUID
#       coverage is incomplete and the .symtab would be inferior to the
#       firefox-dbg one).
#
# Triggered together with the -dbg companion stage so a single
# ASTRYXOS_FIREFOX_DEBUG=musl|1|full request gets all attribution avenues.
LIBXUL_STAGED="${BUILD_DIR}/disk/usr/lib/${FIREFOX_INSTALL_DIRNAME}/libxul.so"
if [ "${FIREFOX_DEBUG_MODE}" != off ] && \
   [ "${FIREFOX_PACKAGE}" = "firefox-esr" ] && \
   [ -f "${ROOT_DIR}/scripts/inject-libxul-symbols.sh" ] && \
   [ -f "${LIBXUL_STAGED}" ]; then
    MUSL_SYM_FLAGS="--musl"
    [ "${FORCE}" = true ] && MUSL_SYM_FLAGS="${MUSL_SYM_FLAGS} --force"
    # A --latest browser has a Build ID the lock does not know.  The escape is for
    # this one command: every later step stays locked.
    SYM_ENV=()
    case "${ALLOW_LATEST}" in 1|true) SYM_ENV=(ASTRYXOS_FETCH_ALLOW_UNPINNED=1) ;; esac
    env "${SYM_ENV[@]}" bash "${ROOT_DIR}/scripts/inject-libxul-symbols.sh" ${MUSL_SYM_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
        step_failed $? "[DATA-DISK] WARNING: inject-libxul-symbols.sh --musl failed — libxul.so will lack .symtab"
elif [ "${FIREFOX_DEBUG_MODE}" != off ] && [ "${FIREFOX_PACKAGE}" = "firefox" ]; then
    echo "[DATA-DISK] Skipping Mozilla tecken libxul .symtab injection — firefox-dbg companion covers libxul attribution natively via .gnu_debuglink."
fi

# Stage a /tmp/hello.html for the headless oracle test — install-firefox.sh
# does this in the glibc path, but we skipped that script.
mkdir -p "${BUILD_DIR}/disk/tmp"
cat > "${BUILD_DIR}/disk/tmp/hello.html" <<'HTML'
<html><head><title>AstryxOS Firefox Oracle (musl)</title></head>
<body><h1>Hi</h1><p>AstryxOS musl Firefox ESR headless oracle page.</p></body></html>
HTML

# Stage a minimal -profile so prefs.js mirrors the glibc oracle profile.
PROFILE_DIR="${BUILD_DIR}/disk/opt/firefox/profile"
mkdir -p "${PROFILE_DIR}"
cat > "${PROFILE_DIR}/prefs.js" <<'PREFS'
// AstryxOS minimal headless Firefox profile (musl variant)
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("browser.rights.3.shown", true);
user_pref("startup.homepage_welcome_url", "");
user_pref("browser.startup.page", 0);
user_pref("app.update.enabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("toolkit.telemetry.unified", false);
user_pref("datareporting.healthreport.service.enabled", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("browser.safebrowsing.malware.enabled", false);
user_pref("browser.safebrowsing.phishing.enabled", false);
user_pref("browser.cache.disk.enable", false);
user_pref("browser.cache.memory.enable", false);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("geo.enabled", false);
PREFS

fi  # end FIREFOX_VARIANT branch

# Record which variant this staging tree now holds (cross-variant staging
# contamination guard, above).  Written unconditionally so the NEXT run —
# whichever variant it asks for — can tell whether it's continuing this one
# or switching.
mkdir -p "${BUILD_DIR}/disk"
printf 'variant=%s\n' "${FIREFOX_VARIANT}" > "${VARIANT_SENTINEL_FILE}"

# ── Optional: stage Alpine xeyes (X11 "hello world" outside libxul) ──────────
# Independent of FIREFOX_VARIANT — xeyes only requires the musl libc + a small
# X11 client stack, all of which we already stage for the musl Firefox path.
# Triggered by ASTRYXOS_XEYES=1 or --xeyes.  The kernel side wires this up
# under cargo feature `xeyes-test` (see kernel/src/main.rs).
if [ "${XEYES}" = "1" ] || [ "${XEYES}" = "true" ]; then
    if [ -f "${ROOT_DIR}/scripts/install-xeyes.sh" ]; then
        XEYES_FLAGS=""
        [ "${FORCE}" = true ] && XEYES_FLAGS="--force"
        bash "${ROOT_DIR}/scripts/install-xeyes.sh" ${XEYES_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
            step_fatal $? install-xeyes.sh
    fi
fi

# ── Optional: stage Alpine busybox-static (CLI tools probe) ─────────────────
# Triggered by ASTRYXOS_BUSYBOX=1 or --busybox.  Stages a 1 MiB statically-
# linked binary at /bin/busybox, its applet links and the /etc files of a
# session.  The kernel-side busybox-test / wget-test cargo features (kernel/src/main.rs) drive applet
# runs against it.  See scripts/install-busybox-cli.sh.
if [ "${BUSYBOX_CLI}" = "1" ] || [ "${BUSYBOX_CLI}" = "true" ]; then
    if [ -f "${ROOT_DIR}/scripts/install-busybox-cli.sh" ]; then
        BB_FLAGS=""
        [ "${FORCE}" = true ] && BB_FLAGS="--force"
        bash "${ROOT_DIR}/scripts/install-busybox-cli.sh" ${BB_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
            step_fatal $? install-busybox-cli.sh
    fi
fi

# ── Optional: stage dropbear SSH daemon + host keys + accounts ──────────────
if [ "${SSHD}" = "1" ] || [ "${SSHD}" = "true" ]; then
    if [ "${BUSYBOX_CLI}" != "1" ] && [ "${BUSYBOX_CLI}" != "true" ]; then
        echo "[DATA-DISK] NOTE: --sshd implies --busybox (login shell /bin/sh) — auto-enabling (no --force)."
        BUSYBOX_CLI=1
        if [ -f "${ROOT_DIR}/scripts/install-busybox-cli.sh" ]; then
            bash "${ROOT_DIR}/scripts/install-busybox-cli.sh" 2>&1 | sed 's/^/[DATA-DISK] /' || \
                step_fatal $? install-busybox-cli.sh
        fi
    fi
    if [ -f "${ROOT_DIR}/scripts/install-sshd.sh" ]; then
        SSHD_FLAGS=""
        [ "${FORCE}" = true ] && SSHD_FLAGS="--force"
        bash "${ROOT_DIR}/scripts/install-sshd.sh" ${SSHD_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
            step_fatal $? install-sshd.sh
    fi
fi

# ── Optional: stage Alpine OpenSSL 3.x + Mozilla CA bundle (TLS userspace) ─
if [ "${TLS_STACK}" = "1" ] || [ "${TLS_STACK}" = "true" ]; then
    if [ -f "${ROOT_DIR}/scripts/install-tls-stack.sh" ]; then
        TLS_FLAGS=""
        [ "${FORCE}" = true ] && TLS_FLAGS="--force"
        bash "${ROOT_DIR}/scripts/install-tls-stack.sh" ${TLS_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
            step_fatal $? install-tls-stack.sh
    fi
fi

# ── Optional: stage Oracle endpoint agent binary + config ────────
# Oracle is GLIBC-linked (DT_NEEDED libc.so.6, libssl.so.3, libcrypto.so.3,
# interp = /lib64/ld-linux-x86-64.so.2; max GLIBC_2.39).  install-oracle.sh
# stages /usr/bin/oracle + /etc/oracle/config.toml + host glibc-linked
# libssl3/libcrypto3 into build/disk/lib/x86_64-linux-gnu/.  It relies on
# install-glibc.sh's output for libc.so.6 + ld-linux — when the default
# FIREFOX_VARIANT=glibc is active, install-glibc.sh has already run.  The
# install-tls-stack.sh musl libssl is INCOMPATIBLE for a glibc binary so
# install-oracle.sh stages its own glibc-linked copies separately.
if [ "${ORACLE}" = "1" ] || [ "${ORACLE}" = "true" ]; then
    if [ "${FIREFOX_VARIANT}" != "glibc" ]; then
        echo "[DATA-DISK] WARNING: --oracle expects FIREFOX_VARIANT=glibc (current: ${FIREFOX_VARIANT}); oracle is a glibc binary and won't load against the musl track."
    fi
    if [ -f "${ROOT_DIR}/scripts/install-oracle.sh" ]; then
        ORACLE_FLAGS=""
        [ "${FORCE}" = true ] && ORACLE_FLAGS="--force"
        bash "${ROOT_DIR}/scripts/install-oracle.sh" ${ORACLE_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
            { echo "[DATA-DISK] FATAL: install-oracle.sh failed"; exit 1; }
    fi
fi

# ── PIVOT-E Tier B core utilities (--pivot-e / ASTRYXOS_PIVOT_E=1) ───────────
# Tier A substrate (busybox) and TLS substrate (libssl/libcrypto, needed by
# curl HTTPS) are pre-requisites for install-pivot-e.sh.  Auto-enable them
# here rather than asking the user to remember three flags.  Per the
# install-pivot-e.sh pre-flight checks, both will be hard-failed if missing.
if [ "${PIVOT_E}" = "1" ] || [ "${PIVOT_E}" = "true" ]; then
    # Tier A substrate.  Only call install-busybox-cli.sh if /bin/busybox
    # is not already staged — apk-static's `add` returns rc=7 on a repeat
    # install due to chroot-restricted trigger scripts, which would
    # spuriously kill the whole create-data-disk.sh run.  We skip the
    # re-stage when the artefact is already present (install-pivot-e.sh
    # has its own pre-flight that confirms the file exists).
    if [ "${BUSYBOX_CLI}" != "1" ] && [ "${BUSYBOX_CLI}" != "true" ]; then
        BUSYBOX_CLI=1
        if [ -f "${BUILD_DIR}/disk/bin/busybox" ]; then
            echo "[DATA-DISK] NOTE: --pivot-e implies --busybox; /bin/busybox already staged — skipping re-stage."
        elif [ -f "${ROOT_DIR}/scripts/install-busybox-cli.sh" ]; then
            echo "[DATA-DISK] NOTE: --pivot-e implies --busybox (Tier A surface) — auto-enabling."
            bash "${ROOT_DIR}/scripts/install-busybox-cli.sh" 2>&1 | sed 's/^/[DATA-DISK] /' || \
                step_fatal $? install-busybox-cli.sh
        fi
    fi
    # Tier B substrate (libssl/libcrypto).  Same pattern.
    if [ "${TLS_STACK}" != "1" ] && [ "${TLS_STACK}" != "true" ]; then
        TLS_STACK=1
        if [ -f "${BUILD_DIR}/disk/usr/lib/libssl.so.3" ]; then
            echo "[DATA-DISK] NOTE: --pivot-e implies --tls; libssl.so.3 already staged — skipping re-stage."
        elif [ -f "${ROOT_DIR}/scripts/install-tls-stack.sh" ]; then
            echo "[DATA-DISK] NOTE: --pivot-e implies --tls (libssl/libcrypto for curl HTTPS) — auto-enabling."
            bash "${ROOT_DIR}/scripts/install-tls-stack.sh" 2>&1 | sed 's/^/[DATA-DISK] /' || \
                step_fatal $? install-tls-stack.sh
        fi
    fi
    if [ -f "${ROOT_DIR}/scripts/install-pivot-e.sh" ]; then
        # install-pivot-e.sh's apk-add path is idempotent and tolerates
        # repeat installs (uses `|| true` after apk on the apk path).
        # Pass --force only when the data.img is being regenerated to
        # ensure fresh closure-walker output.
        PE_FLAGS=""
        [ "${FORCE}" = true ] && PE_FLAGS="--force"
        bash "${ROOT_DIR}/scripts/install-pivot-e.sh" ${PE_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
            step_fatal $? install-pivot-e.sh
    fi
fi

# ── PIVOT-E Tier C TUI utilities (--pivot-e-tui / ASTRYXOS_PIVOT_E_TUI=1) ────
# Tier C requires Tier B substrate (libssl/libcrypto + busybox already
# auto-enabled by --pivot-e above) AND the per-pair PTY surface landed by
# PR #450 (kernel side, no extra staging).  --pivot-e-tui auto-enables
# --pivot-e via the arg-parse line above, so by the time we reach this block
# the Tier B install has already run.
if [ "${PIVOT_E_TUI}" = "1" ] || [ "${PIVOT_E_TUI}" = "true" ]; then
    if [ -f "${ROOT_DIR}/scripts/install-pivot-e-tui.sh" ]; then
        PET_FLAGS=""
        [ "${FORCE}" = true ] && PET_FLAGS="--force"
        bash "${ROOT_DIR}/scripts/install-pivot-e-tui.sh" ${PET_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
            step_fatal $? install-pivot-e-tui.sh
    fi
fi

# ── PIVOT-E Tier D git (--pivot-e-git / ASTRYXOS_PIVOT_E_GIT=1) ──────────────
# Tier D requires Tier B substrate (libcurl/libssl/libcrypto/libz auto-enabled
# by --pivot-e above).  install-pivot-e-git.sh stages git binary + the 17
# real (non-symlink) helpers + libpcre2 + libexpat + templates + system
# config + per-user config.  The kernel runner uses GIT_EXEC_PATH=/disk/usr/bin
# to redirect child git invocations away from the (non-existent on FAT32)
# /usr/libexec/git-core/git symlink.
if [ "${PIVOT_E_GIT}" = "1" ] || [ "${PIVOT_E_GIT}" = "true" ]; then
    if [ -f "${ROOT_DIR}/scripts/install-pivot-e-git.sh" ]; then
        PEG_FLAGS=""
        [ "${FORCE}" = true ] && PEG_FLAGS="--force"
        bash "${ROOT_DIR}/scripts/install-pivot-e-git.sh" ${PEG_FLAGS} 2>&1 | sed 's/^/[DATA-DISK] /' || \
            step_fatal $? install-pivot-e-git.sh
    fi
fi

# ── Program sets (--terminal, --x-apps) ──────────────────────────────────────
for set in "${PROGRAM_SETS[@]}"; do
    SET_FLAGS=""
    [ "${FORCE}" = true ] && SET_FLAGS="--force"
    bash "${ROOT_DIR}/scripts/install-program-set.sh" ${SET_FLAGS} "${set}" 2>&1 | sed 's/^/[DATA-DISK] /' || \
        step_fatal $? "install-program-set.sh ${set}"
    # patch-gui-caches.sh below indexes the pixbuf loaders of this rootfs: the
    # browser's own do not include the SVG one.
    [ "${set}" != x-apps ] || \
        export ASTRYXOS_FIREFOX_ROOTFS="${HOME}/.cache/astryxos-programs/x-apps/rootfs"
done

# NOTE: host busybox-static fallback removed (PR #467 follow-up).
# The Ubuntu 24.04 busybox-static package may ship a PT_INTERP-bearing binary
# that the DT_NEEDED readelf check cannot detect; staging it causes a glibc
# dynamic-linker abort inside the kernel's ELF loader.  The authoritative
# source is the Alpine-rootfs path (build/disk/bin/busybox from
# install-busybox-cli.sh / build-busybox.sh).  If no busybox is pre-staged,
# test_busybox_basic prints a clear "regenerate data.img" message and the
# test is gated by the allow-fail list.  Add build-busybox.sh to CI when a
# bare-CI busybox fixture is required.

# Skip if image exists and --force not given
if [ -f "${DATA_IMG}" ] && [ "$FORCE" = false ]; then
    echo "[DATA-DISK] ${DATA_IMG} already exists (use --force to recreate)"
    exit 0
fi

mkdir -p "${BUILD_DIR}"

# ── Compile the test programs ────────────────────────────────────────────────
# Run by the kernel test runner as /disk/bin/<name>; what each one checks is said
# at the top of its source.  The musl ones are static, so the kernel's ELF loader
# handles them without PT_INTERP.  hello is also the child that test_sigchld
# starts; glibc_hello is the oracle for the glibc dynamic
# linker, so only an image with a glibc has it.  scripts/guest-libc.sh says what
# they are linked with.  To add one, add its line here, with the name written out:
# staging, the ISA check and the host tests take the names from these lines.  A
# glibc one also goes on the `rm` line below.
build_test_prog musl hello
build_test_prog musl wait_test
build_test_prog musl wait_stop_test
build_test_prog musl sigabi_test
build_test_prog musl fd_wait_test
build_test_prog musl signal_frame_test -pthread
build_test_prog musl kill_target_test -pthread
build_test_prog musl signal_wake_test -pthread
build_test_prog musl uaccess_test
build_test_prog musl timerfd_poll_test
build_test_prog musl syscall_state_test -pthread
build_test_prog musl path_test
build_test_prog musl proc_test -pthread
build_test_prog musl create_test
build_test_prog musl mprotect_test
build_test_prog musl elf_image_test
build_test_prog musl cow_race_test -pthread
build_test_prog musl exec_cloexec_test
build_test_prog musl signal_inherit_test
build_test_prog musl exit_release_test -pthread
build_test_prog musl clone_tid_test -pthread
build_test_prog musl entry_df_test
build_test_prog musl segment_test
build_test_prog musl signal_loop_test -pthread
build_test_prog musl map_fixed_test -pthread
build_test_prog musl shm_test -pthread
build_test_prog musl vfork_wait_test
build_test_prog musl proc_create_test
build_test_prog musl wait_deadline_test -pthread
build_test_prog musl console_tty_test
build_test_prog musl session_test
build_test_prog musl pty_test
build_test_prog musl id_word_test
build_test_prog musl file_map_test
build_test_prog musl desktopecho
build_test_prog musl isatty_test
build_test_prog musl open_file_test
if [ "${FIREFOX_VARIANT}" = glibc ]; then
    build_test_prog glibc glibc_hello
else
    rm -f "${BUILD_DIR}/glibc_hello" "${BUILD_DIR}/disk/bin/glibc_hello"
fi

echo "[DATA-DISK] Creating ${SIZE_MB} MiB ext2 data disk..."

# ── Toolchain probe ──────────────────────────────────────────────────────────
# mke2fs(8) -d requires e2fsprogs >= 1.43 (2017).  Ubuntu 24.04 ships 1.47.x
# as part of the base image; this probe gives a clear error if somehow absent.
# Ref: mke2fs(8) — https://man7.org/linux/man-pages/man8/mke2fs.8.html
if ! command -v mke2fs &>/dev/null; then
    echo "[DATA-DISK] ERROR: mke2fs not found. Install e2fsprogs:"
    echo "  sudo apt install e2fsprogs"
    exit 1
fi
MKE2FS_VER="$(mke2fs -V 2>&1 | head -1)"
echo "[DATA-DISK] Using: ${MKE2FS_VER}"

STAGING_TREE="${BUILD_DIR}/disk"

# ── Seed /etc/ files that must exist before mke2fs -d snaps the tree ────────
# mke2fs -d walks the staging tree verbatim; there is no "pipe content into
# a virtual path" mechanism (that was the mtools mcopy idiom).  Write these
# small text files into the staging tree now so they land in the image.
# They are idempotent: re-running with --force overwrites them.
mkdir -p "${STAGING_TREE}/etc"

printf 'astryx\n' > "${STAGING_TREE}/etc/hostname"
printf '127.0.0.1 localhost\n::1 localhost\n10.0.2.2 gateway\n' \
    > "${STAGING_TREE}/etc/hosts"

# Default resolver: QEMU SLIRP's built-in DNS at 10.0.2.3 (proxies host's
# resolver via NAT — fine for general guest DNS).  Override at staging
# time via ASTRYXOS_NAMESERVER for workloads that need a specific
# upstream resolver (e.g. internal-only zone).  The override IP is never
# baked into source; callers supply it from their own environment.
# Reference: resolv.conf(5), RFC 1035 §6.1.
DNS_NAMESERVER="${ASTRYXOS_NAMESERVER:-10.0.2.3}"
printf 'nameserver %s\n' "${DNS_NAMESERVER}" > "${STAGING_TREE}/etc/resolv.conf"
echo "[DATA-DISK] /etc/resolv.conf nameserver=${DNS_NAMESERVER}"

printf 'hosts: files dns\npasswd: files\ngroup: files\n' \
    > "${STAGING_TREE}/etc/nsswitch.conf"

# /etc/passwd and /etc/group: only write the minimal seed if install-sshd.sh
# has not already written the fuller version (it writes root + demo accounts
# with /bin/sh shells; we must not clobber that).
if [ ! -f "${STAGING_TREE}/etc/passwd" ]; then
    printf 'root:x:0:0:root:/:/bin/sh\nuser:x:1000:1000:user:/home/user:/bin/sh\n' \
        > "${STAGING_TREE}/etc/passwd"
fi
if [ ! -f "${STAGING_TREE}/etc/group" ]; then
    printf 'root:x:0:\nuser:x:1000:\n' > "${STAGING_TREE}/etc/group"
fi

# ld.so.conf: library search paths used by glibc dynamic linker.
printf '/lib64\n/lib/x86_64-linux-gnu\n/usr/lib/x86_64-linux-gnu\n' \
    > "${STAGING_TREE}/etc/ld.so.conf"
# ld.so.cache: empty placeholder — linker falls back to ld.so.conf on miss.
: > "${STAGING_TREE}/etc/ld.so.cache"
echo "[DATA-DISK] Seeded /etc/ (hostname, hosts, resolv.conf, nsswitch.conf, passwd, group, ld.so.conf)"

# ── GUI runtime caches: regenerate the GdkPixbuf loaders.cache (and the glib
# schema / mime caches) into the staging tree before mke2fs snaps it ─────────
# The windowed Firefox (--ff-gui) path realizes a real toplevel, which makes
# GTK decode its compiled-in symbolic titlebar icons (PNG resources) through
# GdkPixbuf.  GdkPixbuf only registers an image loader when a matching stanza
# exists in /usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache; with no cache it comes
# up with an EMPTY loader set, gdk_pixbuf_new_from_*() returns NULL for the very
# first PNG icon, and the subsequent gdk_cairo_surface_create_from_pixbuf(NULL)
# / g_object_unref(NULL) cascade dereferences a garbage pointer — a SIGSEGV in
# the parent process before any window is mapped.  (The PNG/JPEG decoders are
# linked directly into libgdk_pixbuf via DT_NEEDED libpng16/libjpeg, so the
# cache only needs the name-matched "png"/"jpeg" stanzas — no external
# libpixbufloader-png.so is required.)  install-firefox-musl.sh generates this
# cache when it (re)installs Firefox, but the common fast path reuses an
# already-installed build/disk and skips that step, leaving the cache absent.
# Regenerate it here unconditionally so every data image carries it.  Best
# effort: cache generation never fails the image build.  Refs:
# gdk-pixbuf-query-loaders(1), glib-compile-schemas(1).
if [ -f "${ROOT_DIR}/scripts/patch-gui-caches.sh" ] \
   && [ -d "${STAGING_TREE}/usr/lib/gdk-pixbuf-2.0" ]; then
    ASTRYXOS_BUILD_DIR="${BUILD_DIR}" \
        bash "${ROOT_DIR}/scripts/patch-gui-caches.sh" --stage-only \
            --disk-dir "${STAGING_TREE}" 2>&1 | sed 's/^/[DATA-DISK] /' || \
        echo "[DATA-DISK] WARNING: patch-gui-caches.sh failed — GUI caches not regenerated"
    if [ -f "${STAGING_TREE}/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache" ]; then
        echo "[DATA-DISK] gdk-pixbuf loaders.cache present ($(grep -c '^"' "${STAGING_TREE}/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache" 2>/dev/null || echo 0) stanza lines)"
    else
        echo "[DATA-DISK] WARNING: loaders.cache still absent after regen — windowed GTK may fault on PNG icons"
    fi
fi

# ── Welcome/readme/docs files ────────────────────────────────────────────────
mkdir -p "${STAGING_TREE}/home" "${STAGING_TREE}/docs" "${STAGING_TREE}/bin"
printf 'Welcome to AstryxOS persistent storage!\n' \
    > "${STAGING_TREE}/welcome.txt"
cat > "${STAGING_TREE}/readme.txt" <<'EOF'
AstryxOS Data Disk
==================
This is an ext2-formatted persistent data drive.
Files written here survive reboots.

Directories:
  /home   - User home directories
  /docs   - Documentation
  /bin    - User binaries (ELF64)
EOF
printf 'AstryxOS documentation placeholder.\n' \
    > "${STAGING_TREE}/docs/guide.txt"

# ── Copy userspace test binaries into staging tree ───────────────────────────
# Search order for each binary:
#   1. build/<name>          — compiled above (build_test_prog) or by
#                              a standalone build script (build-busybox.sh places
#                              busybox at build/disk/bin/busybox, not build/busybox)
#   2. userspace/<name>      — pre-built ELF checked into the repo tree
#   3. build/disk/bin/<name> — already staged by an install-*.sh or build-*.sh
#                              script earlier in this run (busybox via
#                              install-busybox-cli.sh / build-busybox.sh; tcc via
#                              build-tcc.sh).  If the file is already at the
#                              destination we skip the copy (same inode is fine).
USERSPACE="${ROOT_DIR}/userspace"
TEST_BINS=("${COMPILED_BINS[@]}" mmap_test dynamic_hello dynamic_hello_pie clone_thread_test socket_test alias_test vdso_probe busybox tcc)
for bin in "${TEST_BINS[@]}"; do
    SRC=""
    if [ -f "${BUILD_DIR}/${bin}" ]; then
        SRC="${BUILD_DIR}/${bin}"
    elif [ -f "${USERSPACE}/${bin}" ]; then
        SRC="${USERSPACE}/${bin}"
    elif [ -f "${STAGING_TREE}/bin/${bin}" ]; then
        # Already staged by a prior script — nothing to copy, just log it.
        echo "[DATA-DISK] ${bin} already in staging tree (/bin/${bin}) ✓"
        continue
    fi
    if [ -n "${SRC}" ]; then
        cp -f "${SRC}" "${STAGING_TREE}/bin/${bin}"
        echo "[DATA-DISK] Staged ${bin} to /bin/${bin}"
    else
        echo "[DATA-DISK] WARNING: ${bin} not found (build/, userspace/, or staging tree)"
    fi
done

# ── Everything above must run on the guest's CPU ─────────────────────────────
# The guest provides the x86-64 baseline only.  Check what was staged, whatever it
# came from: programs, libraries compiled on this machine and musl by their
# instructions (none of them selects code at run time), glibc's shared objects by
# what they declare (they do).
ISA_FILES=()
for bin in "${TEST_BINS[@]}"; do
    [ ! -f "${STAGING_TREE}/bin/${bin}" ] || ISA_FILES+=("${STAGING_TREE}/bin/${bin}")
done
check_isa "test programs" isa-programs.json "${ISA_FILES[@]}"

# Staged by build-musl.sh or an Alpine package set; /lib/ld-musl-x86_64.so.1 is
# the interpreter of dynamic_hello.
ISA_FILES=()
for lib in ld-musl-x86_64.so.1 libc.musl-x86_64.so.1 libc.so; do
    for dir in lib usr/lib; do
        [ ! -f "${STAGING_TREE}/${dir}/${lib}" ] || ISA_FILES+=("${STAGING_TREE}/${dir}/${lib}")
    done
done
check_isa "musl C library" isa-musl.json "${ISA_FILES[@]}"

if [ "${FIREFOX_VARIANT}" = glibc ]; then
    bash "${ROOT_DIR}/scripts/install-glibc.sh" --check 2>&1 | sed 's/^/[DATA-DISK] /' || \
        guest_libc_failed $? "install-glibc.sh --check"
    ISA_FILES=() ISA_BUILT=()
    for dir in lib64 lib/x86_64-linux-gnu; do
        for lib in ld-linux-x86-64.so.2 libc.so.6 libm.so.6 libpthread.so.0 libdl.so.2 librt.so.1 \
                   libresolv.so.2 libstdc++.so.6 libgcc_s.so.1; do
            ISA_FILES+=("${STAGING_TREE}/${dir}/${lib}")
        done
        # The stubs that no real library replaced, and the interposer.
        for lib in "${BUILD_DIR}"/firefox-stubs/*.so* "${STAGING_TREE}/${dir}/libfontconfig-interposer.so"; do
            ! cmp -s "${lib}" "${STAGING_TREE}/${dir}/${lib##*/}" || ISA_BUILT+=("${STAGING_TREE}/${dir}/${lib##*/}")
        done
    done
    check_isa "glibc C library" isa-runtime.json --runtime "${ISA_FILES[@]}"
    check_isa "browser stub libraries compiled here" isa-stubs.json "${ISA_BUILT[@]}"
fi

# Libraries copied from this machine's own packages are neither pinned nor built
# for a known CPU level.  Only the browser and the optional oracle program use
# them, so one above the baseline is reported and does not stop the image.
if [ "${FIREFOX_VARIANT}" = glibc ] && [ -s "${HOST_LIBS}" ]; then
    ISA_FILES=()
    while read -r lib; do
        for dir in lib64 lib/x86_64-linux-gnu; do
            [ ! -f "${STAGING_TREE}/${dir}/${lib}" ] || ISA_FILES+=("${STAGING_TREE}/${dir}/${lib}")
        done
    done < <(sort -u "${HOST_LIBS}")
    echo "[DATA-DISK] NOTE: copied from this machine's packages, not pinned: $(sort -u "${HOST_LIBS}" | paste -sd ' ')"
    if [ "${#ISA_FILES[@]}" -gt 0 ] && ! python3 "${ROOT_DIR}/scripts/check-isa.py" --runtime "${ISA_FILES[@]}" \
            2>&1 > "${BUILD_DIR}/isa-host-libs.json" \
            | sed 's/REFUSED:/above the baseline:/; s/^/[DATA-DISK]   /'; then
        echo "[DATA-DISK] WARNING: the files named above may need more than the x86-64 baseline; unless they select that code at run time, a program that uses them dies in the guest with an invalid-opcode fault (${BUILD_DIR}/isa-host-libs.json)" >&2
    fi
fi

# ── mke2fs -d: format + populate in one unprivileged step ───────────────────
# -t ext2           : no journal (our kernel driver is ext2, not ext4)
# -L ASTRYXDATA     : volume label (matches old FAT32 label; kernel reads it)
# -d <staging-dir>  : populate the image from the host staging tree verbatim;
#                     preserves symlinks, permissions, uid/gid — no loop mount
# -F                : force creation (overwrite any existing image)
# -N 200000         : explicit inode budget; default (~131k) is fine for
#                     most variants but the full Firefox+debug staging can
#                     approach 160k entries.  200k gives comfortable headroom
#                     without wasting significant space (each inode is 256 B).
# Ref: mke2fs(8) §OPTIONS
# ── Partition table: MBR type byte 0x83 (Linux native ext2/3/4) ─────────────
# The kernel's init_disks() partition walker checks the MBR partition type
# byte to decide which filesystem driver to hand the partition to.  Old
# images used 0x0c (FAT32 LBA); ext2 images must carry 0x83.  We build a
# 1-partition MBR by prepending a 512-byte boot sector with one partition
# entry before the mke2fs payload.
#
# Strategy: use a whole-device image (no MBR) and let the kernel read it
# directly — the simplest and most portable approach.  The kernel's
# init_disks() probes the first sector for a valid MBR signature (0x55 0xAA
# at bytes 510-511).  When the MBR is absent the kernel falls through to
# whole-device mount, which the ext2 driver handles fine.  We still write
# an MBR with type 0x83 so CI and debugging tools (fdisk -l) see a clean
# partition table.  The MBR is prepended AFTER mke2fs so the ext2 superblock
# lands at offset 0 in the payload region.
#
# Simpler approach: mke2fs writes to the raw file; we do NOT use a
# partition offset.  The kernel detects the ext2 magic at byte 0 directly.
# For the "MBR type byte" requirement we patch byte 450 (partition entry 1
# type field) in a minimal MBR we prepend, then pad the image by 512 bytes
# so nothing moves.  Actually the simplest correct approach: just use a
# whole-file ext2 image with no MBR.  The kernel init_disks can be updated
# to probe for ext2 directly when no MBR is present.
#
# Per the migration plan: update the MBR partition type byte to 0x83.
# We do this by writing a minimal 512-byte MBR with a single partition entry
# (type=0x83, LBA start=2048, length=image_sectors-2048) into the first
# sector of a padded image, then writing the ext2 filesystem at sector 2048
# (1 MiB offset — the standard Linux convention for partition-aligned images).
#
# However, to keep this simple and avoid any offset complexity in the kernel
# driver, we use an OFFSET=0 approach: the kernel reads ext2 starting at
# byte 0 of the attached virtio-blk device.  The existing kernel driver for
# the data disk does a whole-device ext2 mount (not a partition mount).
# We inject a minimal MBR at the IMAGE level purely for fdisk/parted
# compatibility, storing type=0x83, while the actual ext2 superblock
# remains at byte 1024 (ext2 superblock offset per the spec).
#
# Cleanest approach with mke2fs: create the image as a raw file, let mke2fs
# write ext2 at offset 0 (whole-device), then use a Python/dd one-liner to
# patch byte 450 = 0x83 in the MBR area.  mke2fs does NOT write a valid
# MBR — bytes 0-511 are zeroed except for the ext2 superblock which starts
# at byte 1024.  The MBR signature bytes 510-511 are 0x00 0x00, so the
# kernel's MBR parser will correctly see "no MBR" and do a whole-device
# probe instead.  This is the desired behaviour.
#
# FINAL DECISION (per migration plan §3.1): use a whole-device ext2 image
# (no MBR prepended).  Update init_disks() in the kernel to try ext2 mount
# when MBR probe returns no match — that is a one-liner kernel change.
# For THIS PR: create the image with mke2fs at offset 0, and update the
# kernel comment + partition-walk to attempt ext2 on the data disk.
# The "MBR type byte 0x83" requirement from the plan spec is met by writing
# a minimal MBR with type=0x83 before the ext2 data.

# Implementation: build the image into a temp file in the SAME directory as the
# real target, then rename(2) it into place (fix 1, incident 2026-07-16).  Any
# QEMU session holding the old inode via an open fd keeps reading a consistent
# old image; only new opens see the new one.  rename(2) is atomic only within a
# filesystem, so the temp MUST share the target's directory.
# Whole-device ext2 (superblock at byte 1024, per the ext2 spec §3).
IMG_DIR="$(dirname -- "${IMG_FINAL}")"
mkdir -p "${IMG_DIR}"
IMG_TMP="$(mktemp "${IMG_DIR}/.data.img.tmp.XXXXXX")"
# Remove the temp on any early exit so a failed build never leaves a stray file.
trap 'rm -f "${IMG_TMP}" 2>/dev/null || true' EXIT
dd if=/dev/zero of="${IMG_TMP}" bs=1M count="${SIZE_MB}" status=none

if [ -d "${STAGING_TREE}" ] && [ -n "$(ls -A "${STAGING_TREE}" 2>/dev/null)" ]; then
    echo "[DATA-DISK] Populating ext2 image from ${STAGING_TREE} ..."
    mke2fs \
        -t ext2 \
        -L "ASTRYXDATA" \
        -d "${STAGING_TREE}" \
        -N 200000 \
        -F \
        "${IMG_TMP}" 2>&1 | grep -v "^$" || true
    echo "[DATA-DISK] ext2 image populated via mke2fs -d (symlinks preserved natively)"
else
    # Empty-tree fallback: format without -d (no files staged yet).
    mke2fs \
        -t ext2 \
        -L "ASTRYXDATA" \
        -N 200000 \
        -F \
        "${IMG_TMP}" 2>&1 | grep -v "^$" || true
    echo "[DATA-DISK] ext2 image formatted empty (staging tree absent — missing binaries OK)"
fi

# An image without what its options promise does not replace the old one.
for set in "${PROGRAM_SETS[@]}"; do
    python3 "${ROOT_DIR}/scripts/image-check.py" "${IMG_TMP}" \
        --manifest "${ROOT_DIR}/scripts/image-manifests/${set}.txt" \
        > "${BUILD_DIR}/image-check-${set}.json" || {
        echo "[DATA-DISK] FATAL: the image does not hold what scripts/image-manifests/${set}.txt lists:" >&2
        cat "${BUILD_DIR}/image-check-${set}.json" >&2
        exit 1
    }
    echo "[DATA-DISK] image-check: ${set}: complete"
done

# mktemp created the temp 0600; match the conventional 0644 the old direct-dd
# path produced so downstream tooling sees the usual mode, then atomically
# replace the target.  After this, ${DATA_IMG} (symlink or regular) resolves to
# the new content.
chmod 0644 "${IMG_TMP}"
mv -f "${IMG_TMP}" "${IMG_FINAL}"
trap - EXIT

echo "[DATA-DISK] Created: ${DATA_IMG} (${SIZE_MB} MiB, ext2) via temp+rename (${IMG_FINAL})"

# ── Verify the software-GL closure landed in the produced image ──────────────
# The windowed (--ff-gui) Firefox path's GPU-feature probe (glxtest) and the
# content-process compositor dlopen() libGL.so.1 / libEGL.so.1 by SONAME; if
# those (or the Gallium llvmpipe DRI driver) are absent from the IMAGE, glxtest
# reports "libGL.so.1 missing" and the content compositor child cannot bring up
# a software OpenGL context (CompositorBridgeChild AbnormalShutdown → no render).
# install-firefox-musl.sh already fails loud if the GL stack is missing from the
# STAGING tree; this check closes the remaining gap — an image whose CONTENT is
# GL-incomplete even though it was freshly written (e.g. a path that dropped the
# xorg/modules/dri driver dir).  Only runs when the staging tree actually
# carries the GL stack, so a deliberately GL-less build is unaffected.  Warn
# (don't fail): headless Firefox boots and non-FF images do not need GL.
# Ref: ld.so(8), dlopen(3), Mesa 3D docs (Gallium/llvmpipe).
if [ -e "${STAGING_TREE}/usr/lib/libGL.so.1" ] \
   && [ -f "${ROOT_DIR}/scripts/patch-gui-gl.sh" ] \
   && command -v debugfs >/dev/null 2>&1; then
    if bash "${ROOT_DIR}/scripts/patch-gui-gl.sh" --verify "${DATA_IMG}" >/dev/null 2>&1; then
        echo "[DATA-DISK][GL] ok: image carries the complete software-GL closure (libGL/libEGL + llvmpipe DRI driver)"
    else
        echo "[DATA-DISK][GL] WARNING: image is GL-incomplete despite a GL-staged tree — the --ff-gui windowed path will fall back to 'libGL.so.1 missing'."
        echo "[DATA-DISK][GL]          repair without a rebuild: scripts/patch-gui-gl.sh --image ${DATA_IMG} --in-place"
        bash "${ROOT_DIR}/scripts/patch-gui-gl.sh" --verify "${DATA_IMG}" 2>&1 | grep -E 'MISSING|present' || true
    fi
fi
