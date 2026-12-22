#!/usr/bin/env bash
#
# install-busybox-cli.sh — Stage Alpine's statically-linked busybox-static
# (1.36.1) into the AstryxOS data-disk staging tree as `/bin/busybox`, with
# /bin/sh and the other applet links, plus the /etc files a console session
# needs.  /sbin/init is linked only on request, see below.
#
# Why busybox-static?
# -------------------
# Single, self-contained, statically-linked ELF (~1 MB stripped, no
# ld-musl involvement, no DT_NEEDED entries).  Provides ~400 standard
# CLI applets (ls, cat, sh, echo, uname, du, wget, ...) selected via
# argv[0] or argv[1] (the BusyBox multi-call dispatch).  This is the
# narrowest possible AstryxOS-kernel proof for "can we run a real
# Linux CLI binary end-to-end" — no dynamic linker, no PLT/GOT, no
# TLS surprises, just the static ELF loader, syscalls, and brk/mmap.
#
# What this script does
# ---------------------
#
#   1. Reuses the shared Alpine rootfs created by install-firefox-musl.sh
#      at ~/.cache/astryxos-firefox-musl/rootfs/ — adds the
#      `busybox-static` package via apk-static if /bin/busybox.static is
#      not already present.  No second Alpine bootstrap.
#   2. Stages the static binary at build/disk/bin/busybox (the path the
#      existing test_runner::test_busybox_basic and the new
#      busybox-test / wget-test feature paths both consult).
#   3. Seeds build/disk/etc/os-release with an AstryxOS identifier so
#      `busybox cat /etc/os-release` produces deterministic output.
#   4. Links every applet to the binary where `busybox --list-full` places it
#      (bin/sh, usr/bin/vi, ...).  A program another package staged under the
#      same name stays.
#   5. Writes /etc/inittab, /etc/init.d/rcS, /etc/profile, /etc/passwd and
#      /etc/group, so that an ordinary boot ends in a shell on the console.
#
# /sbin/init
# ----------
# An ordinary boot runs the image's /sbin/init if there is one.  busybox init
# starts its children with vfork(2) and waits with rt_sigtimedwait(2); should
# one of them fail, it runs on but never starts a shell, and the kernel does not
# notice.  So the link is made only with ASTRYXOS_BUSYBOX_INIT=1 in the
# environment (which create-data-disk.sh passes on); without it the kernel keeps
# /bin/sh running.  `qemu-harness.py boot-check --expect init` checks both calls.
#
# Idempotent.  Pass --force to refresh the rootfs entry and restage.
#
# References (public)
#   - BusyBox upstream: https://busybox.net/
#   - Alpine busybox-static package:
#     https://pkgs.alpinelinux.org/package/v3.20/main/x86_64/busybox-static
#   - FHS 3.0 section 3.4 (/bin/sh):
#     https://refspecs.linuxfoundation.org/FHS_3.0/
#   - os-release spec:
#     https://www.freedesktop.org/software/systemd/man/os-release.html
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="${ROOT_DIR}/build"
DISK_DIR="${BUILD_DIR}/disk"
DISK_BIN="${DISK_DIR}/bin"
DISK_ETC="${DISK_DIR}/etc"

# Shared Alpine rootfs — see install-firefox-musl.sh + install-xeyes.sh
CACHE_DIR="${HOME}/.cache/astryxos-firefox-musl"
APK_STATIC="${CACHE_DIR}/apk-tools/sbin/apk.static"
ROOTFS="${CACHE_DIR}/rootfs"
ALPINE_KEYS="${ROOTFS}/etc/apk/keys"

FORCE=false
for arg in "$@"; do
    case "${arg}" in
        --force) FORCE=true ;;
        -h|--help) sed -n '2,50p' "$0"; exit 0 ;;
    esac
done

# ── Sanity: the shared Alpine rootfs must exist ──────────────────────────────
if [ ! -x "${APK_STATIC}" ] || [ ! -d "${ROOTFS}" ] || [ ! -d "${ALPINE_KEYS}" ]; then
    echo "[BUSYBOX-CLI] ERROR: shared Alpine rootfs not present at ${CACHE_DIR}"
    echo "[BUSYBOX-CLI]        Run scripts/install-firefox-musl.sh first to bootstrap."
    exit 1
fi

# ── Step 1: install busybox-static into the shared rootfs (idempotent) ───────
BB_STATIC="${ROOTFS}/bin/busybox.static"
# Installs the locked package set (scripts/upstream.lock) from verified files;
# does nothing when exactly those versions are already in the rootfs.
# The rootfs is Firefox's: after a --latest build it is not locked either.
LATEST=""
case "${ASTRYXOS_FIREFOX_ALLOW_LATEST:-0}" in 1|true) LATEST="--latest" ;; esac
python3 "${ROOT_DIR}/scripts/upstream-fetch.py" apk-add \
    --set busybox-cli --root "${ROOTFS}" --cache "${CACHE_DIR}/apks" --no-scripts \
    $([ "${FORCE}" = true ] && echo --force --refresh) ${LATEST} \
    busybox-static 2>&1 | sed 's/^/[BUSYBOX-CLI]   /'

if [ ! -x "${BB_STATIC}" ]; then
    echo "[BUSYBOX-CLI] ERROR: ${BB_STATIC} still missing after apk add"
    exit 1
fi

# Sanity: verify the binary really is statically linked.  If a future
# Alpine release ships a dynamically-linked busybox-static (would be a
# packaging bug) the kernel test path would fail with ENOENT on
# ld-musl, not on a missing applet, and the failure mode would be
# confusing.  Detect at staging time instead.
if ! file "${BB_STATIC}" 2>/dev/null | grep -q 'statically linked'; then
    echo "[BUSYBOX-CLI] ERROR: ${BB_STATIC} is not statically linked:"
    file "${BB_STATIC}" 2>&1 | sed 's/^/[BUSYBOX-CLI]   /'
    exit 1
fi

# ── Step 2: stage as build/disk/bin/busybox ──────────────────────────────────
mkdir -p "${DISK_BIN}" "${DISK_ETC}"

cp -fL "${BB_STATIC}" "${DISK_BIN}/busybox"
chmod +x "${DISK_BIN}/busybox"
echo "[BUSYBOX-CLI] Staged /bin/busybox ($(stat -c%s "${DISK_BIN}/busybox") bytes, statically linked)"

# ── Step 3: seed /etc/os-release ─────────────────────────────────────────────
# `busybox cat /etc/os-release` is one of the demo applets; staging a
# deterministic file makes the captured stdout comparison deterministic.
# Format per freedesktop.org os-release(5).
cat > "${DISK_ETC}/os-release" <<'EOF'
NAME="AstryxOS"
ID=astryxos
VERSION_ID=demo
PRETTY_NAME="AstryxOS (demo)"
HOME_URL="https://example.org/astryxos"
EOF
echo "[BUSYBOX-CLI] Seeded /etc/os-release ($(stat -c%s "${DISK_ETC}/os-release") bytes)"

# ── Step 4: /bin/sh and the other applet links ───────────────────────────────
# The shell looks up `ls` in PATH like any other program, so the names must
# exist.  The targets are absolute guest paths.  On the build host they name the
# host's own /bin/busybox, so a script that stages a program under one of these
# names must replace the link and not write through it (cp --remove-destination).
WANT_INIT=false
case "${ASTRYXOS_BUSYBOX_INIT:-0}" in 1|true) WANT_INIT=true ;; esac
APPLETS="$("${DISK_BIN}/busybox" --list-full)" || {
    echo "[BUSYBOX-CLI] ERROR: '${DISK_BIN}/busybox --list-full' failed"; exit 1; }
LINKS=0
for applet in ${APPLETS}; do
    link="${DISK_DIR}/${applet}"
    # Only a missing name or our own older link, never another package's program.
    if [ -L "${link}" ]; then
        [ "$(readlink "${link}")" = /bin/busybox ] || continue
    elif [ -e "${link}" ]; then
        continue
    fi
    if [ "${applet}" = sbin/init ] && [ "${WANT_INIT}" = false ]; then
        rm -f "${link}"     # our own, from an earlier run that asked for it
        continue
    fi
    mkdir -p "${link%/*}"
    ln -sfn /bin/busybox "${link}"
    LINKS=$((LINKS + 1))
done
REQUIRED="bin/sh"
[ "${WANT_INIT}" = false ] || REQUIRED="bin/sh sbin/init"
for name in ${REQUIRED}; do
    if [ ! -L "${DISK_DIR}/${name}" ] && [ ! -e "${DISK_DIR}/${name}" ]; then
        echo "[BUSYBOX-CLI] ERROR: this busybox has no ${name}"; exit 1
    fi
done
echo "[BUSYBOX-CLI] Linked ${LINKS} applets to /bin/busybox (/sbin/init: ${WANT_INIT})"

# ── Step 5: what a console session needs in /etc ─────────────────────────────
# The kernel makes the guest's /etc name these files (kernel/src/init/mod.rs).
# inittab(5), busybox form: <terminal>:<ignored>:<action>:<command>.  An empty
# terminal is the console init was given; '-' in front makes a login shell.
cat > "${DISK_ETC}/inittab" <<'EOF'
::sysinit:/etc/init.d/rcS
::respawn:-/bin/sh
EOF
mkdir -p "${DISK_ETC}/init.d"
cat > "${DISK_ETC}/init.d/rcS" <<'EOF'
#!/bin/sh
# Run once by init, before the console shell (/etc/inittab).
. /etc/profile
[ "$PATH" ] && [ "$HOME" = /root ] && [ "$TERM" = linux ] || exit 1
echo "session started" > /tmp/session-started
[ "$(cat /tmp/session-started)" = "session started" ] || exit 1
# init ignores this status.  The kernel log shows how a process ended but not
# what it printed: `qemu-harness.py boot-check` takes 42 as the mark of a
# session that got through the lines above.
exit 42
EOF
chmod 755 "${DISK_ETC}/init.d/rcS"
cat > "${DISK_ETC}/profile" <<'EOF'
export PATH=/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/root
export TERM=linux
EOF
# An sshd staging run writes its own passwd and group, with root's home in the
# same place; keep those.
if ! grep -qs '^root:[^:]*:0:0:[^:]*:/root:/bin/sh$' "${DISK_ETC}/passwd"; then
    cat > "${DISK_ETC}/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
user:x:1000:1000:user:/home/user:/bin/sh
nobody:x:65534:65534:nobody:/:/bin/false
EOF
    cat > "${DISK_ETC}/group" <<'EOF'
root:x:0:
user:x:1000:
nogroup:x:65534:
EOF
fi
echo "[BUSYBOX-CLI] Wrote /etc/inittab, init.d/rcS, profile, passwd, group"

echo "[BUSYBOX-CLI] Done.  Re-run scripts/create-data-disk.sh --force to refresh data.img."
