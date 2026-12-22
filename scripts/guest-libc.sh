#!/usr/bin/env bash
#
# guest-libc.sh — the C libraries that code for the guest is linked with.
#
# The guest CPU is the x86-64 psABI's baseline level.  A distribution may build
# its own packages for a higher level, so nothing from the build machine's
# packages is linked into a guest program: the host compiler only compiles, with
# -march=x86-64, and everything it links comes from scripts/upstream.lock.
#
#   guest-libc.sh cc musl|glibc OUT SRC [CFLAGS...]
#                              compile one C file for the guest.
#       musl   static; start files and libc.a built from the pinned musl source.
#              Nothing else: -nostdlib leaves out the compiler's crtbegin/crtend
#              and libgcc, which C code on musl does not need.  A program that
#              does need one of them fails to link.
#       glibc  dynamic PIE; start files, libc and compiler run-time objects from
#              the pinned Ubuntu 24.04 packages (glibc 2.39).
#   guest-libc.sh sysroot musl|glibc
#                              print the directory that holds that library
#
# Libraries are cached in ~/.cache/astryxos-guest-libc (or
# $ASTRYXOS_GUEST_LIBC_CACHE).  A tree's name is a hash of what it was made from:
# the locked files and, for musl, the flags, the build script and the compiler
# version.  On every use the downloads are checked against the lock, and the tree
# against the manifest written when it was made.
#
# Escape: ASTRYXOS_GUEST_ALLOW_HOST_LIBC=1 makes `cc` use the host's C library
# and start files instead, with a warning.  It is for a machine that cannot fetch
# or build the pinned ones; create-data-disk.sh still checks the result's
# instructions.  It does not change what `sysroot` returns, so the glibc run-time
# files on an image are always the pinned ones.
#
# Exit status: 0 ok; 1 the program does not compile; 2 usage; 3 refused (the
# pinned library cannot be fetched, verified or built).
#
set -euo pipefail

SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CACHE="${ASTRYXOS_GUEST_LIBC_CACHE:-${HOME}/.cache/astryxos-guest-libc}"
BASELINE="-march=x86-64 -mtune=generic"
MUSL_CFLAGS="-O2 -fno-stack-protector ${BASELINE}"

HINT="The C library files on an image are always the pinned ones; there is no way around this step."
log() { echo "[guest-libc] $*" >&2; }
refuse() {
    log "REFUSED: $*"
    log "  ${HINT}"
    exit 3
}

# manifest DIR — every path in DIR: files by content, links by target
manifest() {
    (cd "$1" && find . ! -type d ! -path ./.manifest -printf '%y %p %l\n' | LC_ALL=C sort \
        && find . -type f ! -path ./.manifest -print0 | LC_ALL=C sort -z | xargs -0 sha256sum)
}

# cached_tree NAME KEY COMMAND... — print the directory of the tree made from
# KEY, running COMMAND... DIR to fill it unless a verified one is there.  Callers
# test the result, which turns `set -e` off in here: every step is checked.
cached_tree() {
    local dir tmp name="$1" key="$2"; shift 2
    dir="${CACHE}/${name}-$(sha256sum <<<"${key}" | cut -c1-16)"
    mkdir -p "${CACHE}" && : > "${dir}.lock" || refuse "${name}: cannot write to ${CACHE}"
    exec 9>"${dir}.lock"        # worktrees share the cache
    flock 9 || refuse "${name}: cannot lock ${dir}.lock"
    if [ -d "${dir}" ]; then
        if manifest "${dir}" | cmp -s - "${dir}/.manifest"; then
            log "${name}: using ${dir} (verified)"
            echo "${dir}"
            return
        fi
        log "${name}: ${dir} does not match its manifest: making it again"
    fi
    log "${name}: making ${dir}"
    tmp="$(mktemp -d "${dir}.tmp.XXXXXX")" || refuse "${name}: cannot write to ${CACHE}"
    if ! "$@" "${tmp}" >&2; then
        rm -rf "${tmp}"
        refuse "${name}: the pinned C library cannot be built (see above)"
    fi
    if ! manifest "${tmp}" > "${tmp}/.manifest" || ! rm -rf "${dir}" || ! mv "${tmp}" "${dir}"; then
        rm -rf "${tmp}"
        refuse "${name}: cannot store ${dir}"
    fi
    echo "${dir}"
}

unpack_debs() {     # DEB... DIR
    local dir="${*: -1}" deb
    for deb in "${@:1:$#-1}"; do
        dpkg-deb -x "${deb}" "${dir}" || return 1
    done
    rm -rf "${dir}/usr/share"
    # What the distribution's base system provides, and libc.so's paths need.
    ln -s usr/lib "${dir}/lib" && ln -s usr/lib64 "${dir}/lib64"
}

# locked SET — the verified files of a set in scripts/upstream.lock, one per line
locked() {
    python3 "${SCRIPTS}/upstream-fetch.py" get-set "$1" --cache "${CACHE}/downloads" --paths \
        || refuse "$1: the pinned files are not available (see above)"
}

sysroot() {
    local files key
    files="$(locked "guest-$1")" || exit $?
    mapfile -t files <<<"${files}"
    key="$(cat "${files[@]}" | sha256sum)"
    if [ "$1" = musl ]; then
        key+="$(echo; echo "${MUSL_CFLAGS}"; sha256sum < "${SCRIPTS}/build-musl.sh"; gcc --version | head -1)"
        cached_tree musl "${key}" bash "${SCRIPTS}/build-musl.sh" \
            --cflags "${MUSL_CFLAGS}" --source "${files[0]}" --prefix
    else
        cached_tree glibc "${key}" unpack_debs "${files[@]}"
    fi
}

cc_musl() {         # OUT SRC [CFLAGS...]
    local dir out="$1" src="$2"; shift 2
    dir="$(sysroot musl)" || exit $?
    # shellcheck disable=SC2086
    gcc -O2 ${BASELINE} "$@" -static -no-pie -nostdlib \
        -nostdinc -isystem "${dir}/include" -isystem "$(gcc -print-file-name=include)" \
        -o "${out}" "${dir}/lib/crt1.o" "${dir}/lib/crti.o" "${src}" \
        "${dir}/lib/libc.a" "${dir}/lib/crtn.o"
}

cc_glibc() {        # OUT SRC [CFLAGS...]
    local dir lib rt out="$1" src="$2"; shift 2
    dir="$(sysroot glibc)" || exit $?
    lib="${dir}/usr/lib/x86_64-linux-gnu" rt="${dir}/usr/lib/gcc/x86_64-linux-gnu/13"
    # shellcheck disable=SC2086
    gcc -O2 ${BASELINE} "$@" -fPIE -pie -nostdlib --sysroot="${dir}" \
        -nostdinc -isystem "$(gcc -print-file-name=include)" \
        -isystem "${dir}/usr/include/x86_64-linux-gnu" -isystem "${dir}/usr/include" \
        -o "${out}" "${lib}/Scrt1.o" "${lib}/crti.o" "${rt}/crtbeginS.o" "${src}" \
        -L"${lib}" -lc "${rt}/libgcc.a" "${rt}/crtendS.o" "${lib}/crtn.o"
}

cc_host() {         # musl|glibc OUT SRC [CFLAGS...]
    local cc=gcc link="" out="$2" src="$3"
    if [ "$1" = musl ]; then
        link="-static -no-pie"
        cc="$(command -v x86_64-linux-musl-gcc || command -v musl-gcc)" \
            || refuse "no musl compiler on this machine (install musl-tools)"
    fi
    shift 3
    log "WARNING: HOST C LIBRARY: ${out##*/} is linked by ${cc} with this machine's own C library, because ASTRYXOS_GUEST_ALLOW_HOST_LIBC is set; this image is not reproducible"
    # shellcheck disable=SC2086
    "${cc}" -O2 ${BASELINE} "$@" ${link} -o "${out}" "${src}"
}

usage() { echo "usage: $0 cc musl|glibc OUT SRC [CFLAGS...] | sysroot musl|glibc" >&2; exit 2; }
case "${2:-}" in musl|glibc) ;; *) usage ;; esac
case "$1" in
    sysroot) sysroot "$2" ;;
    cc)
        [ $# -ge 4 ] || usage
        shift
        case "${ASTRYXOS_GUEST_ALLOW_HOST_LIBC:-0}" in
            1|true)
                HINT="ASTRYXOS_GUEST_ALLOW_HOST_LIBC is set, so this machine's own compiler is needed."
                cc_host "$@" ;;
            *)
                HINT="To link the test programs with this machine's own C library instead, set ASTRYXOS_GUEST_ALLOW_HOST_LIBC=1"
                "cc_$1" "${@:2}" ;;
        esac ;;
    *) usage ;;
esac
