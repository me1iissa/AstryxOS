#!/usr/bin/env bash
#
# install-glibc.sh — Stage the pinned glibc run-time files into build/disk/lib64
# and build/disk/lib/x86_64-linux-gnu/ for inclusion on the AstryxOS data disk.
#
# Usage:
#   ./scripts/install-glibc.sh [--force]    # --force is accepted, and is the same
#
# The files are those of the Ubuntu 24.04 packages in scripts/upstream.lock (set
# guest-glibc: glibc 2.39, libgcc_s, libstdc++), unmodified; scripts/guest-libc.sh
# fetches and verifies them.  The build machine's own glibc is never used: it may
# be built for a newer CPU than the guest has.  A file that differs from the
# pinned one, e.g. left from an older build, is replaced.
#
# Libraries built on or copied from the build machine (install-fonts-real.sh,
# install-dbus-real.sh, install-oracle.sh, the Firefox stubs) run on this glibc,
# so they must not need a symbol version newer than GLIBC_2.39;
# create-data-disk.sh warns about one that does.
#
# Exit status: 3 when the pinned files cannot be fetched or verified.
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# BUILD_DIR is overridable via ASTRYXOS_BUILD_DIR so an isolated variant build
# (create-data-disk.sh --build-dir) stages into that root instead of build/.
DISK="${ASTRYXOS_BUILD_DIR:-${ROOT_DIR}/build}/disk"

LIBS=(
    ld-linux-x86-64.so.2
    libc.so.6
    libm.so.6
    libpthread.so.0
    libdl.so.2
    librt.so.1
    libresolv.so.2
    libstdc++.so.6
    libgcc_s.so.1
)

SRC="$(bash "${ROOT_DIR}/scripts/guest-libc.sh" sysroot glibc)/usr/lib/x86_64-linux-gnu"

for dir in "${DISK}/lib/x86_64-linux-gnu" "${DISK}/lib64"; do
    mkdir -p "${dir}"
    for soname in "${LIBS[@]}"; do
        real="$(basename "$(readlink -f "${SRC}/${soname}")")"      # libstdc++.so.6.0.33
        # An older build may have left another version (libstdc++.so.6.0.35), or a
        # link where our file goes.
        for old in "${dir}/${soname}"*; do
            [ "${old##*/}" = "${soname}" ] || [ "${old##*/}" = "${real}" ] || rm -f "${old}"
        done
        cmp -s "${SRC}/${real}" "${dir}/${real}" \
            || cp -f --remove-destination "${SRC}/${real}" "${dir}/${real}"
        [ "${soname}" = "${real}" ] || ln -sfn "${real}" "${dir}/${soname}"
    done
    echo "[glibc] Staged ${#LIBS[@]} pinned libraries in ${dir}/"
done
