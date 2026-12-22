#!/usr/bin/env bash
#
# install-glibc.sh — Stage the pinned glibc run-time files into build/disk/lib64
# and build/disk/lib/x86_64-linux-gnu/ for inclusion on the AstryxOS data disk.
#
# Usage:
#   ./scripts/install-glibc.sh [--force]    # --force is accepted, and is the same
#   ./scripts/install-glibc.sh --check      # change nothing; after every other
#         # step, are the staged files still the pinned ones, and can every other
#         # library in those directories load with them?
#
# The files are those of the Ubuntu 24.04 packages in scripts/upstream.lock (set
# guest-glibc: glibc 2.39, libgcc_s, libstdc++), unmodified; scripts/guest-libc.sh
# fetches and verifies them.  The build machine's own glibc is never used: it may
# be built for a newer CPU than the guest has.  A file that differs from the
# pinned one, e.g. left from an older build, is replaced.
#
# Libraries built on or copied from the build machine (install-fonts-real.sh,
# install-dbus-real.sh, install-oracle.sh, the Firefox stubs) run on this glibc,
# so they must not need a symbol version that it lacks: the dynamic linker would
# not load them.  --check refuses such a library.  Escape:
# ASTRYXOS_GUEST_ALLOW_NEWER_HOST_LIBS=1 turns that refusal into a warning, for an
# image that is not used to run the browser.
#
# Exit status: 3 when the pinned files cannot be fetched or verified, or --check
# refuses.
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

DIRS=("${DISK}/lib/x86_64-linux-gnu" "${DISK}/lib64")

refuse() { echo "[glibc] REFUSED: $*" >&2; exit 3; }

# missing_versions FILE... — "LIBRARY needs VERSION of FILE" for each symbol
# version that a library requires from another of the FILEs, which does not define
# it.  A reference marked weak is not required (ELF symbol versioning, VER_FLG_WEAK).
missing_versions() {
    LC_ALL=C readelf -VW "$@" | awk '
        /^File: /                    { path = substr($0, 7); name = path; sub(/.*\//, "", name) }
        /^Version [a-z]+ section/    { section = $2 }
        section == "definition" && / Name: / { split($0, a, / Name: /); has[name, a[2]] = 1; defines[name] = 1 }
        section == "needs" && / File: /      { split($0, a, / File: /); split(a[2], b, " "); from = b[1] }
        section == "needs" && / Name: / && !/WEAK/ {
            split($0, a, / Name: /); split(a[2], b, " ")
            lib[++n] = path; file[n] = from; want[n] = b[1]
        }
        END {
            if (!defines["libc.so.6"]) { print "cannot read the versions of libc.so.6"; exit 1 }
            for (i = 1; i <= n; i++)
                if (defines[file[i]] && !((file[i], want[i]) in has))
                    print lib[i] " needs " want[i] " of " file[i]
        }'
}

if [ "${1:-}" = --check ]; then
    for dir in "${DIRS[@]}"; do
        FILES=()
        for soname in "${LIBS[@]}"; do
            cmp "${SRC}/${soname}" "${dir}/${soname}" >&2 \
                || refuse "${dir}/${soname} is missing or is not the pinned file: a later step replaced it"
            FILES+=("${dir}/${soname}")
        done
        for lib in "${dir}"/*.so*; do
            [ -L "${lib}" ] || [[ " ${LIBS[*]} " == *" ${lib##*/} "* ]] || FILES+=("${lib}")
        done
        MISSING="$(missing_versions "${FILES[@]}")" \
            || refuse "cannot read the symbol versions of the libraries in ${dir} (readelf, see above) ${MISSING}"
        [ -n "${MISSING}" ] || continue
        case "${ASTRYXOS_GUEST_ALLOW_NEWER_HOST_LIBS:-0}" in
            1|true)
                echo "[glibc] WARNING: ASTRYXOS_GUEST_ALLOW_NEWER_HOST_LIBS is set: these will not load in the guest:" >&2
                echo "${MISSING}" >&2 ;;
            *)
                echo "${MISSING}" >&2
                refuse "the libraries above will not load with the pinned glibc: this machine's packages are too new for them.  For an image that is not used to run the browser, set ASTRYXOS_GUEST_ALLOW_NEWER_HOST_LIBS=1" ;;
        esac
    done
    echo "[glibc] The ${#LIBS[@]} staged C library files are the pinned ones, in both directories"
    exit 0
fi

for dir in "${DIRS[@]}"; do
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
