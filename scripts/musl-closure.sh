#!/usr/bin/env bash
#
# musl-closure.sh — sourced by the install-*.sh scripts that stage Alpine programs:
# copies the shared libraries a program needs, and those they need in turn, from an
# Alpine rootfs into the staging tree.
#
#   LOG_TAG=NAME; . scripts/musl-closure.sh
#   walk_dt_needed_closure LABEL FILE...
#
# Expects ROOTFS, DISK_DIR, DISK_USR_LIB, DISK_LIB and LOG_TAG to be set.  A library
# keeps the directory it has in the rootfs (/usr/lib or /lib), which is where musl's
# dynamic linker looks.  The C library itself is not copied.
#
# Ref: ELF gABI, "Shared Object Dependencies".
#
declare -A STAGED_SOS

resolve_in_rootfs() {
    local soname="$1"
    for d in usr/lib lib; do
        if [ -e "${ROOTFS}/${d}/${soname}" ]; then
            echo "${ROOTFS}/${d}/${soname}"
            return 0
        fi
    done
    return 1
}

stage_one_so() {
    local soname="$1" src_path="$2"
    local real_path real_name dest_dir
    real_path="$(readlink -f "${src_path}")"
    real_name="$(basename "${real_path}")"
    case "${src_path}" in
        "${ROOTFS}/usr/lib/"*) dest_dir="${DISK_USR_LIB}" ;;
        "${ROOTFS}/lib/"*)     dest_dir="${DISK_LIB}" ;;
        *)                     dest_dir="${DISK_USR_LIB}" ;;
    esac
    cp -fL "${real_path}" "${dest_dir}/${soname}"
    if [ "${soname}" != "${real_name}" ]; then
        cp -fL "${real_path}" "${dest_dir}/${real_name}"
    fi
    STAGED_SOS["${soname}"]=1
    STAGED_SOS["${real_name}"]=1
    local size; size="$(stat -c%s "${dest_dir}/${soname}")"
    echo "[${LOG_TAG}]   staged ${dest_dir#${DISK_DIR}}/${soname}$([ "${soname}" != "${real_name}" ] && echo " (+${real_name})") (${size} bytes)"
}

walk_dt_needed_closure() {
    local label="$1"; shift
    local -a queue=("$@")
    local -A visited
    for r in "${queue[@]}"; do visited["$(readlink -f "${r}")"]=1; done
    local total=0 skipped=0 missing=0
    while [ ${#queue[@]} -gt 0 ]; do
        local cur="${queue[0]}"
        queue=("${queue[@]:1}")
        while IFS= read -r dep; do
            [ -z "${dep}" ] && continue
            # Not a pipe into `grep -q`: that ends early, and under pipefail the
            # SIGPIPE it causes now and then turned "skip" into "copy".
            case "${dep}" in
                libc.musl-x86_64.so.1|ld-musl-x86_64.so.1) skipped=$((skipped + 1)); continue ;;
            esac
            [ -n "${STAGED_SOS[${dep}]:-}" ] && continue
            local resolved
            if ! resolved="$(resolve_in_rootfs "${dep}")"; then
                echo "[${LOG_TAG}]   MISSING dep: ${dep} (no copy in rootfs)"
                missing=$((missing + 1))
                STAGED_SOS["${dep}"]=1
                continue
            fi
            local real_resolved
            real_resolved="$(readlink -f "${resolved}")"
            if [ -n "${visited[${real_resolved}]:-}" ]; then continue; fi
            visited["${real_resolved}"]=1
            stage_one_so "${dep}" "${resolved}"
            queue+=("${real_resolved}")
            total=$((total + 1))
        done < <(readelf -d "${cur}" 2>/dev/null \
                 | awk -F'[][]' '/NEEDED/ {print $2}')
    done
    echo "[${LOG_TAG}] [${label}] closure: ${total} staged, ${skipped} skipped (base musl), ${missing} missing"
}
