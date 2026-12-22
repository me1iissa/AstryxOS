#!/usr/bin/env bash
#
# install-program-set.sh — stage a named set of Alpine v3.20 programs, with the
# libraries and data files they need, into the data-disk staging tree.
#
#   install-program-set.sh [--force] terminal|x-apps
#
#   terminal   bash and less.  `create-data-disk.sh --terminal` first runs the
#              steps for nano, vim, htop, tmux, their terminfo entries and busybox.
#   x-apps     xterm, twm, xclock, xev, xdpyinfo, xsetroot, xmessage and the GTK 3
#              demo programs; the core X fonts with their fonts.dir, DejaVu Sans
#              Mono with the fontconfig set-up; GTK's icon theme and SVG loader.
#              `create-data-disk.sh --x-apps` first stages the musl browser and
#              afterwards builds the GSettings, MIME and pixbuf-loader indexes.
#
# What an image with a set must hold is listed in scripts/image-manifests/SET.txt;
# create-data-disk.sh checks it (scripts/image-check.py) before it publishes the
# image.  Change the two together.
#
# The packages are pinned in scripts/upstream.lock (sets program-set-terminal and
# program-set-x-apps) and installed into a cached rootfs of their own, so no other
# set's rootfs changes.
#
# References (public)
#   - fonts.dir: mkfontdir(1); font configuration: fonts-conf(5)
#   - Icon Theme Specification:
#     https://specifications.freedesktop.org/icon-theme-spec/latest/
#   - shells(5), machine-id(5)
#
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
DISK_DIR="${ROOT_DIR}/build/disk"
DISK_USR_LIB="${DISK_DIR}/usr/lib"
DISK_LIB="${DISK_DIR}/lib"
LOG_TAG=PROGRAM-SET

SET="" FORCE=()
for arg in "$@"; do
    case "${arg}" in
        --force) FORCE=(--force --refresh) ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
        *) SET="${arg}" ;;
    esac
done
case "${SET}" in
    terminal) PACKAGES=(bash less)
        PROGRAMS=(bin/bash usr/bin/less) ;;
    x-apps) PACKAGES=(xterm twm xclock xev xdpyinfo xsetroot xmessage gtk+3.0-demo
                      adwaita-icon-theme librsvg font-misc-misc font-cursor-misc font-alias
                      font-dejavu mkfontscale)
        PROGRAMS=(usr/bin/xterm usr/bin/resize usr/bin/twm usr/bin/xclock usr/bin/xev
                  usr/bin/xdpyinfo usr/bin/xsetroot usr/bin/xmessage usr/bin/gtk3-demo
                  usr/bin/gtk3-demo-application usr/bin/gtk3-icon-browser
                  usr/bin/gtk3-widget-factory) ;;
    *) echo "[${LOG_TAG}] ERROR: which set?  terminal or x-apps" >&2; exit 1 ;;
esac

CACHE_DIR="${HOME}/.cache/astryxos-programs"
ROOTFS="${CACHE_DIR}/${SET}/rootfs"
mkdir -p "${ROOTFS}"
python3 "${ROOT_DIR}/scripts/upstream-fetch.py" apk-add \
    --set "program-set-${SET}" --root "${ROOTFS}" --cache "${CACHE_DIR}/apks" --no-scripts \
    "${FORCE[@]}" "${PACKAGES[@]}" 2>&1 | sed "s/^/[${LOG_TAG}]   /"

# ── Programs and their libraries ─────────────────────────────────────────────
. "${ROOT_DIR}/scripts/musl-closure.sh"
mkdir -p "${DISK_DIR}/bin" "${DISK_DIR}/usr/bin" "${DISK_USR_LIB}" "${DISK_LIB}" "${DISK_DIR}/etc"
# For create-data-disk.sh, which warns when a later build does not ask for this set.
grep -qxs "${SET}" "${DISK_DIR}/.astryxos-program-sets" || \
    echo "${SET}" >> "${DISK_DIR}/.astryxos-program-sets"
for prog in "${PROGRAMS[@]}"; do
    # The name may be a busybox applet link: replace the link, never what it names.
    cp -L --remove-destination "${ROOTFS}/${prog}" "${DISK_DIR}/${prog}"
    chmod 755 "${DISK_DIR}/${prog}"
    walk_dt_needed_closure "${prog##*/}" "${ROOTFS}/${prog}"
done

# stage_tree DIR... — copy directories of the rootfs, links as what they name.
stage_tree() {
    local dir
    for dir in "$@"; do
        mkdir -p "${DISK_DIR}/${dir}"
        cp -aL "${ROOTFS}/${dir}/." "${DISK_DIR}/${dir}/"
        echo "[${LOG_TAG}] Staged /${dir}/ ($(find "${ROOTFS}/${dir}" ! -type d | wc -l) files)"
    done
}

if [ "${SET}" = x-apps ]; then
    # Application defaults, twm's menu file, keyboard and locale tables.
    stage_tree usr/lib/X11 usr/share/X11
    # Core fonts.  The package installs no fonts.dir: its trigger makes it, which
    # does not run here.  mkfontdir is mkfontscale with these options.
    stage_tree usr/share/fonts/misc usr/share/fonts/encodings
    "${ROOTFS}/lib/ld-musl-x86_64.so.1" --library-path "${ROOTFS}/lib:${ROOTFS}/usr/lib" \
        "${ROOTFS}/usr/bin/mkfontscale" -b -s -l "${DISK_DIR}/usr/share/fonts/misc"
    # fonts.alias defines "fixed" and "cursor" in terms of names in fonts.dir.
    if ! grep -qi -- '-misc-fixed-medium-r-semicondensed--13-.*-iso8859-1$' \
            "${DISK_DIR}/usr/share/fonts/misc/fonts.dir"; then
        echo "[${LOG_TAG}] ERROR: fonts.dir does not list the font \"fixed\" stands for" >&2
        exit 1
    fi
    # One monospace TrueType family, and the fontconfig rules (fonts.conf, conf.d).
    mkdir -p "${DISK_DIR}/usr/share/fonts/dejavu"
    cp -L "${ROOTFS}"/usr/share/fonts/dejavu/DejaVuSansMono{,-Bold}.ttf \
        "${DISK_DIR}/usr/share/fonts/dejavu/"
    mkdir -p "${DISK_DIR}/etc/fonts/conf.d"
    cp -L "${ROOTFS}/etc/fonts/fonts.conf" "${DISK_DIR}/etc/fonts/"
    for rule in "${ROOTFS}"/etc/fonts/conf.d/*; do
        # Two of these links are absolute: they name files of the rootfs, not of the host.
        target="$(readlink "${rule}" || true)"
        case "${target}" in /*) target="${ROOTFS}${target}" ;; *) target="${rule}" ;; esac
        cp -L "${target}" "${DISK_DIR}/etc/fonts/conf.d/${rule##*/}"
    done
    # GTK.  The icons are SVG files, so the pixbuf library needs librsvg's plug-in;
    # create-data-disk.sh builds the plug-in, schema and MIME indexes afterwards.
    stage_tree usr/share/icons usr/share/glib-2.0/schemas usr/share/mime usr/lib/gdk-pixbuf-2.0
    walk_dt_needed_closure pixbuf-loaders \
        "${ROOTFS}"/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/*.so
fi

# ── Files programs expect in /etc ────────────────────────────────────────────
# create-data-disk.sh writes hosts, resolv.conf and nsswitch.conf, and passwd and
# group if no other step did.  The kernel uses the same machine id for its own /etc.
SHELLS="${DISK_DIR}/etc/shells"
[ -e "${SHELLS}" ] || printf '/bin/sh\n' > "${SHELLS}"
if [ "${SET}" = terminal ] && ! grep -qx /bin/bash "${SHELLS}"; then
    printf '/bin/bash\n' >> "${SHELLS}"
fi
[ -e "${DISK_DIR}/etc/machine-id" ] || \
    printf 'd3b07384d113edec49eaa6238ad5ff00\n' > "${DISK_DIR}/etc/machine-id"
echo "[${LOG_TAG}] Done: ${SET}"
