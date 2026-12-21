#!/bin/sh
# build-identity.sh ROOT — print which source state ROOT holds right now.
#
#   commit=<full HEAD hash, or "unknown">
#   dirty=<1 if any kernel input differs from HEAD, else 0>
#   tree=<12 hex digits over the kernel inputs as they are on disk>
#   watch=<absolute path>      (repeated: what must be unchanged for the
#                               lines above to still be true)
#
# The one definition of "source state", used by kernel/build.rs (to embed it
# in the kernel) and by scripts/qemu-harness.py (to compare a staged kernel
# with the checkout).  Only files that can change the kernel binary count, so
# editing a script or a document neither marks a build dirty nor forces a
# rebuild.  Untracked files under those paths do count; ignored ones and
# permission bits do not.
#
# Works in a scratch index and object directory: nothing is added to the
# repository, and an edit the caller's index hides (git-update-index(1),
# --assume-unchanged) is still seen.
set -u

# Each entry exists in the repository.  Cargo cannot see a missing path appear,
# so it treats one as always changed: correct, but never a no-op build.
INPUTS="kernel shared userspace/qga userspace/libsys userspace/sdk
        Cargo.toml Cargo.lock rust-toolchain.toml .cargo userspace/.cargo"

# A caller such as a git hook exports these for some other repository.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_PREFIX \
      GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES

cd "${1:?usage: build-identity.sh ROOT}" || exit 1
root=$(pwd -P)
present="" absent=""
for p in $INPUTS; do
    echo "watch=$root/$p"
    if [ -e "$p" ]; then present="$present $p"; else absent="$absent $p"; fi
done

# Not known to be clean, so dirty=1.
unknown() { printf 'commit=unknown\ndirty=1\ntree=unknown\n'; exit 0; }
git_path() {
    p=$(git rev-parse --git-path "$1")
    case $p in /*) ;; *) p=$root/$p ;; esac
    echo "$p"
}

# A source copy inside some other repository is not that repository.
top=$(git rev-parse --show-toplevel 2>/dev/null) || unknown
[ "$(cd "$top" && pwd -P)" = "$root" ] || unknown
commit=$(git rev-parse --verify -q 'HEAD^{commit}') || unknown

# HEAD names a branch or a commit; the branch moves in its own file, which
# may be packed (gitrepository-layout(5)).  When it is, the next commit
# creates the file, so watch the directory it will appear in.
echo "watch=$(git_path HEAD)"
if ref=$(git symbolic-ref -q HEAD); then
    f=$(git_path "$ref")
    if [ ! -e "$f" ]; then
        for p in packed-refs reftable; do
            g=$(git_path "$p")
            [ -e "$g" ] && echo "watch=$g"
        done
        while [ ! -e "$f" ]; do f=$(dirname "$f"); done
    fi
    echo "watch=$f"
fi

objects=$(git_path objects)
tmp=$(mktemp -d) || unknown
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/objects"
export GIT_INDEX_FILE="$tmp/index" GIT_OBJECT_DIRECTORY="$tmp/objects" \
       GIT_ALTERNATE_OBJECT_DIRECTORIES="$objects"
# Permission bits are left out: they do not change the kernel, and cargo, which
# compares mtimes, does not see them change.
# shellcheck disable=SC2086  # the lists are split on purpose
{
    git read-tree HEAD || unknown
    [ -z "$absent" ] || git rm -rq --cached --ignore-unmatch -- $absent
    git -c core.fileMode=false add -A -- $present || unknown
    git diff-index --cached --quiet HEAD -- $INPUTS
    case $? in 0) dirty=0 ;; 1) dirty=1 ;; *) unknown ;; esac
    tree=$(git -c core.quotePath=true ls-files -s -- $INPUTS |
           sed 's/^100755 /100644 /' | git hash-object --stdin) || unknown
} 2>/dev/null
printf 'commit=%s\ndirty=%s\ntree=%.12s\n' "$commit" "$dirty" "$tree"
