#!/usr/bin/env bash
# Build a patched copy of the pinned veepin source and a Go workspace file that
# points builds at it.
#
# Read-only inputs:
#   third_party/veepin            pinned veepin source
#   patches/veepin/*.patch        strict patch overlay
#   patches/veepin/base-commit    upstream commit the overlay is based on
#   patches/veepin/v0.9.9.sha256  full file inventory of that commit
# Regenerated here:
#   build/veepin-patched          patched copy
#   build/veepin.work             Go workspace selecting that copy
# (build/ is ignored; nothing else under build/ is touched.)
#
# The source is pinned by commit, and that pin is asserted through either of
# two contexts:
#
#   git checkout        submodule HEAD, the ssh-gate gitlink (mode 160000) and
#                       base-commit must all equal the pinned commit; the
#                       submodule worktree must be clean; the source tree is
#                       taken from `git archive HEAD` and checked against the
#                       manifest.
#   no Git metadata     (Docker/Debian context, `.git` removed) the source
#                       tree is copied excluding `.git` and checked against
#                       base-commit and the manifest, which are committed
#                       artifacts generated from the pinned commit.
#
# Both contexts refuse to continue on any drift, hash mismatch or patch that
# does not apply exactly (`git apply` never uses fuzz), and leave an existing
# build/veepin-patched untouched.
#
# Usage:
#   scripts/prepare-veepin.sh
#   scripts/prepare-veepin.sh --write-manifest
#
# After preparation builds use an absolute GOWORK (Go rejects a relative one):
#   GOWORK="$(pwd)/build/veepin.work" go test ./...
#
# --write-manifest regenerates patches/veepin/base-commit and
# patches/veepin/v0.9.9.sha256 from the pinned commit in a full checkout and
# exits without producing a build. Use it when the pin moves.
set -euo pipefail

# The one commit this script is allowed to build from. Every context has to
# prove the source is exactly this commit, directly (git) or through the
# manifest generated from it (no Git metadata).
PINNED_COMMIT="bcac1789f0a7eaa7687b2777d6d6765fb87158e0"
MANIFEST_NAME="v0.9.9.sha256"

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/.." && pwd)

src="$repo_root/third_party/veepin"
patch_dir="$repo_root/patches/veepin"
base_commit_file="$patch_dir/base-commit"
manifest_file="$patch_dir/$MANIFEST_NAME"
build_dir="$repo_root/build"
dest="$build_dir/veepin-patched"
work_file="$build_dir/veepin.work"

die() {
    printf 'prepare-veepin: error: %s\n' "$1" >&2
    exit 1
}

write_manifest=0
case "${1:-}" in
    --write-manifest) write_manifest=1 ;;
    '') ;;
    *) die "unknown argument: $1" ;;
esac

# Scratch paths and the publish backup, cleaned on exit. Populated as the run
# proceeds; a partial run never leaves them behind and never leaves build/
# without the copy it had before the run started.
staging=""
actual=""
tmp_manifest=""
tmp_base=""
tmp_work=""
backup=""
cleanup() {
    if [ -n "$staging" ]; then rm -rf "$staging"; fi
    if [ -n "$actual" ]; then rm -rf "$actual"; fi
    if [ -n "$tmp_manifest" ]; then rm -f "$tmp_manifest"; fi
    if [ -n "$tmp_base" ]; then rm -f "$tmp_base"; fi
    if [ -n "$tmp_work" ]; then rm -f "$tmp_work"; fi
    if [ -n "$backup" ] && [ -e "$backup" ] && [ ! -e "$dest" ]; then
        mv "$backup" "$dest"
    fi
    return 0
}
trap cleanup EXIT

sha256_tool() {
    if command -v sha256sum >/dev/null 2>&1; then
        printf 'sha256sum\n'
    elif command -v shasum >/dev/null 2>&1; then
        printf 'shasum -a 256\n'
    else
        die "neither sha256sum nor shasum found"
    fi
}

# Hash every regular file under $1 as "<sha256>  ./<relative path>", ordered by
# path. Both the manifest and the live tree are hashed this way, so the two
# inventories are compared as plain text. NUL-delimited end to end so that a
# path with spaces cannot be split into two arguments.
hash_tree() {
    (
        cd "$1"
        # A symlink or submodule gitlink would be silently mis-hashed by the
        # inventory below, so the manifest only ever covers regular files.
        if [ -n "$(find . ! -type f ! -type d -print -quit)" ]; then
            die "unexpected non-regular file in $1; manifest covers regular files only"
        fi
        find . -type f -print0 | LC_ALL=C sort -z | xargs -0 $SHA256
    )
}

SHA256=$(sha256_tool)

# --- inputs present ---------------------------------------------------------

[ -d "$src" ] || die "missing $src; run: git submodule update --init third_party/veepin"
[ -d "$patch_dir" ] || die "missing $patch_dir with *.patch files for veepin"

patch_files=$(find "$patch_dir" -maxdepth 1 -type f -name '*.patch' | LC_ALL=C sort)
[ -n "$patch_files" ] || die "no *.patch files in $patch_dir"

# --- regenerate the manifest on request, then stop -------------------------

if [ "$write_manifest" -eq 1 ]; then
    git -C "$src" rev-parse HEAD >/dev/null 2>&1 \
        || die "--write-manifest needs a full git checkout of $src"
    src_head=$(git -C "$src" rev-parse HEAD)
    [ "$src_head" = "$PINNED_COMMIT" ] \
        || die "submodule HEAD $src_head is not the pinned commit $PINNED_COMMIT"
    [ -z "$(git -C "$src" status --porcelain)" ] \
        || die "submodule worktree is not clean; manifest must be generated from the pinned commit"
    staging=$(mktemp -d "${TMPDIR:-/tmp}/veepin-manifest.XXXXXX")
    git -C "$src" archive "$PINNED_COMMIT" | tar -x -C "$staging"
    # Both artifacts are built beside their final path and moved in only once
    # complete, so a failed run cannot leave a truncated manifest or base-commit
    # behind as a pinning record.
    tmp_manifest="$manifest_file.tmp.$$"
    tmp_base="$base_commit_file.tmp.$$"
    hash_tree "$staging" > "$tmp_manifest"
    printf '%s\n' "$PINNED_COMMIT" > "$tmp_base"
    mv "$tmp_base" "$base_commit_file"
    mv "$tmp_manifest" "$manifest_file"
    tmp_manifest=""
    tmp_base=""
    printf 'prepare-veepin: wrote %s and %s from %s\n' \
        "$base_commit_file" "$manifest_file" "$PINNED_COMMIT"
    exit 0
fi

[ -f "$base_commit_file" ] || die "missing $base_commit_file"
[ -f "$manifest_file" ] || die "missing $manifest_file; regenerate: scripts/prepare-veepin.sh --write-manifest"
base_commit=$(tr -d ' \t\r\n' < "$base_commit_file")
[ "$base_commit" = "$PINNED_COMMIT" ] \
    || die "$base_commit_file is $base_commit, expected the pinned commit $PINNED_COMMIT"

# --- source identity: git checkout, or copy + manifest verification ---------

staging=$(mktemp -d "${TMPDIR:-/tmp}/veepin-patched.XXXXXX")

if git -C "$src" rev-parse HEAD >/dev/null 2>&1; then
    # Full checkout: pin the commit itself, then take the committed tree.
    src_head=$(git -C "$src" rev-parse HEAD)
    [ "$src_head" = "$PINNED_COMMIT" ] \
        || die "submodule HEAD $src_head does not match pinned commit $PINNED_COMMIT; run: git submodule update third_party/veepin"

    # The submodule checkout must sit on the commit pinned in the ssh-gate
    # index (mode 160000 gitlink). Skipped when no gitlink is recorded.
    gitlink=$( { git -C "$repo_root" ls-files -s -- third_party/veepin 2>/dev/null || true; } \
        | awk '$1 == "160000" {print $2}')
    if [ -n "$gitlink" ] && [ "$gitlink" != "$src_head" ]; then
        die "submodule HEAD $src_head does not match pinned commit $gitlink; run: git submodule update third_party/veepin"
    fi

    drift=$(git -C "$src" status --porcelain)
    if [ -n "$drift" ]; then
        printf 'prepare-veepin: error: submodule %s has uncommitted changes:\n%s\n' "$src" "$drift" >&2
        die "revert the submodule worktree (git -C third_party/veepin checkout -- .) before preparing"
    fi

    git -C "$src" archive "$src_head" | tar -x -C "$staging"
    mode="git checkout"
else
    # No Git metadata (Docker build context, Debian source package): the
    # identity of the copy is the manifest, which is tied to the pinned commit
    # by base-commit and regenerated from it by --write-manifest.
    ( cd "$src" && tar -cf - --exclude=.git . ) | tar -x -C "$staging"
    if [ -e "$staging/.git" ]; then
        die "copied source still contains .git"
    fi
    mode="no git metadata"
fi

# The source tree must be exactly the inventory recorded for the pinned commit,
# with nothing missing, added or modified. This is the only identity check in
# the metadata-free context and a second one in a full checkout.
actual=$(mktemp "${TMPDIR:-/tmp}/veepin-manifest-actual.XXXXXX")
hash_tree "$staging" > "$actual"
if ! cmp -s "$manifest_file" "$actual"; then
    printf 'prepare-veepin: error: source tree does not match %s:\n' "$manifest_file" >&2
    # diff exits 1 when the trees differ, which set -e would act on before the
    # closing error message is printed; the mismatch is already established.
    { diff "$manifest_file" "$actual" || true; } | head -20 >&2
    die "source does not match the manifest of $PINNED_COMMIT"
fi

# --- strict patch application ----------------------------------------------

while IFS= read -r p; do
    # git apply is strict by construction: no fuzz, fails on any conflict or
    # offset it cannot resolve exactly. Check every patch before touching it.
    git -C "$staging" apply --check --verbose "$p" \
        || die "patch does not apply to $PINNED_COMMIT: $p"
    git -C "$staging" apply --verbose "$p" \
        || die "failed to apply patch: $p"
done <<EOF
$patch_files
EOF

# --- workspace file (built before publishing, so a failure keeps old copy) --

# The go directive must be at least the go version of every used module; take
# the higher of the ssh-gate root and the patched veepin module.
go_directive() {
    awk '$1 == "go" {print $2; exit}' "$1"
}
root_go=$(go_directive "$repo_root/go.mod")
veepin_go=$(go_directive "$staging/go.mod")
[ -n "$root_go" ] && [ -n "$veepin_go" ] || die "cannot read go directive from go.mod files"
work_go=$(printf '%s\n%s\n' "$root_go" "$veepin_go" \
    | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)

mkdir -p "$build_dir"
tmp_work="$work_file.tmp.$$"
{
    printf 'go %s\n\nuse (\n\t%s\n\t%s\n)\n' "$work_go" "$repo_root" "$dest"
} > "$tmp_work"

# --- publish: the last step, so any earlier failure leaves the old copy ----

# build/veepin-patched is replaced atomically; build/veepin.work is moved into
# place only after the copy is in position. If either move fails partway, the
# previous copy is restored rather than lost.
backup="$dest.old.$$"
rm -rf "$backup"
if [ -e "$dest" ]; then
    mv "$dest" "$backup"
fi
mv "$staging" "$dest"
mv "$tmp_work" "$work_file"

rm -rf "$backup"
backup=""
staging=""
tmp_work=""

printf 'prepare-veepin: patched copy ready in %s (from %s, %s), workspace at %s\n' \
    "$dest" "$PINNED_COMMIT" "$mode" "$work_file"
