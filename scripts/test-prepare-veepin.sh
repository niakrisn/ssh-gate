#!/usr/bin/env bash
# Test scripts/prepare-veepin.sh in the context builds actually run in: a
# source copy with no Git metadata, as produced by Docker and Debian staging
# (.dockerignore and the Debian staging remove .git).
#
# Covers the pinned identity checks and fail-closed behaviour:
#   1. success from a metadata-free source copy, against the committed
#      base-commit and v0.9.9.sha256 manifest, with a real .git-less source tree
#   2. modified source file        -> refused, previous copy kept
#   3. added source file           -> refused (the manifest is a full inventory)
#   4. base-commit not the pin     -> refused
#   5. broken patch (valid diff
#      that does not apply)        -> refused, previous copy kept
#   6. --write-manifest            -> refused without Git metadata
#
# The fixture is built from this repository (third_party/veepin, patches/veepin,
# scripts/prepare-veepin.sh, go.mod), so the real manifest, base-commit and
# patch are what gets exercised. The submodule itself is only ever read.
#
# Usage: scripts/test-prepare-veepin.sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/.." && pwd)
prepare="$script_dir/prepare-veepin.sh"
pinned=$(tr -d ' \t\r\n' < "$repo_root/patches/veepin/base-commit")

work=$(mktemp -d "${TMPDIR:-/tmp}/test-prepare-veepin.XXXXXX")
# TMPDIR may end in a slash, which mktemp passes through as a doubled one; the
# script under test canonicalises paths with cd+pwd, so the fixture has to
# compare against canonical paths too.
work=$(CDPATH= cd -- "$work" && pwd)
log=$(mktemp "${TMPDIR:-/tmp}/test-prepare-veepin-log.XXXXXX")
trap 'rm -rf "$work" "$log"' EXIT

failures=0

ok()    { printf 'ok   %s\n' "$1"; }
fail()  { printf 'FAIL %s\n' "$1"; failures=$((failures + 1)); }

# Fixture: a repository root whose veepin source carries no Git metadata.
fx="$work/repo"
mkdir -p "$fx/third_party/veepin" "$fx/build"
cp "$repo_root/go.mod" "$fx/go.mod"
cp -R "$repo_root/patches" "$fx/patches"
mkdir -p "$fx/scripts"
cp "$prepare" "$fx/scripts/prepare-veepin.sh"
chmod +x "$fx/scripts/prepare-veepin.sh"
( cd "$repo_root/third_party/veepin" && tar -cf - --exclude=.git . ) \
    | tar -x -C "$fx/third_party/veepin"

# The fixture is only meaningful without Git metadata; a stray parent repo
# would silently switch the script to the git-checkout path.
if git -C "$fx" rev-parse HEAD >/dev/null 2>&1 \
   || git -C "$fx/third_party/veepin" rev-parse HEAD >/dev/null 2>&1; then
    echo "test fixture unexpectedly has git metadata: $fx" >&2
    exit 1
fi
[ ! -e "$fx/third_party/veepin/.git" ] || {
    echo "fixture source still has .git: $fx/third_party/veepin" >&2
    exit 1
}

src_copy="$work/src-pristine"
mkdir -p "$src_copy"
( cd "$fx/third_party/veepin" && tar -cf - . ) | tar -x -C "$src_copy"
patch_copy="$work/patch-pristine.patch"
cp "$fx/patches/veepin/0001-address-lifecycle.patch" "$patch_copy"

restore_source() {
    rm -rf "$fx/third_party/veepin"
    mkdir -p "$fx/third_party/veepin"
    ( cd "$src_copy" && tar -cf - . ) | tar -x -C "$fx/third_party/veepin"
}
restore_patch() {
    cp "$patch_copy" "$fx/patches/veepin/0001-address-lifecycle.patch"
}

# run_prepare -> 0 on success. Output in $log.
run_prepare() {
    ( cd "$fx" && ./scripts/prepare-veepin.sh ) > "$log" 2>&1
}

# expect_refused <label> <error-pattern> [<detail-pattern>]
# Both patterns pin down which check had to reject the run, so a single early
# rejection cannot make every case look like a pass, and so that a filename
# printed by git apply cannot be mistaken for the manifest flagging it.
expect_refused() {
    label="$1"
    error_pattern="$2"
    detail_pattern="${3:-}"
    if run_prepare; then
        fail "$label: expected failure, prepare succeeded"
        sed 's/^/     | /' "$log"
        return 0
    fi
    if ! grep -qE "$error_pattern" "$log"; then
        fail "$label: refused, but not by the expected check"
        printf '       wanted error /%s/\n' "$error_pattern"
        sed 's/^/     | /' "$log"
    elif [ -n "$detail_pattern" ] && ! grep -qE "$detail_pattern" "$log"; then
        fail "$label: refused without naming the cause"
        printf '       wanted detail /%s/\n' "$detail_pattern"
        sed 's/^/     | /' "$log"
    else
        ok "$label: refused as expected"
    fi
    if [ ! -e "$fx/build/veepin-patched/.prepare-veepin-marker" ]; then
        fail "$label: previous build/veepin-patched was not preserved"
    fi
    return 0
}

# --- 1. metadata-free success ------------------------------------------------

if run_prepare; then
    ok "prepared from a source copy with no .git"
else
    fail "prepared from a source copy with no .git"
    sed 's/^/     | /' "$log"
fi

[ -f "$fx/build/veepin-patched/go.mod" ] \
    && ok "build/veepin-patched populated" \
    || fail "build/veepin-patched not populated"
[ ! -e "$fx/build/veepin-patched/.git" ] \
    && ok "patched copy carries no .git" \
    || fail "patched copy carries .git"
[ -f "$fx/build/veepin.work" ] \
    && ok "build/veepin.work generated" \
    || fail "build/veepin.work not generated"
case "$(cat "$fx/build/veepin.work" 2>/dev/null)" in
    *"$fx/build/veepin-patched"*) ok "workspace uses absolute paths" ;;
    *) fail "workspace does not use absolute paths"; cat "$fx/build/veepin.work" ;;
esac
grep -q "from $pinned, no git metadata" "$log" \
    && ok "run reports the pinned commit and the metadata-free context" \
    || fail "run does not report the pinned commit / context: $(tail -1 "$log")"

# The patch must actually be applied in the published copy.
grep -q 'AddressLifecycle' "$fx/build/veepin-patched/ikev2/address_release.go" \
    && ok "patch applied in build/veepin-patched" \
    || fail "patch not applied in build/veepin-patched"

# Marker used by every expect_refused below to prove the old copy survived.
: > "$fx/build/veepin-patched/.prepare-veepin-marker"

# --- 2. modified source file -------------------------------------------------

printf '\n// tampered\n' >> "$fx/third_party/veepin/ikev2/server.go"
expect_refused "modified source file" \
    'does not match the manifest' '\./ikev2/server\.go'
restore_source

# --- 3. added source file ----------------------------------------------------

printf 'unexpected\n' > "$fx/third_party/veepin/unexpected-file.go"
expect_refused "source file not in the manifest" \
    'does not match the manifest' 'unexpected-file\.go'
rm -f "$fx/third_party/veepin/unexpected-file.go"
restore_source

# --- 4. base-commit moved off the pin ---------------------------------------

printf '%s\n' 'deadbeefdeadbeefdeadbeefdeadbeefdeadbeef' > "$fx/patches/veepin/base-commit"
expect_refused "base-commit does not match the pinned commit" \
    'base-commit is .* expected the pinned commit'
printf '%s\n' "$pinned" > "$fx/patches/veepin/base-commit"

# --- 5. patch that does not apply -------------------------------------------

# Keep the diff syntactically valid but make the first removed line no longer
# match the source, so only git apply can catch it. The source itself still
# matches the manifest here, which is what separates this case from 2 and 3.
restore_source
awk 'BEGIN { hit = 0 }
     !hit && /^-[^-]/ { sub(/^-./, "-Z"); hit = 1; print; next }
     { print }' "$patch_copy" > "$fx/patches/veepin/0001-address-lifecycle.patch"
expect_refused "patch that does not apply" \
    'patch does not apply to' 'Checking patch ikev2/'
restore_patch
restore_source

# A final success proves the fixture is still functional after the failures.
if run_prepare; then
    ok "still prepares after the failed runs"
else
    fail "still prepares after the failed runs"
    sed 's/^/     | /' "$log"
fi

# --- 6. --write-manifest needs Git metadata ---------------------------------

if ( cd "$fx" && ./scripts/prepare-veepin.sh --write-manifest ) > "$log" 2>&1; then
    fail "--write-manifest without git metadata: expected failure"
else
    ok "--write-manifest without git metadata: refused"
fi
cmp -s "$patch_copy" "$fx/patches/veepin/0001-address-lifecycle.patch" \
    && ok "fixture patch unchanged by the failed runs" \
    || fail "fixture patch was modified"

printf '\n'
if [ "$failures" -gt 0 ]; then
    printf 'test-prepare-veepin: %d check(s) failed\n' "$failures"
    exit 1
fi
printf 'test-prepare-veepin: all checks passed\n'
