#!/usr/bin/env bash
# Build ssh-gate .deb packages from source with the distribution's own tooling:
# dpkg-buildpackage driving debhelper through debian/rules.
#
# The build runs in Docker because this machine is not a Debian box. One builder
# image (packaging/Dockerfile.builder: Debian userland plus a Go toolchain new
# enough for go.mod) produces a package per target distribution. The binary is a
# static Go executable, so the target distribution only decides the debian
# revision in the version, not the compiled output.
#
# The source tree is staged under build/src first so that neither the repository
# nor the committed debian/changelog is touched by the per-distribution version
# rewrite. The stage comes from the working tree, not from HEAD, so uncommitted
# packaging changes can be tested.
#
# Results land in dist/: the binary .deb plus .changes and .buildinfo
# provenance, each package verified inside the release it is built for, and
# SHA256SUMS.txt holding the checksums of those packages under the names a
# release host serves (GitHub rewrites "~" to "." in asset names), so the file
# verifies next to the downloaded packages rather than in dist/.
# Override the version with VERSION=..., the builder base with BASE_IMAGE=...,
# the target list with REVISIONS=... (default below), and the writable root
# holding build/ and dist/ with OUTPUT_ROOT=... (default: the repository).
# Point OUTPUT_ROOT at a temporary directory to exercise the full run without
# deleting anything under the repository's own build/ and dist/. A new target
# needs no other change: the release image and its codename come from the
# revision.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

PLATFORM="${PLATFORM:-linux/amd64}"
BASE_IMAGE="${BASE_IMAGE:-golang:1.27.0-bookworm}"
changelog_version=$(sed -n '1s/^[^(]*(\([^)]*\)).*/\1/p' debian/changelog)
VERSION="${VERSION:-${changelog_version%-*}}"
[ -n "$VERSION" ] || { echo "cannot determine package version from debian/changelog" >&2; exit 1; }
read -r -a REVISIONS <<<"${REVISIONS:-1~deb13u1}"

# A revision says which release it targets (~debN, ~ubuntuX.Y), and that
# release is the environment the package gets checked in. Fail rather than
# verify a Debian 13 package with Debian 12 tools.
container_for_revision() {
	if [[ $1 =~ ~deb([0-9]+)u[0-9]+$ ]]; then
		echo "debian:${BASH_REMATCH[1]}"
	elif [[ $1 =~ ~ubuntu([0-9]+\.[0-9]+)u[0-9]+$ ]]; then
		echo "ubuntu:${BASH_REMATCH[1]}"
	else
		echo "no release image for revision $1 (want ~debN or ~ubuntuX.Y)" >&2
		return 1
	fi
}

# The codename of a release image (bookworm, noble), for the Distribution
# field of the .changes and .buildinfo files.
codename_of() {
	docker run --rm --platform "$PLATFORM" "$1" \
		sh -c '. /etc/os-release && echo "$VERSION_CODENAME"'
}

# coreutils and current macOS name the tool sha256sum, the BSDs ship shasum.
# Both print "<hash>  <name>", so the caller can take the first field either way.
sha256_of() {
	if command -v sha256sum >/dev/null; then
		sha256sum "$1" | awk '{print $1}'
	else
		shasum -a 256 "$1" | awk '{print $1}'
	fi
}

# OUTPUT_ROOT holds the writable staging tree and the results. Absolute paths
# throughout: the Docker volume mounts below take them verbatim.
OUTPUT_ROOT="${OUTPUT_ROOT:-.}"
if [ "$OUTPUT_ROOT" = "." ]; then
	OUTPUT_ROOT="$PWD"
elif [ "${OUTPUT_ROOT#/}" = "$OUTPUT_ROOT" ]; then
	OUTPUT_ROOT="$PWD/$OUTPUT_ROOT"
fi

# A source archive need not include Git metadata. scripts/prepare-veepin.sh
# verifies the full source manifest inside the isolated build.
[ -f third_party/veepin/go.mod ] || {
	echo "third_party/veepin is not checked out; run: git submodule update --init third_party/veepin" >&2
	exit 1
}

STAGE="$OUTPUT_ROOT/build/src"
DIST="$OUTPUT_ROOT/dist"
SRC="ssh-gate-$VERSION"
BUILDER_IMAGE="ssh-gate-builder:${BASE_IMAGE#*:}"

# Always run the build: docker reuses the cached layers, so an unchanged
# Dockerfile costs milliseconds and a changed one cannot be silently ignored.
docker build --platform "$PLATFORM" -t "$BUILDER_IMAGE" \
	--build-arg BASE_IMAGE="$BASE_IMAGE" \
	-f packaging/Dockerfile.builder packaging

# Map every revision before building: a typo fails here, not after all builds.
# DISTS[i] is the codename for REVISIONS[i] (an indexed array: macOS ships
# bash 3.2, which has no associative ones).
DISTS=()
for rev in "${REVISIONS[@]}"; do
	image=$(container_for_revision "$rev")
	dist=$(codename_of "$image")
	if [ -z "$dist" ]; then
		echo "no VERSION_CODENAME in $image" >&2
		exit 1
	fi
	DISTS+=("$dist")
done

rm -rf "$STAGE"
mkdir -p "$STAGE/$SRC" "$DIST"
rm -f "$DIST"/ssh-gate_* "$DIST"/SHA256SUMS.txt

# The submodule source, the patches and the prepare script stage with the
# rest of the tree; only Git metadata is dropped. `.git` without a trailing
# slash matches the submodule's gitlink *file* as well as the repository
# directory, which would otherwise break inside the container.
echo "== stage $SRC"
rsync -aR --exclude .git --exclude .DS_Store \
    ./*.go cmd internal go.mod go.sum LICENSE THIRD-PARTY-NOTICES \
    config.example.yaml docker-compose.e2e.yml deploy/vpn/transparent/config.example.yaml \
    deploy/vpn/transparent/ssh-gate-transparent.service \
    ui stats_ui debian deploy/v1 patches/veepin third_party/veepin \
    scripts/prepare-veepin.sh scripts/v1/check-package.sh packaging/gen-notices.sh "$STAGE/$SRC/"

# The Go build cache lives in a volume: the binary is the same for every
# revision, so only the first build compiles and runs the tests in full. An
# explicit GOCACHE, because debhelper points HOME elsewhere.
for i in "${!REVISIONS[@]}"; do
	rev=${REVISIONS[$i]}
	echo "== build $VERSION-$rev (${DISTS[$i]})"
	docker run --rm --platform "$PLATFORM" \
		-v "$STAGE":/w \
		-v "$DIST":/out \
		-v ssh-gate-gomod:/go/pkg/mod \
		-v ssh-gate-gocache:/gocache -e GOCACHE=/gocache \
		-e DEB_VERSION="$VERSION-$rev" -e DIST="${DISTS[$i]}" -e SRC="$SRC" \
		-e OWNER="$(id -u):$(id -g)" \
		"$BUILDER_IMAGE" bash -eu -c '
			# The build runs as root; hand the stage and the results back
			# to the caller even on failure, or the next run cannot clean
			# them up.
			trap "chown -R \"\$OWNER\" /w /out" EXIT
			cd "/w/$SRC"
			sed -i "1s/(.*) [^;]*;/($DEB_VERSION) $DIST;/" debian/changelog
			dpkg-buildpackage -b -us -uc
			mv ../*.deb ../*.changes ../*.buildinfo /out/'
done

echo "== verify"
for rev in "${REVISIONS[@]}"; do
	deb="$DIST/ssh-gate_${VERSION}-${rev}_amd64.deb"
	image=$(container_for_revision "$rev")
	echo "-- $rev in $image"
	docker run --rm -i --platform "$PLATFORM" --network none \
		-v "$DIST":/out:ro -v "$STAGE/$SRC":/src:ro \
		-e DEB="/out/$(basename "$deb")" -e EXPECTED="$VERSION-$rev" \
		"$image" bash -eu -o pipefail <<'CHECK'
bash /src/scripts/v1/check-package.sh "$DEB"
test "$(dpkg-deb -f "$DEB" Version)" = "$EXPECTED"
dpkg-deb -e "$DEB" /tmp/ctl
if sh /tmp/ctl/preinst upgrade 0.8.0-13 "$EXPECTED"; then
	echo "accepted an in-place upgrade from 0.8" >&2
	exit 1
fi

# A previous DynamicUser installation can leave a symlink after removal.
mkdir -p /var/lib/private/ssh-gate
echo old >/var/lib/private/ssh-gate/state
ln -s private/ssh-gate /var/lib/ssh-gate
if sh /tmp/ctl/preinst install; then
	echo "accepted legacy state" >&2
	exit 1
fi
test -L /var/lib/ssh-gate
test "$(stat -c %u /var/lib/private/ssh-gate)" = 0
grep -qx old /var/lib/private/ssh-gate/state
unlink /var/lib/ssh-gate
mv /var/lib/private/ssh-gate /tmp/legacy-state

# This offline container checks maintainer scripts. Full dependency resolution
# and service startup are tested in the disposable systemd VM.
mkdir -p /etc/default
echo keep >/etc/default/ssh-gate-other
dpkg -i --force-depends "$DEB" >/dev/null
test ! -e /etc/ssh-gate/pki
test -e /etc/systemd/system/multi-user.target.wants/ssh-gate.service
test "$(id -u ssh-gate)" -ne 0
test "$(id -gn ssh-gate)" = ssh-gate
for path in /var/lib/ssh-gate /run/ssh-gate; do
	test "$(stat -c '%U:%G:%a' "$path")" = ssh-gate:ssh-gate:700
done
runuser -u ssh-gate -- /usr/bin/ssh-gate -t
runuser -u ssh-gate -- /usr/bin/ssh-gate -t --config /usr/share/doc/ssh-gate/example.yaml
test -z "$(find /var/lib/ssh-gate /run/ssh-gate -mindepth 1 -print -quit)"
# A prepared but empty directory is valid even without a previous version.
sh /tmp/ctl/preinst install

mkdir -p /var/lib/ssh-gate-transparent /etc/ssh-gate/pki/example/private
echo leased >/var/lib/ssh-gate-transparent/vpn-addresses.json
echo secret >/etc/ssh-gate/pki/example/private/ca.key
echo retained >/var/lib/ssh-gate/operator-data
echo '# operator' >>/etc/ssh-gate/config.yaml
check_data() {
	grep -qx keep /etc/default/ssh-gate-other
	grep -qx leased /var/lib/ssh-gate-transparent/vpn-addresses.json
	grep -qx secret /etc/ssh-gate/pki/example/private/ca.key
	grep -qx retained /var/lib/ssh-gate/operator-data
}
sh /tmp/ctl/preinst upgrade "$EXPECTED" "$EXPECTED"
dpkg -i --force-depends "$DEB" >/dev/null
grep -qx '# operator' /etc/ssh-gate/config.yaml
test -e /etc/systemd/system/multi-user.target.wants/ssh-gate.service
check_data
dpkg -r ssh-gate >/dev/null
grep -qx '# operator' /etc/ssh-gate/config.yaml
check_data
sh /tmp/ctl/preinst install "$EXPECTED" "$EXPECTED"
dpkg --purge ssh-gate >/dev/null
check_data
if sh /tmp/ctl/preinst install; then
	echo "accepted retained state after purge" >&2
	exit 1
fi
check_data
test ! -e /etc/ssh-gate/config.yaml
test ! -L /etc/systemd/system/multi-user.target.wants/ssh-gate.service
echo "install/reinstall/remove/purge: ok"
CHECK
done

# One line per package: "<hash>  <name>". The names are the ones the release host
# serves, with "~" replaced by ".", because that is what the reader has next to
# the file after downloading. No comment lines: sha256sum -c reports them as
# improperly formatted.
echo "== checksums"
{
	for rev in "${REVISIONS[@]}"; do
		deb="$DIST/ssh-gate_${VERSION}-${rev}_amd64.deb"
		if [ ! -f "$deb" ]; then
			echo "missing $deb, refusing to write checksums" >&2
			exit 1
		fi
		printf '%s  %s\n' "$(sha256_of "$deb")" "$(basename "$deb" | tr '~' '.')"
	done
} >"$DIST/SHA256SUMS.txt"
cat "$DIST/SHA256SUMS.txt"

ls -l "$DIST/"
