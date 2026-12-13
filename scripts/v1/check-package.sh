#!/usr/bin/env bash
# Inspect a binary package without installing it or running its maintainer scripts.
set -euo pipefail

fail() { echo "check-package: $*" >&2; exit 1; }
[[ $# == 1 && -f $1 ]] || fail "usage: $0 <deb>"
deb=$1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root=$tmp/root
ctl=$tmp/control
dpkg-deb -x "$deb" "$root"
dpkg-deb -e "$deb" "$ctl"

test -x "$root/usr/bin/ssh-gate" || fail "missing executable"
test ! -e "$root/usr/lib/systemd/system/ssh-gate-transparent.service" ||
	fail "legacy ssh-gate-transparent.service in package"
unit=$root/usr/lib/systemd/system/ssh-gate.service
vpn=$root/usr/share/ssh-gate/vpn.conf
docs=$root/usr/share/doc/ssh-gate
for f in "$unit" "$vpn" "$root/etc/ssh-gate/config.yaml" "$docs/example.yaml" "$docs/compose.yaml"; do
	[[ -s $f && ! -L $f ]] || fail "missing ${f#"$root"}"
done

# Use an allowlist so a second service, config, PKI tool or generated key
# cannot slip in under a different name.
find "$root" ! -type d -print0 >"$tmp/files"
while IFS= read -r -d '' f; do
	[[ -f $f && ! -L $f ]] || fail "unexpected file type: $f"
	case ${f#"$root"/} in
		usr/bin/ssh-gate|etc/ssh-gate/config.yaml|usr/lib/systemd/system/ssh-gate.service|usr/share/ssh-gate/vpn.conf) ;;
		usr/share/man/man1/ssh-gate.1.gz|usr/share/lintian/overrides/ssh-gate) ;;
		usr/share/doc/ssh-gate/*)
			case ${f#"$docs"/} in
				INSTALL.md|INSTALL.md.gz|ACCEPTANCE.md|ACCEPTANCE.md.gz) ;;
				example.yaml|compose.yaml|copyright|LICENSE|LICENSE.gz|THIRD-PARTY-NOTICES|THIRD-PARTY-NOTICES.gz|changelog.Debian.gz|changelog.gz) ;;
				*) fail "unexpected document: $f" ;;
			esac ;;
		*) fail "unexpected package entry: $f" ;;
	esac
done <"$tmp/files"
[[ $(cat "$ctl/conffiles") == /etc/ssh-gate/config.yaml ]] || fail "expected one config.yaml conffile"
[[ $(dpkg-deb -f "$deb" Package) == ssh-gate ]] || fail "unexpected package"
depends=$(dpkg-deb -f "$deb" Depends | tr ',|' '\n' | awk '{print $1}')
for dep in ca-certificates passwd nftables iproute2 systemd; do
	grep -Fxq "$dep" <<<"$depends" || fail "missing dependency: $dep"
done
if grep -Eq '^(python.*|openssl|ssh-gate-vpn-pki)$' <<<"$depends"; then
	fail "unexpected PKI dependency"
fi

expect() {
	local file=$1 setting=$2
	[[ $(grep -E "^[[:space:]]*${setting%%=*}[[:space:]]*=" "$file") == "$setting" ]] ||
		fail "expected $setting in ${file##*/}"
}
for setting in Type=notify User=ssh-gate Group=ssh-gate StateDirectory=ssh-gate \
	StateDirectoryMode=0700 RuntimeDirectory=ssh-gate RuntimeDirectoryMode=0700 UMask=0077 \
	TimeoutStopSec=120s \
	Restart=on-failure RestartPreventExitStatus=78 StartLimitIntervalSec=60 StartLimitBurst=5 RestartSec=3s \
	PrivateDevices=yes CapabilityBoundingSet= DevicePolicy=closed \
	'ExecStart=/usr/bin/ssh-gate --config /etc/ssh-gate/config.yaml'; do
	expect "$unit" "$setting"
done
if grep -Eq '^[[:space:]]*(DynamicUser|AmbientCapabilities|DeviceAllow|LoadCredential|ConditionPathExists)=' "$unit"; then
	fail "base service must start without VPN devices, keys or capabilities"
fi
expect "$vpn" PrivateDevices=no
expect "$vpn" 'DeviceAllow=/dev/net/tun rw'
for key in CapabilityBoundingSet AmbientCapabilities; do
	expect "$vpn" "$key=CAP_NET_ADMIN CAP_NET_BIND_SERVICE"
done
echo "check-package: $(dpkg-deb -f "$deb" Version) OK"
