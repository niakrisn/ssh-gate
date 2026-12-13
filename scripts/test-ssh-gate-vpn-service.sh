#!/usr/bin/env bash
# Static checks of deploy/vpn/transparent/ssh-gate-transparent.service and
# the config example it consumes. The unit ships no binaries and needs no
# root: every assertion reads files from this repository.
#
# Covers the service boundaries the VPN deployment demands:
#   1. Type=notify: readiness means the listeners are open, nothing else
#   2. LoadCredential=server.key:/etc/ssh-gate/vpn/server.key, exactly one
#      credential, and the config example's vpn.ikev2.key_file points at the
#      credential path derived from that line, not at the file on disk - the
#      CA signing key of the PKI is never a credential of this service
#   3. The responder's only device: exactly one DeviceAllow, /dev/net/tun rw,
#      DevicePolicy=closed, and PrivateDevices=no (PrivateDevices=yes would
#      hide the TUN node the embedded responder opens)
#   4. The exact capability request: CAP_NET_ADMIN and CAP_NET_BIND_SERVICE
#      and nothing else anywhere; NoNewPrivileges=yes
#   5. No automatic enablement: the repository ships no .wants symlink for
#      the unit and the Debian packaging enables nothing that names it, so
#      installing anything leaves this unit off until the operator runs
#      systemctl enable
#   6. systemd-analyze verify, when this host has it: the unit passes except
#      for the absent /usr/bin/ssh-gate of a build-only host, and a broken
#      LoadCredential line is reported - the credential error the operator
#      must not discover only at first start
#
# Usage: scripts/test-ssh-gate-vpn-service.sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/.." && pwd)
unit="$repo_root/deploy/vpn/transparent/ssh-gate-transparent.service"
example="$repo_root/deploy/vpn/transparent/config.example.yaml"
unit_name=$(basename "$unit")

failures=0
ok()   { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1"; failures=$((failures + 1)); }

# require_line <description> <file> <exact line>
require_line() {
    if grep -Fxq "$3" "$2"; then
        ok "$1"
    else
        fail "$1 (missing exact line: $3)"
    fi
}

# forbid_match <description> <file> <extended regex>
forbid_match() {
    if grep -Eq "$3" "$2"; then
        fail "$1 (matched: $3)"
    else
        ok "$1"
    fi
}

# key_count <file> <unit key> -> number of assignments of that key
key_count() {
    grep -Ec "^[[:space:]]*$2=" "$1" || true
}

# config_value <file> <yaml key> -> value of the first assignment, comments,
# surrounding whitespace and quotes stripped
config_value() {
    sed -nE "s/^[[:space:]]*$2:[[:space:]]*//p" "$1" \
        | head -n 1 | tr -d '\r' \
        | sed -E 's/[[:space:]]+#.*$//; s/[[:space:]]+$//; s/^"(.*)"$/\1/; s/^'\''(.*)'\''$/\1/'
}

for f in "$unit" "$example"; do
    [ -f "$f" ] || { echo "missing file: $f" >&2; exit 1; }
done

# --- 1. service type ---------------------------------------------------------

require_line "Type=notify" "$unit" "Type=notify"

# --- 2. the server key arrives as a service credential ------------------------

require_line "LoadCredential of the server key" "$unit" \
    "LoadCredential=server.key:/etc/ssh-gate/vpn/server.key"
require_line "LoadCredential of the web key" "$unit" \
    "LoadCredential=web.key:/etc/ssh-gate/vpn/web.key"
forbid_match "no separate network config credential" "$unit" '^LoadCredential=vpn-network[.]conf:'
if [ "$(key_count "$unit" LoadCredential)" -eq 2 ]; then
    ok "exactly the server and web credentials"
else
    fail "expected exactly two LoadCredential lines"
fi
forbid_match "no external VPN network unit" "$unit" '^[[:space:]]*(Requires|After|PartOf)=.*ssh-gate-vpn-network[.]service'
forbid_match "no separate VPN network config flag" "$unit" '^ExecStart=.*--vpn-network-config'
require_line "five starts per minute" "$unit" "StartLimitBurst=5"
require_line "one-minute restart window" "$unit" "StartLimitIntervalSec=60"
forbid_match "no excluded error exit" "$unit" '^RestartPreventExitStatus='


# The config example must read the key from the credential directory this
# unit's name builds, not from /etc: on disk the key stays root-owned while
# DynamicUser=yes owns no file in /etc.
credential=$(sed -nE 's/^LoadCredential=([^:]+):.*$/\1/p' "$unit" | head -n 1)
want_key_file="/run/credentials/$unit_name/$credential"
got_key_file=$(config_value "$example" key_file)
if [ "$got_key_file" = "$want_key_file" ]; then
    ok "config key_file reads the credential path $want_key_file"
else
    fail "config key_file = '$got_key_file', want '$want_key_file'"
fi

# The certificate and the client CA carry no secret and stay world-readable
# files under /etc/ssh-gate/vpn.
cert_file=$(config_value "$example" cert_file)
ca_file=$(config_value "$example" client_ca_file)
if [ "$cert_file" = "/etc/ssh-gate/vpn/server.crt" ]; then
    ok "config cert_file is the public certificate path"
else
    fail "config cert_file = '$cert_file', want /etc/ssh-gate/vpn/server.crt"
fi
if [ "$ca_file" = "/etc/ssh-gate/vpn/client-ca.crt" ]; then
    ok "config client_ca_file is the public CA path"
else
    fail "config client_ca_file = '$ca_file', want /etc/ssh-gate/vpn/client-ca.crt"
fi

# --- 3. the responder's device limits -----------------------------------------

if [ "$(key_count "$unit" DeviceAllow)" -eq 1 ]; then
    ok "exactly one DeviceAllow"
else
    fail "expected exactly one DeviceAllow line"
fi
require_line "the one device is /dev/net/tun rw" "$unit" "DeviceAllow=/dev/net/tun rw"
require_line "DevicePolicy=closed" "$unit" "DevicePolicy=closed"
require_line "PrivateDevices=no keeps the TUN node" "$unit" "PrivateDevices=no"
forbid_match "no PrivateDevices=yes anywhere" "$unit" '^[[:space:]]*PrivateDevices=yes'

# --- 4. the exact capability request ------------------------------------------

require_line "bounding set: NET_ADMIN + NET_BIND_SERVICE only" "$unit" \
    "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE"
require_line "ambient set: NET_ADMIN + NET_BIND_SERVICE only" "$unit" \
    "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE"
require_line "NoNewPrivileges=yes" "$unit" "NoNewPrivileges=yes"
# No third capability in any directive, comments excluded: NET_RAW would let
# the process build packets beside the pool, SYS_ADMIN would outlive TUN by
# far enough to reconfigure the host.
granted=$(grep -Ev '^[[:space:]]*#' "$unit" | grep -oE 'CAP_[A-Z_]+' | sort -u)
if [ "$granted" = "$(printf 'CAP_NET_ADMIN\nCAP_NET_BIND_SERVICE')" ]; then
    ok "no capability beyond NET_ADMIN and NET_BIND_SERVICE"
else
    fail "capabilities granted: $(echo "$granted" | tr '\n' ' ')"
fi

# --- 5. nothing enables this unit automatically -------------------------------

strays=$(find "$repo_root" -path '*/.git' -prune -o -type f \
    -path '*.wants/ssh-gate-transparent.service' -print)
if [ -z "$strays" ]; then
    ok "no .wants symlink ships the unit enabled"
else
    fail "unit pre-enabled in the tree: $strays"
fi
if grep -REn '^[[:space:]]*(systemctl|deb-systemd-helper)[[:space:]]+enable[[:space:]].*ssh-gate-transparent' "$repo_root/debian" >/dev/null 2>&1; then
    fail "Debian packaging enables ssh-gate-transparent"
elif grep -Eq '^[[:space:]]*dh_installsystemd --no-enable --no-start --no-stop-on-upgrade ssh-gate-transparent[.]service$' "$repo_root/debian/rules"; then
    ok "Debian packaging leaves VPN activation and upgrade restarts to the operator"
else
    fail "VPN unit installation does not explicitly use --no-enable --no-start"
fi

# --- 6. systemd-analyze verify, where this host can run it --------------------

if ! command -v systemd-analyze >/dev/null 2>&1; then
    printf 'skip systemd-analyze verify (not installed here; run it on the target host per README.md)\n'
else
    work=$(mktemp -d "${TMPDIR:-/tmp}/test-ssh-gate-vpn-service.XXXXXX")
    trap 'rm -rf "$work"' EXIT

    # A build-only host has no /usr/bin/ssh-gate; that absence is this
    # script's context, not a unit defect. Everything verify still reports
    # is a defect.
    if systemd-analyze verify "$unit" >"$work/verify.out" 2>&1; then
        ok "systemd-analyze verify: clean"
    else
        grep -Ev '/usr/bin/ssh-gate' "$work/verify.out" >"$work/verify.filtered" || true
        if [ -s "$work/verify.filtered" ]; then
            fail "systemd-analyze verify reported problems:"
            sed 's/^/     | /' "$work/verify.filtered"
        else
            ok "systemd-analyze verify: clean apart from the absent binary"
        fi
    fi

    # A broken credential line must be visible at verify time, the brief's
    # risk check: the operator sees it before the first start, not instead
    # of it.
    sed 's|^LoadCredential=server\.key:.*$|LoadCredential=bad name=extra|' \
        "$unit" >"$work/broken.service"
    if systemd-analyze verify "$work/broken.service" >"$work/broken.out" 2>&1 \
            && ! grep -qi 'credential' "$work/broken.out"; then
        fail "verify passed a broken LoadCredential silently"
    elif grep -qi 'credential' "$work/broken.out" \
            || grep -Eqi 'bad name|invalid' "$work/broken.out"; then
        ok "verify reports a broken LoadCredential"
    else
        fail "verify output does not name the broken credential:"
        sed 's/^/     | /' "$work/broken.out"
    fi
fi

printf '\n'
if [ "$failures" -gt 0 ]; then
    printf 'test-ssh-gate-vpn-service: %d check(s) failed\n' "$failures"
    exit 1
fi
printf 'test-ssh-gate-vpn-service: all checks passed\n'
