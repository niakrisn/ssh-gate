#!/usr/bin/env bash
# Test scripts/ssh-gate-vpn-pki in a temporary --root, the way the operator
# runs it on the gateway (there with --root /etc/ssh-gate, as root).
#
# Covers the commands and the risky properties:
#   1. init creates the CA, the IKE identity for sg.niakrisn.ru, the HTTPS
#      identity for stats.niakrisn.ru, and vpn/client-ca.crt; keys are unencrypted and 0600,
#      and init refuses to touch an existing PKI on a repeated run
#   2. issue: unique DNS SAN per client, chain verifies against the CA,
#      unencrypted key, PKCS#12 encrypted with the password the matching profile
#      declares, root-only modes; refusals for a duplicate, empty, path-like,
#      XML-metacharacter and overlong ids with no partial artifacts
#   3. list: ids and validity dates, no secret material
#   4. export: the issued client certificate and key survive every re-export
#      (serial and key digest unchanged, only the passphrase, the PKCS#12 and the
#      profile are regenerated); PKCS#12 refuses the empty and a wrong passphrase
#      and opens only with the Password the matching profile declares;
#      .mobileconfig parses as a property list carrying the client identity, the
#      root certificate, the remote identifier and the certificate file name;
#      unknown ids and invalid names produce no partial export; the profile
#      writer is handed file paths, never private bytes or the passphrase in
#      process arguments, and the scratch directory that held the passphrase file
#      is gone at exit
#   5. argument handling, the /etc/ssh-gate default root and the root guards
#      that keep a normalized argument from addressing the filesystem root
#   6. the suite itself keeps running after a failed positive check and only
#      the final summary decides the exit status
#
# Usage: bash scripts/test-ssh-gate-vpn-pki.sh
set -euo pipefail

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cli="$script_dir/ssh-gate-vpn-pki"
server_id="sg.niakrisn.ru"
web_id="stats.niakrisn.ru"

work=$(mktemp -d "${TMPDIR:-/tmp}/test-ssh-gate-vpn-pki.XXXXXX")
work=$(CDPATH= cd -- "$work" && pwd)
root="$work/root"
exports="$root/exports"
log="$work/last.log"
trap 'rm -rf "$work"' EXIT

# The CLI builds its scratch directory inside TMPDIR, and that directory is the
# only place the generated PKCS#12 passphrase exists as a file. Redirect TMPDIR
# into the suite's own work tree (which the trap above removes) so the cleanup
# check can look at exactly the directories this run created.
tmp_root="$work/tmp"
mkdir -p "$tmp_root"
export TMPDIR="$tmp_root"

export SSH_GATE_VPN_PKI_ALLOW_NONROOT=1

failures=0
ok()   { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1"; failures=$((failures + 1)); }

# mode <file> -> octal permission bits. Probe the GNU syntax first (that is the
# syntax the Debian verification runs need), fall back to the BSD spelling for
# macOS hosts; probing a valid option of each family is what keeps the choice
# portable instead of guessing the platform.
if stat -c '%a' /dev/null >/dev/null 2>&1; then mode() { stat -c '%a' "$1"; }; else mode() { stat -f '%Lp' "$1"; }; fi
# sha <file> -> sha256 hex
if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum "$1" | awk '{print $1}'; }; else sha() { shasum -a 256 "$1" | awk '{print $1}'; }; fi
# san <cert file> -> DNS entries of the SAN
san() { openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null | tr -d ' \t' | grep -o 'DNS:[^,]*' | sed 's/^DNS://'; }
subject() { openssl x509 -in "$1" -noout -subject -nameopt RFC2253 2>/dev/null; }
# cert_public_key_sha <cert> -> SHA-256 digest of DER-encoded public key.
cert_public_key_sha() {
    openssl x509 -in "$1" -pubkey -noout 2>/dev/null \
        | openssl pkey -pubin -outform DER 2>/dev/null \
        | openssl dgst -sha256 | awk '{print $NF}'
}
# has_common_subject <cert> <cn> [email] — shared identity fields are required
# on every CA/leaf cert; only the CA carries the administrator email.
has_common_subject() {
    local text
    text=$(subject "$1") || return 1
    for field in 'C=RU' 'ST=Moscow' 'L=Moscow' 'O=NiakrisnN' 'OU=IT' "CN=$2"; do
        case "$text" in *"$field"*) ;; *) return 1 ;; esac
    done
    if [ "${3:-}" ]; then
        case "$text" in *"emailAddress=$3"*) ;; *) return 1 ;; esac
    fi
}
# client_serial <id> -> serial hex of the stored client certificate, empty when
# the certificate cannot be read. The serial is public certificate metadata, safe
# to print; the subshell never lets a read failure abort the suite.
client_serial() {
    { openssl x509 -in "$root/clients/$1/client.crt" -noout -serial 2>/dev/null || true; } \
        | sed 's/^serial=//'
}
# count_exports <id> -> number of export artifacts for the id. The if-form
# keeps the loop body's status explicit (a trailing "[ -e ] && n=..." would
# leave a non-matching last iteration with status 1), and printf stays the
# final command, so callers always read the count, never the loop's status.
count_exports() {
    local n=0 f
    for f in "$exports/$1."*; do
        if [ -e "$f" ]; then n=$((n + 1)); fi
    done
    printf '%s' "$n"
}
# profile_pass <profile> <out> — write the Password of the PKCS#12 identity
# payload into <out> as one line, the only form openssl -passin file: takes.
# Returns 1 when the profile carries no non-empty Password, so callers report a
# missing passphrase instead of testing the PKCS#12 with an empty one. The value
# goes from plistlib straight into the file: it never appears in an argument or
# in the log, and <out> lives under the work directory (0700) that the trap
# removes.
profile_pass() {
    ( umask 077; python3 - "$1" "$2" <<'PY'
import plistlib
import sys

with open(sys.argv[1], "rb") as fh:
    prof = plistlib.load(fh)
pw = None
for p in prof.get("PayloadContent") or []:
    if p.get("PayloadType") == "com.apple.security.pkcs12":
        pw = p.get("Password")
        break
if not isinstance(pw, str) or not pw:
    sys.exit(1)
with open(sys.argv[2], "w", encoding="utf-8") as fh:
    fh.write(pw + "\n")
PY
    )
}
# check_export_pair <id> <label> <pass file> — the exported pair must meet the
# password contract: the PKCS#12 refuses the empty passphrase and a wrong one,
# and opens only with the Password its own profile declares. Reusable so every
# export run in the suite is judged by the same three checks; the value is read
# back out of the profile into <pass file> (the suite's 0700 work directory) and
# never printed.
check_export_pair() {
    local id="$1" label="$2" pw="$3"
    if openssl pkcs12 -in "$exports/$id.p12" -passin pass: -noout >/dev/null 2>&1; then
        fail "$label: PKCS#12 opens with the empty password (identity must be encrypted)"
    else
        ok "$label: PKCS#12 rejects the empty password"
    fi
    if openssl pkcs12 -in "$exports/$id.p12" -passin pass:not-the-profile-password -noout >/dev/null 2>&1; then
        fail "$label: PKCS#12 accepted a wrong password (negative control)"
    else
        ok "$label: PKCS#12 rejects a wrong password (negative control)"
    fi
    if profile_pass "$exports/$id.mobileconfig" "$pw"; then
        if openssl pkcs12 -in "$exports/$id.p12" -passin "file:$pw" -noout >/dev/null 2>&1; then
            ok "$label: PKCS#12 opens with the profile Password"
            local p12_info
            p12_info=$(openssl pkcs12 -in "$exports/$id.p12" -passin "file:$pw" -info -noout 2>&1 || true)
            if printf '%s\n' "$p12_info" | grep -q 'PBES2' \
                && printf '%s\n' "$p12_info" | grep -q 'PBKDF2' \
                && printf '%s\n' "$p12_info" | grep -q 'AES-256-CBC' \
                && printf '%s\n' "$p12_info" | grep -qi 'MAC: sha256'; then
                ok "$label: PKCS#12 uses PBES2/PBKDF2/AES-256-CBC and MAC SHA-256"
            else
                fail "$label: PKCS#12 does not use the required modern iOS algorithms"
            fi
        else
            fail "$label: PKCS#12 does not open with the profile Password"
        fi
    else
        fail "$label: profile declares no non-empty Password for its PKCS#12"
    fi
    rm -f "$pw"
    return 0
}
# assert_identity_preserved <id> <label> — export re-wraps the already issued
# identity in a fresh PKCS#12 and profile; it must never generate a new key or
# sign a new certificate. Compared against $issued_serial / $issued_key_sha
# captured right after issue: the serial identifies the certificate, the digest
# identifies the stored key. Both are safe test metadata (a serial is public, a
# sha256 does not reveal the key); no key or passphrase byte is read or printed.
assert_identity_preserved() {
    local id="$1" label="$2" serial key
    serial=$(client_serial "$id")
    key=$(sha "$root/clients/$id/client.key" 2>/dev/null || true)
    if [ -z "$issued_serial" ] || [ -z "$issued_key_sha" ]; then
        fail "$label: no baseline to compare against (serial or key digest unreadable at issue time)"
    elif [ -z "$serial" ] || [ -z "$key" ]; then
        fail "$label: the issued certificate or key of $id is gone"
    elif [ "$serial" != "$issued_serial" ]; then
        fail "$label: issued certificate replaced (serial $issued_serial -> $serial)"
    elif [ "$key" != "$issued_key_sha" ]; then
        fail "$label: client key of $id regenerated (sha256 $issued_key_sha -> $key)"
    else
        ok "$label: issued certificate (serial $serial) and client key preserved"
    fi
    return 0
}
# want_ok <label> <args...>
# A failed check is recorded, never propagated: this suite runs under set -e
# and a returning 1 here aborts the script before the final summary, hiding
# every later check. The exit status comes from the summary at the end.
want_ok() {
    local label="$1"; shift
    if "$cli" --root "$root" "$@" >"$log" 2>&1; then ok "$label"; else
        fail "$label"; sed 's/^/     | /' "$log"
    fi
    return 0
}
# want_fail <label> <pattern> <args...>  — refused, mentioning the cause
want_fail() {
    local label="$1" pattern="$2"; shift 2
    if "$cli" --root "$root" "$@" >"$log" 2>&1; then
        fail "$label: expected refusal, command succeeded"
        sed 's/^/     | /' "$log"
        return 0
    fi
    if ! grep -qiE "$pattern" "$log"; then
        fail "$label: refused without naming the cause"
        printf '       wanted /%s/\n' "$pattern"
        sed 's/^/     | /' "$log"
    else
        ok "$label"
    fi
    return 0
}

[ -x "$cli" ] || { printf 'FAIL %s is missing or not executable\n' "$cli"; exit 1; }

# --- 1. init ---

want_ok "init: first run succeeds" init

for f in pki/ca.key pki/ca.crt vpn/server.key vpn/server.crt vpn/web.key vpn/web.crt vpn/client-ca.crt; do
    [ -f "$root/$f" ] && ok "init: $f created" || fail "init: $f missing"
done
for f in pki/ca.key vpn/server.key vpn/web.key; do
    if [ -f "$root/$f" ] && [ "$(mode "$root/$f")" = "600" ]; then
        ok "init: $f mode 0600"
    else
        fail "init: $f is missing or does not have mode 0600"
    fi
done
# The CA directory stays owner-only; the vpn directory holds the two public
# files the DynamicUser service reads directly (server.crt, client-ca.crt),
# so it must be traversable (0711) while server.key (0600) stays unreadable.
[ "$(mode "$root/pki")" = "700" ] \
    && ok "init: pki directory mode 0700" || fail "init: pki directory mode $(mode "$root/pki"), want 700"
[ "$(mode "$root/vpn")" = "711" ] \
    && ok "init: vpn directory mode 0711" || fail "init: vpn directory mode $(mode "$root/vpn"), want 711"
grep -q -- '-----BEGIN PRIVATE KEY-----' "$root/pki/ca.key" \
    && ! grep -q -- 'ENCRYPTED' "$root/pki/ca.key" \
    && ok "init: ca.key unencrypted PEM" || fail "init: ca.key is not an unencrypted PEM key"
# Standard key size, not an off-standard value: every generated RSA key pair
# is 3072-bit (the value the deferred review asked for; 3076 is not a multiple
# of 8 and no standard recommends it).
for f in pki/ca.key vpn/server.key vpn/web.key; do
    if [ -f "$root/$f" ] && openssl pkey -in "$root/$f" -noout -text 2>/dev/null | head -n 1 | grep -q '3072 bit'; then
        ok "init: $f is a 3072-bit RSA key"
    else
        fail "init: $f is missing or is not a 3072-bit RSA key"
    fi
done
openssl verify -CAfile "$root/pki/ca.crt" "$root/pki/ca.crt" >/dev/null 2>&1 \
    && ok "init: CA certificate is self-consistent" || fail "init: CA certificate does not verify"
openssl x509 -in "$root/pki/ca.crt" -noout -ext basicConstraints 2>/dev/null | grep -q 'CA:TRUE' \
    && ok "init: CA has CA:TRUE" || fail "init: CA certificate lacks CA:TRUE"
openssl x509 -in "$root/pki/ca.crt" -noout -ext keyUsage 2>/dev/null \
    | grep -q 'Certificate Sign, CRL Sign' \
    && ok "init: CA can sign certificates and CRLs" || fail "init: CA lacks keyCertSign or cRLSign"
if has_common_subject "$root/pki/ca.crt" 'DC VPN CA' 'admin@niakrisn.ru'; then
    ok "init: CA subject has the required organization fields and email"
else
    fail "init: CA subject fields or administrator email are incorrect"
fi
cmp -s "$root/pki/ca.crt" "$root/vpn/client-ca.crt" \
    && ok "init: vpn/client-ca.crt matches the CA" || fail "init: vpn/client-ca.crt differs from the CA certificate"
[ "$(san "$root/vpn/server.crt")" = "$server_id" ] \
    && ok "init: server certificate has SAN $server_id" || fail "init: server SAN is '$(san "$root/vpn/server.crt")'"
if has_common_subject "$root/vpn/server.crt" "$server_id"; then
    ok "init: IKE server subject has the required organization fields"
else
    fail "init: IKE server subject fields are incorrect"
fi
openssl verify -CAfile "$root/pki/ca.crt" "$root/vpn/server.crt" >/dev/null 2>&1 \
    && ok "init: server chain verifies against the CA" || fail "init: server chain does not verify"
openssl x509 -in "$root/vpn/server.crt" -noout -ext extendedKeyUsage 2>/dev/null | grep -q 'TLS Web Server Authentication' \
    && ok "init: server certificate is fit for server authentication" || fail "init: server certificate lacks serverAuth EKU"
[ "$(san "$root/vpn/web.crt")" = "$web_id" ] \
    && ok "init: HTTPS certificate has SAN $web_id" || fail "init: HTTPS SAN is '$(san "$root/vpn/web.crt")'"
if has_common_subject "$root/vpn/web.crt" "$web_id"; then
    ok "init: HTTPS subject has the required organization fields"
else
    fail "init: HTTPS subject fields are incorrect"
fi
openssl verify -CAfile "$root/pki/ca.crt" "$root/vpn/web.crt" >/dev/null 2>&1 \
    && ok "init: HTTPS chain verifies against the CA" || fail "init: HTTPS chain does not verify"
openssl x509 -in "$root/vpn/web.crt" -noout -ext extendedKeyUsage 2>/dev/null | grep -q 'TLS Web Server Authentication' \
    && ok "init: HTTPS certificate is fit for server authentication" || fail "init: HTTPS certificate lacks serverAuth EKU"
old_ca_sha=$(sha "$root/pki/ca.crt" 2>/dev/null || true)
old_ike_key_sha=$(sha "$root/vpn/server.key" 2>/dev/null || true)
old_ike_cert_sha=$(sha "$root/vpn/server.crt" 2>/dev/null || true)
old_web_key_sha=$(sha "$root/vpn/web.key" 2>/dev/null || true)
old_web_cert_sha=$(sha "$root/vpn/web.crt" 2>/dev/null || true)
want_ok "web-cert: reissues HTTPS certificate without replacing CA/IKE/client keys" web-cert
if [ -n "$old_ca_sha" ] && [ "$(sha "$root/pki/ca.crt")" = "$old_ca_sha" ] \
    && [ "$(sha "$root/vpn/server.key")" = "$old_ike_key_sha" ] \
    && [ "$(sha "$root/vpn/server.crt")" = "$old_ike_cert_sha" ] \
    && [ "$(sha "$root/vpn/web.key")" = "$old_web_key_sha" ]; then
    ok "web-cert: CA, IKE identity and HTTPS key preserved"
else
    fail "web-cert: unrelated PKI files changed"
fi
if [ -n "$old_web_cert_sha" ] && [ "$(sha "$root/vpn/web.crt")" != "$old_web_cert_sha" ]; then
    ok "web-cert: HTTPS certificate replaced"
else
    fail "web-cert: HTTPS certificate was not replaced"
fi
[ "$(san "$root/vpn/web.crt")" = "$web_id" ] \
    && ok "web-cert: HTTPS certificate has SAN $web_id" || fail "web-cert: HTTPS SAN is '$(san "$root/vpn/web.crt")'"
if has_common_subject "$root/vpn/web.crt" "$web_id"; then
    ok "web-cert: HTTPS subject matches the stats identity"
else
    fail "web-cert: HTTPS subject is incorrect"
fi
openssl verify -CAfile "$root/pki/ca.crt" "$root/vpn/web.crt" >/dev/null 2>&1 \
    && ok "web-cert: certificate verifies with the existing CA" || fail "web-cert: certificate does not verify"
if [ -s "$root/vpn/server.crt" ] && [ -s "$root/vpn/web.crt" ]; then
    server_pub=$(cert_public_key_sha "$root/vpn/server.crt")
    web_pub=$(cert_public_key_sha "$root/vpn/web.crt")
    if [ -n "$server_pub" ] && [ -n "$web_pub" ] && [ "$server_pub" != "$web_pub" ]; then
        ok "init: IKE and HTTPS certificates use different public keys"
    else
        fail "init: IKE and HTTPS certificates must use different public keys"
    fi
else
    fail "init: cannot compare public keys because a server certificate is missing"
fi
[ "$(mode "$exports")" = "700" ] \
    && ok "init: exports directory mode 0700" || fail "init: exports mode $(mode "$exports")"

# The digest is taken over an absent file when init is broken; the failing
# substitution must not abort the suite under set -e, the comparison below
# reports it as a failure instead.
h_before=$(sha "$root/pki/ca.key" 2>/dev/null || true)
want_fail "init: second run refuses to overwrite" 'already' init
h_after=$(sha "$root/pki/ca.key" 2>/dev/null || true)
if [ -n "$h_before" ] && [ "$h_after" = "$h_before" ]; then
    ok "init: existing CA key untouched after refused init"
else
    fail "init: CA key is missing or changed after refused init"
fi
rm -f "$root/vpn/server.crt"
want_fail "init: run with a partially existing PKI refuses" 'already' init
[ ! -e "$root/vpn/server.crt" ] \
    && ok "init: refused init created no server certificate" || fail "init: refused init created server.crt"

# --- 2. issue ---

want_ok "issue: phone-01" issue phone-01
want_ok "issue: laptop.mac" issue laptop.mac
want_ok "issue: desk-02" issue desk-02

# Profile generation failure must not leave a half-issued identity or replace
# either half of an existing export pair.
mkdir -p "$work/fail-python"
printf '#!/bin/sh\nexit 1\n' > "$work/fail-python/python3"
chmod 755 "$work/fail-python/python3"
if PATH="$work/fail-python:$PATH" "$cli" --root "$root" issue failed-profile >"$log" 2>&1; then
    fail "issue: profile writer failure accepted"
elif [ -e "$root/clients/failed-profile" ] || [ "$(count_exports failed-profile)" -ne 0 ]; then
    fail "issue: profile writer failure left client artifacts"
else
    ok "issue: profile writer failure leaves no client artifacts"
fi
before_p12=$(sha "$exports/phone-01.p12")
before_profile=$(sha "$exports/phone-01.mobileconfig")
if PATH="$work/fail-python:$PATH" "$cli" --root "$root" export phone-01 >"$log" 2>&1; then
    fail "export: profile writer failure accepted"
elif [ "$(sha "$exports/phone-01.p12")" != "$before_p12" ] || [ "$(sha "$exports/phone-01.mobileconfig")" != "$before_profile" ]; then
    fail "export: profile writer failure changed the export pair"
else
    ok "export: profile writer failure preserves the export pair"
fi

for id in phone-01 laptop.mac; do
    [ -f "$root/clients/$id/client.key" ] && ok "issue: $id key stored" || fail "issue: $id key missing"
    [ -f "$root/clients/$id/client.crt" ] && ok "issue: $id certificate stored" || fail "issue: $id certificate missing"
    [ -f "$exports/$id.p12" ] && ok "issue: $id PKCS#12 in the exports directory" || fail "issue: $id PKCS#12 missing"
    [ "$(mode "$root/clients/$id/client.key")" = "600" ] \
        && ok "issue: $id key mode 0600" || fail "issue: $id key mode $(mode "$root/clients/$id/client.key")"
    [ "$(mode "$exports/$id.p12")" = "600" ] \
        && ok "issue: $id PKCS#12 mode 0600" || fail "issue: $id PKCS#12 mode $(mode "$exports/$id.p12")"
    openssl verify -CAfile "$root/pki/ca.crt" "$root/clients/$id/client.crt" >/dev/null 2>&1 \
        && ok "issue: $id chain verifies against the CA" || fail "issue: $id chain does not verify"
    openssl verify "$root/clients/$id/client.crt" >/dev/null 2>&1 \
        && fail "issue: $id verified without a trust anchor (negative control)" \
        || ok "issue: $id does not verify without the CA (negative control)"
    san "$root/clients/$id/client.crt" | grep -qxF "$id.vpn.ssh-gate" \
        && ok "issue: $id has a DNS SAN derived from the id" || fail "issue: $id lacks its DNS SAN"
    if has_common_subject "$root/clients/$id/client.crt" "$id.vpn.ssh-gate"; then
        ok "issue: $id subject has the required organization fields and unique CN"
    else
        fail "issue: $id subject fields or CN are incorrect"
    fi
    openssl x509 -in "$root/clients/$id/client.crt" -noout -ext extendedKeyUsage 2>/dev/null | grep -q 'TLS Web Client Authentication' \
        && ok "issue: $id certificate is fit for client authentication" || fail "issue: $id certificate lacks clientAuth EKU"
    grep -q -- '-----BEGIN PRIVATE KEY-----' "$root/clients/$id/client.key" \
        && ! grep -q -- 'ENCRYPTED' "$root/clients/$id/client.key" \
        && ok "issue: $id key is unencrypted PEM" || fail "issue: $id key is not unencrypted PEM"
    openssl pkey -in "$root/clients/$id/client.key" -passin pass: -noout >/dev/null 2>&1 \
        && ok "issue: $id key loads with the empty password" || fail "issue: $id key does not load with the empty password"
    # The exported PKCS#12 carries the client key, so it must be encrypted: the
    # empty passphrase and any wrong one are refused, and the only value that
    # opens it is the Password of the matching profile (that pairing is what lets
    # the device unlock the identity without the user typing anything).
    if openssl pkcs12 -in "$exports/$id.p12" -passin pass: -noout >/dev/null 2>&1; then
        fail "issue: $id PKCS#12 opens with the empty password (identity must be encrypted)"
    else
        ok "issue: $id PKCS#12 rejects the empty password"
    fi
    if openssl pkcs12 -in "$exports/$id.p12" -passin pass:not-the-profile-password -noout >/dev/null 2>&1; then
        fail "issue: $id PKCS#12 accepted a wrong password (negative control)"
    else
        ok "issue: $id PKCS#12 rejects a wrong password (negative control)"
    fi
    pw_file="$work/$id.pass"
    if profile_pass "$exports/$id.mobileconfig" "$pw_file"; then
        if openssl pkcs12 -in "$exports/$id.p12" -passin "file:$pw_file" -noout >/dev/null 2>&1; then
            ok "issue: $id PKCS#12 opens with the profile Password"
        else
            fail "issue: $id PKCS#12 does not open with the profile Password"
        fi
        openssl pkcs12 -in "$exports/$id.p12" -passin "file:$pw_file" -nokeys -clcerts 2>/dev/null \
            | grep -q -- '-----BEGIN CERTIFICATE-----' \
            && ok "issue: $id PKCS#12 carries the client certificate" || fail "issue: $id PKCS#12 has no client certificate"
        openssl pkcs12 -in "$exports/$id.p12" -passin "file:$pw_file" -nokeys -cacerts 2>/dev/null \
            | grep -q -- '-----BEGIN CERTIFICATE-----' \
            && ok "issue: $id PKCS#12 carries the CA chain" || fail "issue: $id PKCS#12 has no CA certificate"
    else
        fail "issue: $id profile declares no non-empty Password for its PKCS#12"
    fi
    rm -f "$pw_file"
done

s_phone=$(san "$root/clients/phone-01/client.crt" || true)
s_desk=$(san "$root/clients/desk-02/client.crt" || true)
if [ -z "$s_phone" ] || [ -z "$s_desk" ]; then
    fail "issue: cannot compare DNS SANs, at least one is missing"
elif [ "$s_phone" = "$s_desk" ]; then
    fail "issue: DNS SANs of two clients are not unique"
else
    ok "issue: DNS SANs are unique per client"
fi

want_fail "issue: duplicate id" 'already' issue phone-01
want_fail "issue: empty id" 'client id' issue ''
want_fail "issue: dotdot id" 'client id' issue '../evil'
want_fail "issue: absolute path id" 'client id' issue '/etc/passwd'
want_fail "issue: embedded slash id" 'client id' issue 'a/b'
want_fail "issue: xml metacharacters id" 'client id' issue 'x<y>&z'
# Two length limits bound an id, both refused at validation before openssl
# can fail obscurely mid-issue: one DNS label (the id is the first label of
# <id>.vpn.ssh-gate, so 63 is the cap), and the 64-character X.509
# commonName: openssl refuses a longer CN ("string too long: maxsize=64",
# verified on 3.5.10 and 4.1.1) and the CN is <id>.vpn.ssh-gate, 13
# characters wider than the id. Boundaries, not values beyond them: 51 issues, 52 is refused for the
# certificate name, 64 is refused as longer than one DNS label.
want_ok "issue: 51-character id (commonName limit) accepted" issue "$(printf 'a%.0s' $(seq 1 51))"
want_fail "issue: 52-character id refused for the certificate name" 'common name' issue "$(printf 'a%.0s' $(seq 1 52))"
want_fail "issue: 64-character id refused" 'longer than 63' issue "$(printf 'a%.0s' $(seq 1 64))"
stray=""
for p in "$work/evil" "$root/evil" "$root/etc"; do
    [ -e "$p" ] && stray="$stray $p"
done
[ -z "$stray" ] && ok "issue: refused ids created nothing" \
    || fail "issue: refused ids left artifacts:$stray"
if find "$root/clients" -name '*..*' -print -quit 2>/dev/null | grep -q .; then
    fail "issue: traversal id reached the clients directory"
else
    ok "issue: no traversal entries in the clients directory"
fi
if find "$root" -name '*.srl' -print -quit | grep -q .; then
    fail "issue: a serial file leaked next to the CA"
else
    ok "issue: no serial files leaked into the state tree"
fi

# --- 3. list ---

want_ok "list: succeeds" list
for id in phone-01 laptop.mac desk-02; do
    grep -q "$id" "$log" && ok "list: shows $id" || fail "list: $id not shown"
done
grep -q 'NOT_BEFORE' "$log" && grep -q 'NOT_AFTER' "$log" && grep -q 'GMT' "$log" \
    && ok "list: shows validity dates" || fail "list: validity dates missing"
if grep -qE 'PRIVATE KEY|BEGIN CERTIFICATE|\.p12|mobileconfig' "$log"; then
    fail "list: output contains private material"
    sed 's/^/     | /' "$log"
else
    ok "list: output contains no private material"
fi

# --- 4. export ---

# Baseline of the identity `issue phone-01` created, captured before any export
# runs (section 3 is a read-only `list`). `export` must reuse this exact
# certificate and key and regenerate only the passphrase, the PKCS#12 and the
# profile: a device that already trusts the issued certificate has to keep
# trusting the identity a re-exported profile describes, and the operator's
# copy of client.key must stay the one the certificate was issued for.
issued_serial=$(client_serial phone-01)
issued_key_sha=$(sha "$root/clients/phone-01/client.key" 2>/dev/null || true)
if [ -n "$issued_serial" ] && [ -n "$issued_key_sha" ]; then
    ok "export: baseline of the issued identity captured"
else
    fail "export: could not capture the issued serial and key digest"
fi

want_ok "export: phone-01" export phone-01
[ -f "$exports/phone-01.mobileconfig" ] \
    && ok "export: profile written" || fail "export: profile missing"
[ "$(mode "$exports/phone-01.mobileconfig")" = "600" ] \
    && ok "export: profile mode 0600" || fail "export: profile mode $(mode "$exports/phone-01.mobileconfig")"
# Same contract as at issue time, checked on the re-exported pair: the PKCS#12
# is encrypted, and the profile's Password is the value that opens it.
check_export_pair phone-01 "export" "$work/export-01.pass"
# Export run 1 left the stored identity untouched.
assert_identity_preserved phone-01 "export: run 1"
# Re-export is the operation the operator runs to hand a device a fresh profile
# (the passphrase is regenerated per run), so it is exercised twice: the identity
# behind the regenerated pair must stay exactly the issued one.
want_ok "export: phone-01 again" export phone-01
assert_identity_preserved phone-01 "export: run 2"
# The pair the second run regenerated meets the same password contract.
check_export_pair phone-01 "export: run 2" "$work/export-02.pass"

# The passphrase exists only in the scratch directory, which the exit handler is
# supposed to remove. TMPDIR points into the work tree, so an empty listing here
# means both the file and its directory are gone after a normal run; a refused
# or failed export must clean up the same way.
leftovers=$(find "$tmp_root" -mindepth 1 -maxdepth 1 -name 'ssh-gate-vpn-pki.*' -print 2>/dev/null)
if [ -z "$leftovers" ]; then
    ok "export: scratch directory with the passphrase file is removed at exit"
else
    fail "export: scratch directories survived the run:$leftovers"
fi
leaked_pass=$(find "$root" "$exports" -name '*.pass' -print 2>/dev/null)
if [ -z "$leaked_pass" ]; then
    ok "export: no passphrase file left in the state tree"
else
    fail "export: passphrase file left in the state tree:$leaked_pass"
fi

if command -v plutil >/dev/null 2>&1 && plutil -lint "$exports/phone-01.mobileconfig" >/dev/null 2>&1; then
    ok "export: profile passes plutil -lint"
elif command -v plutil >/dev/null 2>&1; then
    fail "export: profile fails plutil -lint"
else
    printf 'note plutil is unavailable, plistlib is the parser of record\n'
fi

if python3 - "$exports/phone-01.mobileconfig" "$root/pki/ca.crt" "$exports/phone-01.p12" "$server_id" phone-01 <<'PY'
import plistlib, re, sys

path, ca_pem, p12_path, server, client = sys.argv[1:6]
failures = []

with open(path, "rb") as fh:
    prof = plistlib.load(fh)

if prof.get("PayloadType") != "Configuration":
    failures.append("PayloadType is not Configuration")
if prof.get("PayloadDisplayName") != "Work":
    failures.append("profile PayloadDisplayName is %r, want 'Work'" % (prof.get("PayloadDisplayName"),))
content = prof.get("PayloadContent") or []
uuid_re = re.compile(r"^[0-9a-fA-F-]{36}$")
by_uuid, certs, vpns, dns_payloads = {}, [], [], []
for p in content:
    if p.get("PayloadType") in ("com.apple.security.pem", "com.apple.security.pkcs12"):
        certs.append(p)
    if p.get("PayloadType") == "com.apple.vpn.managed":
        vpns.append(p)
    if p.get("PayloadType") == "com.apple.managed.dns":
        dns_payloads.append(p)
    u = p.get("PayloadUUID", "")
    if uuid_re.match(u):
        by_uuid[u] = p
if len(vpns) != 1:
    failures.append("expected exactly one VPN payload, got %d" % len(vpns))
if len(certs) != 2:
    failures.append("expected one PEM root and one PKCS#12 payload, got %d" % len(certs))
rootcert = [c for c in certs if c.get("PayloadType") == "com.apple.security.pem"]
ident = [c for c in certs if c.get("PayloadType") == "com.apple.security.pkcs12"]
if not rootcert:
    failures.append("no PEM root certificate payload")
if not ident:
    failures.append("no PKCS#12 client identity payload")
# plistlib decodes <data> to bytes: the payload bytes must equal the file bytes
if rootcert:
    with open(ca_pem, "rb") as fh:
        if rootcert[0].get("PayloadContent") != fh.read():
            failures.append("root certificate payload does not match ca.crt")
if ident:
    with open(p12_path, "rb") as fh:
        if ident[0].get("PayloadContent") != fh.read():
            failures.append("PKCS#12 payload differs from the exported .p12")
    # The profile must carry the same value that encrypts the PKCS#12: Apple
    # documents Password as an optional string of the payload and says the
    # installer asks for the passphrase when the profile does not declare it.
    # Apple does not document that an empty Password suppresses the prompt, and
    # on the target device it did not, so the suite requires a non-empty value
    # long enough to be a real passphrase. Apple's com.apple.security.pkcs12
    # schema names the keys Password and PayloadCertificateFileName; the payload
    # type stays the supported com.apple.security.pkcs12.
    if ident[0].get("PayloadType") != "com.apple.security.pkcs12":
        failures.append("identity payload type is %r, want com.apple.security.pkcs12"
                        % (ident[0].get("PayloadType"),))
    if "Password" not in ident[0]:
        failures.append("identity payload has no Password key (installer prompts for it)")
    elif not ident[0]["Password"]:
        failures.append("identity Password is empty, want the generated 256-bit passphrase")
    elif len(ident[0]["Password"]) < 32:
        failures.append("identity Password is %d characters, want a base64 256-bit value"
                        % len(ident[0]["Password"]))
    want_name = "%s.p12" % client
    if ident[0].get("PayloadCertificateFileName") != want_name:
        failures.append("PayloadCertificateFileName is %r, want %r"
                        % (ident[0].get("PayloadCertificateFileName"), want_name))
if vpns:
    v = vpns[0]
    if v.get("VPNType") != "IKEv2":
        failures.append("VPN payload is not VPNType IKEv2 (got %r)" % (v.get("VPNType"),))
    if v.get("PayloadDisplayName") != "Work":
        failures.append("VPN PayloadDisplayName is %r, want 'Work'" % (v.get("PayloadDisplayName"),))
    if v.get("OnDemandEnabled") != 0:
        failures.append("OnDemandEnabled is %r, want 0 so users can keep VPN disconnected"
                        % (v.get("OnDemandEnabled"),))
    if v.get("OnDemandRules"):
        failures.append("OnDemandRules is non-empty, so the profile can reconnect automatically")
    ike = v.get("IKEv2")
    if not isinstance(ike, dict):
        failures.append("no IKEv2 configuration dictionary")
    else:
        # Apple's com.apple.vpn.managed IKEv2 dictionary names the server
        # RemoteAddress ("The IP address or host name of the VPN server.") and
        # the remote identity RemoteIdentifier; it defines no ServerAddress and
        # no ServerIdentifier key. A profile that declares only the latter two
        # leaves the server unset, and the observed device behaviour of such a
        # profile is a rejected payload ("Missing server address"). Whether the
        # device accepts this profile is confirmed by importing it, not here.
        if ike.get("RemoteAddress") != server:
            failures.append("RemoteAddress is %r, want %r" % (ike.get("RemoteAddress"), server))
        if ike.get("RemoteIdentifier") != server:
            failures.append("RemoteIdentifier is %r, want %r" % (ike.get("RemoteIdentifier"), server))
        for undefined in ("ServerAddress", "ServerIdentifier"):
            if undefined in ike:
                failures.append("IKEv2 declares %s, a key the Apple IKEv2 schema does not "
                                "define, so the server address stays unset" % undefined)
        if ike.get("AuthenticationMethod") != "Certificate":
            failures.append("AuthenticationMethod is %r" % (ike.get("AuthenticationMethod"),))
        if ike.get("LocalIdentifier") != client + ".vpn.ssh-gate":
            failures.append("LocalIdentifier is %r, want %r" % (ike.get("LocalIdentifier"), client + ".vpn.ssh-gate"))
        # Apple's com.apple.vpn.managed IKEv2 schema names the client identity
        # with PayloadCertificateUUID, whose value is the PayloadUUID of the
        # com.apple.security.pkcs12 payload carried by the same profile. The
        # schema defines no UserCertificate key, so a profile that binds the
        # identity through that key leaves it unbound; the observed client
        # behaviour of such a profile is a username prompt. Whether the prompt is
        # gone is confirmed by importing the profile on the target device, not
        # by this suite.
        if "UserCertificate" in ike:
            failures.append("IKEv2 declares UserCertificate, a key the Apple IKEv2 schema "
                            "does not define, so the client identity stays unbound")
        cert_uuid = ike.get("PayloadCertificateUUID")
        if not cert_uuid:
            failures.append("IKEv2 has no PayloadCertificateUUID (client identity is not bound)")
        elif cert_uuid not in by_uuid:
            failures.append("PayloadCertificateUUID %r references no payload" % (cert_uuid,))
        elif ident and cert_uuid != ident[0].get("PayloadUUID"):
            failures.append("PayloadCertificateUUID %r does not reference the PKCS#12 identity payload %r"
                            % (cert_uuid, ident[0].get("PayloadUUID")))
        rc = ike.get("RemoteCertificateAnchorUUID")
        if not isinstance(rc, list) or not rc or not all(u in by_uuid for u in rc):
            failures.append("RemoteCertificateAnchorUUID %r references no payload" % (rc,))
if len(dns_payloads) != 1:
    failures.append("expected exactly one managed DNS payload, got %d" % len(dns_payloads))
else:
    dns = dns_payloads[0]
    if dns.get("SupplementalMatchDomains") != ["stats.niakrisn.ru"]:
        failures.append("SupplementalMatchDomains is %r, want ['stats.niakrisn.ru']"
                        % (dns.get("SupplementalMatchDomains"),))
    if dns.get("ServerAddresses") != ["10.77.0.1"]:
        failures.append("ServerAddresses is %r, want ['10.77.0.1']" % (dns.get("ServerAddresses"),))
for f in failures:
    print("  " + f)
sys.exit(1 if failures else 0)
PY
then
    ok "export: profile is a valid plist with identity, root CA and remote identifier"
else
    fail "export: profile check"
fi

want_fail "export: unknown id" 'not issued' export nosuch-client
n=$(count_exports nosuch-client)
[ "$n" = "0" ] && ok "export: unknown id produced no artifacts" \
    || fail "export: unknown id left $n artifact(s)"
want_fail "export: invalid id is validated" 'client id' export '../etc/passwd'

# Private material must never reach the arguments of the profile writer: argv
# is world-readable through ps and /proc/<pid>/cmdline. The shim records every
# argument python3 is invoked with, then chains to the real interpreter, so the
# profile is still written by the real code path under test.
real_python3=$(command -v python3 || true)
if [ -z "$real_python3" ]; then
    printf 'note python3 is unavailable, skipping the argument exposure check\n'
else
    shim_dir="$work/shim"
    argv_log="$work/python-argv.log"
    mkdir -p "$shim_dir"
    cat >"$shim_dir/python3" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$@" >>'$argv_log'
# When an argument names the passphrase file, record its mode: the file exists
# only while the profile writer runs, so this is the only moment its
# permissions can be observed without changing the code under test.
for a in "\$@"; do
    case "\$a" in
        *.pass)
            if [ -e "\$a" ]; then
                m=\$( { stat -c '%a' "\$a" 2>/dev/null || stat -f '%Lp' "\$a" 2>/dev/null; } )
                printf 'passmode %s %s\n' "\$m" "\$a" >>'$argv_log'
            fi
            ;;
    esac
done
exec '$real_python3' "\$@"
EOF
    chmod 700 "$shim_dir/python3"
    if PATH="$shim_dir:$PATH" "$cli" --root "$root" export phone-01 >"$log" 2>&1; then
        [ -s "$argv_log" ] \
            && ok "export: python3 invocations were observed" \
            || fail "export: python3 shim recorded no arguments"
        grep -F "$tmp_root/" "$argv_log" | grep -qF '/exports/phone-01.p12' \
            && ok "export: python3 receives the PKCS#12 path" \
            || fail "export: python3 was not given the PKCS#12 path"
        grep -qxF "$root/pki/ca.crt" "$argv_log" \
            && ok "export: python3 receives the CA certificate path" \
            || fail "export: python3 was not given the CA certificate path"
        if grep -qE '^[A-Za-z0-9+/]{64,}={0,2}$' "$argv_log"; then
            fail "export: python3 arguments carry a base64 blob"
            grep -oE '^[A-Za-z0-9+/]{64,}' "$argv_log" | cut -c1-40 | sed 's/^/     | /'
        else
            ok "export: python3 arguments carry no base64 blob"
        fi
        # Precise check: no argument may be built from the bytes of either
        # artifact. The PKCS#12 is the one that carries the client key.
        leak=""
        for artifact in "$root/pki/ca.crt" "$exports/phone-01.p12"; do
            art_b64_head=$(base64 < "$artifact" 2>/dev/null | tr -d '\n' | cut -c1-64 || true)
            if [ -z "$art_b64_head" ]; then
                leak="$leak unreadable:$artifact"
            elif grep -qF -- "$art_b64_head" "$argv_log"; then
                leak="$leak $artifact"
            fi
        done
        if [ -n "$leak" ]; then
            fail "export: artifact bytes leaked into python3 arguments:$leak"
        else
            ok "export: neither the CA certificate nor the PKCS#12 is in the arguments"
        fi
        # The generated passphrase must reach python3 as a path only. The value is
        # read back out of the profile the shim run just wrote, so the comparison
        # is against the real passphrase of this run without printing it.
        pw_check="$work/shim-pass.check"
        if profile_pass "$exports/phone-01.mobileconfig" "$pw_check"; then
            if grep -qF -f "$pw_check" "$argv_log"; then
                fail "export: python3 arguments carry the passphrase value itself"
            else
                ok "export: python3 arguments carry no passphrase value"
            fi
            rm -f "$pw_check"
        else
            fail "export: cannot read the profile Password to check the arguments"
        fi
        if grep -qE '\.pass$' "$argv_log"; then
            ok "export: python3 receives the passphrase file path"
        else
            fail "export: python3 was not given the passphrase file path"
        fi
        # The recorded mode proves the passphrase file is owner-only while the
        # profile is written (the file is gone by the time the command returns).
        # || true: the suite runs under pipefail, and a missing marker is a check
        # failure reported below, not a reason to abort the whole run.
        pass_mode=$( { grep -E '^passmode ' "$argv_log" || true; } | head -n 1 | awk '{print $2}')
        case "$pass_mode" in
            600) ok "export: passphrase file mode 0600 while the profile is written" ;;
            "") fail "export: no passphrase file was observed by the shim" ;;
            *) fail "export: passphrase file mode $pass_mode, want 600" ;;
        esac
        [ -s "$exports/phone-01.mobileconfig" ] \
            && ok "export: profile still written through the shim" \
            || fail "export: profile not written through the shim"
    else
        fail "export: run through the python3 shim failed"
        sed 's/^/     | /' "$log"
    fi
fi

# --- 5. argument handling and the default root ---

if "$cli" nosuch-command >"$log" 2>&1; then
    fail "usage: unknown command accepted"
else
    grep -qi 'unknown command' "$log" \
        && ok "usage: unknown command refused" || fail "usage: unknown command not refused cleanly"
fi
if "$cli" --root >"$log" 2>&1; then fail "usage: --root without a value accepted"
elif grep -qi 'requires' "$log"; then ok "usage: --root without a value refused"
else fail "usage: --root without a value refused without a clear message"; fi
if "$cli" --root '' init >"$log" 2>&1; then fail "usage: empty --root accepted"
elif grep -qi 'absolute' "$log"; then ok "usage: empty --root refused"
else fail "usage: empty --root refused without a clear message"; fi
if "$cli" --root relative/dir init >"$log" 2>&1; then fail "usage: relative --root accepted"
elif grep -qi 'absolute' "$log"; then ok "usage: relative --root refused"
else fail "usage: relative --root refused without a clear message"; fi
if "$cli" --root / init >"$log" 2>&1; then fail "usage: --root / accepted"
elif grep -qi 'root' "$log"; then ok "usage: --root / refused"
else fail "usage: --root / refused without a clear message"; fi
# Same guard through the spellings that normalize to the filesystem root only
# after the trailing slashes are stripped.
for bare in '//' '///'; do
    if "$cli" --root "$bare" init >"$log" 2>&1; then fail "usage: --root $bare accepted"
    elif grep -qiE 'filesystem root|dedicated directory' "$log"; then ok "usage: --root $bare refused"
    else fail "usage: --root $bare refused without naming the filesystem root"; fi
done
# "." and ".." components make the argument denote another directory than the
# one its text names — /./ is the filesystem root itself — so they are refused
# rather than resolved.
for dotted in '/.' '/./' '/.//' '/a/.' '/a/./b' '/a/..' '/etc/ssh-gate/..'; do
    if "$cli" --root "$dotted" init >"$log" 2>&1; then fail "usage: --root $dotted accepted"
    elif grep -qi "path components" "$log"; then ok "usage: --root $dotted refused"
    else fail "usage: --root $dotted refused without naming the path components"; fi
done
# Dotted names that are not whole components and hidden directories stay legal.
for name in plain dotted hidden; do
    case "$name" in
        plain) legal="$root" ;;
        dotted) legal="$root.d" ;;
        hidden) legal="$work/.hidden" ;;
    esac
    if "$cli" --root "$legal" list >"$log" 2>&1; then ok "usage: legal --root ($name) accepted"
    else fail "usage: legal --root ($name) refused as '$legal'"; sed 's/^/     | /' "$log"; fi
done
if ! "$cli" issue >"$log" 2>&1 && grep -qi 'usage' "$log"; then
    ok "usage: issue without a client id refused"
else
    fail "usage: issue without a client id not refused"
fi
# Explicit help is not an error: --help and -h print the usage and exit 0,
# while argument mistakes (above) keep their nonzero status.
for flag in --help -h; do
    if "$cli" "$flag" >"$log" 2>&1 && grep -qi 'usage' "$log"; then
        ok "usage: $flag prints usage and exits 0"
    else
        fail "usage: $flag did not print usage with exit status 0"
    fi
done
# The non-root escape hatch is an opt-in for tests and staging with one exact
# value: anything else set in the environment must not weaken the root check.
if [ "$(id -u)" != "0" ]; then
    for v in yes true 0 ''; do
        if SSH_GATE_VPN_PKI_ALLOW_NONROOT="$v" "$cli" --root "$root" list >"$log" 2>&1; then
            fail "guard: SSH_GATE_VPN_PKI_ALLOW_NONROOT='$v' ran as non-root"
        elif grep -qi 'root' "$log"; then
            ok "guard: non-root with ALLOW_NONROOT='$v' refused"
        else
            fail "guard: refusal for ALLOW_NONROOT='$v' did not name root"
        fi
    done
    if SSH_GATE_VPN_PKI_ALLOW_NONROOT=1 "$cli" --root "$root" list >"$log" 2>&1; then
        ok "guard: non-root with ALLOW_NONROOT=1 allowed"
    else
        fail "guard: ALLOW_NONROOT=1 did not allow the run"
        sed 's/^/     | /' "$log"
    fi
else
    printf 'note running as root, the non-root guard checks are skipped\n'
fi
if ! grep -qxF 'DEFAULT_ROOT="/etc/ssh-gate"' "$cli"; then
    fail "default root is not /etc/ssh-gate"
else
    ok "default root is /etc/ssh-gate"
fi

# --- 6. suite keeps running after a failed positive check ---

# Under set -e a positive check that propagates its status aborts the whole
# suite, hiding every later check and the summary. Run a copy of this file with
# its first positive check forced to fail and require that the copy still
# reaches the summary and exits nonzero. The nested copy skips this section, so
# the recursion stops after one level.
if [ -n "${SSH_GATE_VPN_PKI_TEST_SKIP_HARNESS:-}" ]; then
    printf 'note nested run, harness self-check skipped\n'
else
    harness_dir="$work/harness"
    harness_log="$work/harness.log"
    mkdir -p "$harness_dir"
    cp "$cli" "$harness_dir/ssh-gate-vpn-pki"
    chmod 755 "$harness_dir/ssh-gate-vpn-pki"
    sed 's|^want_ok "init: first run succeeds" init$|want_ok "forced failure: init did not run" nosuch-command|' \
        "$script_dir/test-ssh-gate-vpn-pki.sh" >"$harness_dir/test-ssh-gate-vpn-pki.sh"
    grep -q 'forced failure: init did not run' "$harness_dir/test-ssh-gate-vpn-pki.sh" \
        && ok "harness: copy has its first positive check broken" \
        || fail "harness: could not break the copied positive check"
    set +e
    SSH_GATE_VPN_PKI_TEST_SKIP_HARNESS=1 bash "$harness_dir/test-ssh-gate-vpn-pki.sh" \
        >"$harness_log" 2>&1
    harness_status=$?
    set -e
    if grep -q 'check(s) failed' "$harness_log"; then
        ok "harness: a failed positive check still reaches the summary"
    else
        fail "harness: suite aborted before the summary"
        tail -5 "$harness_log" | sed 's/^/     | /'
    fi
    grep -q 'forced failure: init did not run' "$harness_log" \
        && ok "harness: the failed positive check is reported" \
        || fail "harness: the failed positive check was not reported"
    if [ "$harness_status" != "0" ]; then
        ok "harness: failing run exits nonzero (status $harness_status)"
    else
        fail "harness: failing run exited 0"
    fi
fi

printf '\n'
if [ "$failures" -gt 0 ]; then
    printf 'test-ssh-gate-vpn-pki: %d check(s) failed\n' "$failures"
    exit 1
fi
printf 'test-ssh-gate-vpn-pki: all checks passed\n'
