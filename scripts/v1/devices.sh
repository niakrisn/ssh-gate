#!/bin/bash
[[ ${SSH_GATE_GUEST_SCENARIO:-} == devices && ${BASH_SOURCE[0]} != "$0" && $0 -ef /mnt/payload/guest.sh ]] || exit 2
source ./e6.sh
e6_setup true
connect_open

work_devices=$(mktemp -d)
private=$base/private
admin=https://stats.vpn.example.org/api/admin
phone_op() {
    /usr/bin/ssh-gate pki "$1" company alice --device phone "${@:2}"
}

# Read the operation ID from the registry, independently of the CLI reply.
phone_record() {
    /usr/bin/ssh-gate pki list company | python3 -I -c '
import json, sys
rows = json.load(sys.stdin)
phone, = [r for r in rows if r["Device"]["User"] == "alice" and r["Device"]["Name"] == "phone"]
assert phone["Generation"] == int(sys.argv[1]) and phone["Revoked"] == (sys.argv[2] == "revoked")
assert phone["ID"]
print(phone["ID"])
' "$1" "$2"
}

lost_revoke() {
    # Close the reader before the CLI can deliver its result.
    python3 -I - <<'PY'
import os, signal, subprocess
reader, writer = os.pipe()
os.close(reader)
cmd = ["/usr/bin/ssh-gate", "pki", "revoke", "company", "alice", "--device", "phone"]
with os.fdopen(writer, "wb") as out:
    assert subprocess.run(cmd, stdout=out, timeout=45).returncode == -signal.SIGPIPE
PY
}

replay_revoke() {
    local generation=$1
    /usr/bin/ssh-gate pki list company >"$work_devices/before"
    phone_op revoke --operation-id "$revocation" | python3 -I -c '
import json, sys
r = json.load(sys.stdin)
assert r["ID"] == sys.argv[1] and r["Revoked"] and r["Generation"] == int(sys.argv[2]) - 1
' "$revocation" "$generation"
    /usr/bin/ssh-gate pki list company >"$work_devices/after"
    cmp -s "$work_devices/before" "$work_devices/after"
    [[ $(phone_record "$generation" active) == "$phone" ]]
}

admin_access() {
    local ns=$1 cert=$2 expected=$3 path status
    for path in peers connections; do
        status=$(web "$ns" --cert "$cert/client.crt" --key "$cert/client.key" \
            -o /dev/null -w '%{http_code}' "$admin/$path")
        [[ $status == "$expected" ]]
    done
}

peer() {
    web tablet -f --cert "$private/$id2/client.crt" --key "$private/$id2/client.key" \
        "$admin/peers" | python3 -I -c '
import json, sys
items = json.load(sys.stdin)["items"]
assert len(items) == int(sys.argv[3])
p, = [p for p in items if p["user"] == sys.argv[1] and p["device"] == sys.argv[2]]
assert p["id"].startswith("ike/") and p["address"].startswith("10.77.0.")
print(p["id"], p["address"])
' "$@"
}

tablet_only() {
    [[ $(peer alice tablet 1) == "$tablet_session" ]]
    vpn_data tablet
    connect_check
}

ike_cursor() {
    journalctl -b -u ssh-gate.service --no-pager -n1 -o json |
        python3 -I -c 'import json, sys; print(json.load(sys.stdin)["__CURSOR"])'
}

# Each attempt is isolated by its cursor. The service writes asynchronously
# and a warning may reach journald before the corresponding start record.
check_ike_log() {
    python3 -I - "$@" <<'PY'
import json, re, subprocess, sys, time

cursor, stage, expected = sys.argv[1:]
cmd = ["journalctl", "-b", "-u", "ssh-gate.service", "--no-pager", "-o", "json",
       "--after-cursor=" + cursor]
deadline = time.monotonic() + 5
while True:
    records = []
    for line in subprocess.check_output(cmd, timeout=5).splitlines():
        event = json.loads(line)
        msg = event.get("MESSAGE", "")
        if event.get("_SYSTEMD_UNIT") == "ssh-gate.service" and msg.startswith("{"):
            record = json.loads(msg)
            if record.get("msg") == "IKEv2 handshake":
                records.append(record)
    if len(records) >= 2:
        break
    if time.monotonic() >= deadline:
        raise SystemExit("missing IKEv2 handshake record")
    time.sleep(.1)

fields = {"time", "level", "msg", "ingress", "epoch", "attempt", "stage", "result"}
assert len(records) == 2
for r in records:
    assert r["ingress"] == "employees"
    assert all(type(r[k]) is int and r[k] > 0 for k in ("epoch", "attempt"))
assert len({(r["epoch"], r["attempt"]) for r in records}) == 1
start, = [r for r in records if r["result"] == "pending"]
assert set(start) == fields and start["stage"] == "ike_sa_init"
end, = [r for r in records if r["result"] != "pending"]
assert end["stage"] == stage
if stage == "child_sa":
    assert set(end) == fields | {"session"} and end["result"] == "established"
    assert end["session"] == expected and re.fullmatch(r"ike/%d/[0-9]+" % end["epoch"], expected)
else:
    assert set(end) == fields | {"reason"} and end["result"] == "failed"
    assert end["reason"] == expected
PY
}

phone_up() {
    local cursor current
    vpn_load client "$private/$phone/client.crt" "$private/$phone/client.key"
    cursor=$(ike_cursor)
    vpn_up client
    vpn_data client
    admin_access client "$private/$phone" 200
    [[ $(peer alice tablet 2) == "$tablet_session" ]]
    current=$(peer alice phone 2)
    check_ike_log "$cursor" child_sa "${current%% *}"
}

expect_auth_failure() {
    local cursor sas
    cursor=$(ike_cursor)
    if sw client --initiate --child trial --loglevel 2 >"$work_devices/attempt" 2>&1; then
        false
    fi
    grep -Eq 'AUTH_FAILED|AUTHENTICATION_FAILED' "$work_devices/attempt"
    sas=$(sw client --list-sas)
    [[ $sas != *ESTABLISHED* && $sas != *INSTALLED* ]]
    check_ike_log "$cursor" "$1" "$2"
}

ike_rejected() {
    expect_auth_failure "$@"
    tablet_only
}

revoke_unavailable() {
    if phone_op revoke >"$work_devices/result" 2>"$work_devices/error"; then
        false
    fi
    [[ ! -s $work_devices/result ]]
    grep -Fq 'code 503' "$work_devices/error"
}

step=DEVICES_MISSING_CERT
# The client has a valid profile but omits its certificate in IKE_AUTH.
sed -i 's/send_cert = always/send_cert = never/' /tmp/client/swanctl/swanctl.conf
sw client --load-all --clear --noprompt >"$work_devices/load" 2>&1
expect_auth_failure ike_auth certificate_missing
echo "${step}_OK"

step=DEVICES_LEGACY
vpn_up tablet
tablet_session=$(peer alice tablet 1)
admin_access tablet "$private/$id2" 200
dpkg-deb -x reference/old.deb "$work_devices/ref"
old_tool=$work_devices/ref/usr/sbin/ssh-gate-vpn-pki
legacy=$work_devices/legacy
"$old_tool" --root "$legacy" init >/dev/null
"$old_tool" --root "$legacy" issue alice >/dev/null
alice=$legacy/clients/alice
openssl verify -purpose sslclient -verify_hostname alice.vpn.ssh-gate \
    -CAfile "$legacy/pki/ca.crt" "$alice/client.crt" >/dev/null
vpn_load client "$alice/client.crt" "$alice/client.key" alice.vpn.ssh-gate
ike_rejected ike_auth certificate_untrusted
for method in peers connections; do
    if web tablet --tls-max 1.2 --cert "$alice/client.crt" --key "$alice/client.key" \
        "$admin/$method" >/dev/null 2>"$work_devices/legacy-error"; then
        false
    fi
    grep -Eiq 'alert (unknown ca|bad certificate|certificate unknown)' "$work_devices/legacy-error"
done
echo "${step}_OK"

step=DEVICES_EXPORT
phone=$id
phone_up
session=$(peer alice phone 2)
for pass in 1 2; do
    phone_op export >"$work_devices/export-$pass"
    [[ $(phone_record 1 active) == "$id" && $(peer alice phone 2) == "$session" ]]
    for file in client.p12 client.mobileconfig; do
        [[ -s $base/exports/$id/$file && $(stat -c %a "$base/exports/$id/$file") == 600 ]]
    done
done
cmp -s "$work_devices/export-1" "$work_devices/export-2"
echo "${step}_OK"

step=DEVICES_REISSUE
# Keep the phone's admin HTTPS connection on the tablet's surviving tunnel.
# Check TCP at its destination so loss of the phone's tunnel cannot mask a leak.
python3 -I - "$base/server/ca.crt" "$private/$phone" <<'PY'
import http.client, os, socket, ssl, subprocess, sys, time

def dial(namespace, address):
    with open("/proc/self/ns/net", "rb") as home, open("/run/netns/" + namespace, "rb") as net:
        os.setns(net.fileno(), os.CLONE_NEWNET)
        try:
            return socket.create_connection(address, timeout=5)
        finally:
            os.setns(home.fileno(), os.CLONE_NEWNET)

def active():
    cmd = ["ip", "netns", "exec", "target", "ss", "-Htn", "state", "established",
           "( src 198.51.100.10 and sport = :18081 )"]
    return bool(subprocess.check_output(cmd).strip())

tls = ssl.create_default_context(cafile=sys.argv[1])
tls.load_cert_chain(sys.argv[2] + "/client.crt", sys.argv[2] + "/client.key")
host = "stats.vpn.example.org"
assert not active()
with dial("client", ("198.51.100.10", 18081)) as echo, \
     tls.wrap_socket(dial("tablet", ("10.77.0.1", 443)), server_hostname=host) as web:
    echo.sendall(b"ping")
    assert echo.recv(4, socket.MSG_WAITALL) == b"ping" and active()
    web.sendall(f"GET /api/admin/peers HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    with http.client.HTTPResponse(web) as reply:
        reply.begin()
        assert reply.status == 200 and not reply.will_close and reply.read()
    cmd = ["/usr/bin/ssh-gate", "pki", "reissue", "company", "alice", "--device", "phone"]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, timeout=45)
    try:
        assert web.recv(1) == b""
    except ConnectionResetError:
        pass
    deadline = time.monotonic() + 2
    while active():
        assert time.monotonic() < deadline
        time.sleep(0.05)
PY
tablet_only
admin_access tablet "$private/$phone" 403
vpn_down client
ike_rejected session certificate_inactive
phone=$(phone_record 2 active)
[[ $phone != "$id" ]]
phone_up
echo "${step}_OK"

step=DEVICES_REVOKE
session=$(peer alice phone 2)
lost_revoke
revocation=$(phone_record 3 revoked)
tablet_only
admin_access tablet "$private/$phone" 403
vpn_down client
ike_rejected session certificate_inactive
echo "${step}_OK"

step=DEVICES_ADDRESS
bob=$(/usr/bin/ssh-gate pki issue company bob --device laptop | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["ID"])')
vpn_load client "$private/$bob/client.crt" "$private/$bob/client.key"
vpn_up client
vpn_data client
new_session=$(peer bob laptop 2)
[[ ${new_session#* } == "${session#* }" && ${new_session%% *} != "${session%% *}" ]]
web client -f https://stats.vpn.example.org/api/stats/summary >/dev/null
admin_access client "$private/$bob" 403
admin_access client "$private/$phone" 403
echo "${step}_OK"

step=DEVICES_ADDRESS_REPLAY
phone_op issue >/dev/null
phone=$(phone_record 4 active)
replay_revoke 4
[[ $(peer bob laptop 2) == "$new_session" && $(peer alice tablet 2) == "$tablet_session" ]]
vpn_data client
vpn_data tablet
connect_check
echo "${step}_OK"

step=DEVICES_REPLAY
vpn_down client
tablet_only
phone_up
session=$(peer alice phone 2)
replay_revoke 4
[[ $(peer alice phone 2) == "$session" && $(peer alice tablet 2) == "$tablet_session" ]]
vpn_data client
vpn_data tablet
admin_access client "$private/$phone" 200
connect_check
echo "${step}_OK"

step=DEVICES_STORAGE
vpn_down client
# Make the daemon fail a registry read before trying a valid certificate.
python3 -I - "$db" "$work_devices" <<'PY' &
from pathlib import Path
import sqlite3, sys, time

work = Path(sys.argv[2])
with sqlite3.connect("file:" + sys.argv[1] + "?mode=rw", uri=True) as db:
    db.execute("BEGIN EXCLUSIVE")
    (work / "locked").touch()
    deadline = time.monotonic() + 40
    while not (work / "release").exists():
        assert time.monotonic() < deadline
        time.sleep(0.05)
PY
locker=$!
for _ in {1..100}; do
    [[ -e $work_devices/locked ]] && break
    sleep .1
done
[[ -e $work_devices/locked ]]
revoke_unavailable
expect_auth_failure session registry_unavailable
connect_check
touch "$work_devices/release"
wait "$locker"
[[ $(phone_record 4 active) == "$phone" ]]
phone_up
echo "${step}_OK"

step=DEVICES_OFFLINE
connect_close
vpn_down client
vpn_down tablet
systemctl stop ssh-gate.service
[[ ! -e $sock ]]
lost_revoke
revocation=$(phone_record 5 revoked)
phone_op issue >/dev/null
phone=$(phone_record 6 active)
replay_revoke 6
echo "${step}_OK"

step=DEVICES_DATABASE
mv "$db" "$db.saved"
revoke_unavailable
[[ ! -e $db ]]
if systemctl start ssh-gate.service 2>"$work_devices/start"; then
    false
fi
[[ ! -e $db && ! -e $sock && ! -e /sys/class/net/veepvpn ]]
systemctl stop ssh-gate.service
journalctl --sync
journalctl -b -u ssh-gate.service >"$work_devices/journal"
grep -Fq 'missing identity database' "$work_devices/journal"
mv "$db.saved" "$db"
systemctl start ssh-gate.service
connect_open
vpn_up tablet
tablet_session=$(peer alice tablet 1)
ike_rejected session certificate_inactive
phone_up
replay_revoke 6
connect_check
echo "${step}_OK"

step=DEVICES_CRASH
pid=$(systemctl show -p MainPID --value ssh-gate.service)
[[ $pid -gt 0 ]]
connect_close
lost_revoke
systemctl kill --kill-whom=main --signal=KILL ssh-gate.service
for _ in {1..200}; do
    next=$(systemctl show -p MainPID --value ssh-gate.service)
    if [[ $next -gt 0 && $next != "$pid" ]] && systemctl is-active --quiet ssh-gate.service; then
        break
    fi
    sleep .1
done
[[ $next -gt 0 && $next != "$pid" ]]
systemctl is-active --quiet ssh-gate.service
revocation=$(phone_record 7 revoked)
vpn_down client
vpn_down tablet
vpn_up tablet
tablet_session=$(peer alice tablet 1)
connect_open
ike_rejected session certificate_inactive
phone_op issue >/dev/null
phone=$(phone_record 8 active)
phone_up
replay_revoke 8
vpn_data client
vpn_data tablet
admin_access tablet "$private/$id2" 200
connect_check
connect_close
echo "${step}_OK"
echo DEVICES_IKE_LOG_OK
echo DEVICES_OK
