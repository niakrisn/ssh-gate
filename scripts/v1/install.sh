#!/bin/bash
[[ ${SSH_GATE_GUEST_SCENARIO:-} == install && $0 -ef /mnt/payload/guest.sh ]] ||
    { echo "install.sh requires guest.sh" >&2; exit 2; }

work=$(mktemp -d)
unit=/usr/lib/systemd/system/ssh-gate.service
config=/etc/ssh-gate/config.yaml
main_pid() { systemctl show -p MainPID --value ssh-gate.service; }
as_service() { setpriv --reuid=ssh-gate --regid=ssh-gate --clear-groups "$@"; }

check_socks() {
    python3 -I - "$1" <<'PY'
import socket
import struct
import sys

socket.setdefaulttimeout(5)
proxy = ("127.0.0.1", int(sys.argv[1]))

def connect(client, address, reply):
    client.sendall(b"\x05\x01\x00")
    assert client.recv(2, socket.MSG_WAITALL) == b"\x05\x00"
    ip, port = address
    client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(ip) + struct.pack("!H", port))
    header = client.recv(10, socket.MSG_WAITALL)
    assert len(header) == 10 and header[:4] == bytes([5, reply, 0, 1])

with socket.socket() as target, socket.create_connection(proxy) as client:
    target.bind(("127.0.0.1", 0))
    target.listen()
    connect(client, target.getsockname(), 0)
    with target.accept()[0] as peer:
        client.sendall(b"ping")
        assert peer.recv(4, socket.MSG_WAITALL) == b"ping"
        peer.sendall(b"pong")
        assert client.recv(4, socket.MSG_WAITALL) == b"pong"

# Require the policy rejection, not "network unreachable" in a disconnected VM.
with socket.create_connection(proxy) as client:
    connect(client, ("1.1.1.1", 443), 2)
PY
}

step=PACKAGE_FILES
dpkg-deb -x new.deb "$work/root"
sha256sum new.deb
for file in /usr/bin/ssh-gate "$unit"; do
    hash=$(sha256sum <"$work/root$file")
    [[ $(sha256sum <"$file") == "$hash" ]]
    sha256sum "$file"
done
[[ $(systemctl show -p FragmentPath --value ssh-gate.service) == "$unit" ]]
systemd-analyze verify "$unit"
echo "${step}_OK"

step=DEFAULTS
pid=$(main_pid)
[[ $pid -gt 0 && /proc/$pid/exe -ef /usr/bin/ssh-gate ]]
[[ $(stat -c %U "/proc/$pid") == ssh-gate ]]
awk '/^Cap(Inh|Prm|Eff|Bnd|Amb):/ {n++; if ($2 !~ /^0+$/) exit 1} END {if (n != 5) exit 1}' \
    "/proc/$pid/status"
[[ ! -e /proc/$pid/root/dev/net/tun && ! -e /etc/ssh-gate/pki ]]
as_service ssh-gate -t
check_socks 1080
echo "${step}_OK"

step=REINSTALL
sed -i 's/127\.0\.0\.1:1080/127.0.0.1:1081/' "$config"
grep -Fq '127.0.0.1:1081' "$config"
operator=$(sha256sum "$config")
dpkg --force-confold -i ./new.deb
audit=$(dpkg --audit)
[[ -z $audit && $(sha256sum "$config") == "$operator" ]]
systemctl is-active --quiet ssh-gate.service
check_socks 1081
echo "${step}_OK"

step=OFFLINE_PKI
systemctl stop ssh-gate.service
cp "$config" /etc/ssh-gate/local.yaml
cat >"$config" <<'YAML'
include: [local.yaml]
authentication:
  company: {type: x509, organization: Example, domain: vpn.example.org}
resolvers:
  remote: {type: tcp, servers: ["127.0.0.1:3053"]}
upstreams:
  relay:
    transport: ssh
    resolver: remote
    health_url: https://127.0.0.1:8443
    servers: [{id: exit, address: "127.0.0.1:2222", user: relay, transports: 1}]
ingresses:
  employees:
    type: ikev2
    listen: "192.0.2.1"
    id: vpn.example.org
    pool: 10.77.0.0/24
    authentication: company
    dns_upstream: relay
    critical: false
YAML
ssh-gate pki init company >/dev/null
ssh-gate pki issue company alice --device phone >/dev/null
db=/var/lib/ssh-gate/identity/state.db
[[ -s $db && $(stat -c '%U:%G:%a' "$db") == ssh-gate:ssh-gate:600 ]]
echo "${step}_OK"

step=CA_PERMISSIONS
pki=/etc/ssh-gate/pki/company
[[ -s $pki/private/ca.key && -s $pki/server/ike.key ]]
as_service ssh-gate -t
as_service head -c 1 "$pki/server/ca.crt" >/dev/null
if as_service head -c 1 "$pki/private/ca.key" >/dev/null 2>"$work/denied"; then
    false
fi
grep -Fq 'Permission denied' "$work/denied"
echo "${step}_OK"

step=VPN_START
install -Dm644 /usr/share/ssh-gate/vpn.conf /etc/systemd/system/ssh-gate.service.d/vpn.conf
systemctl daemon-reload
systemd-analyze verify "$unit"
mv "$pki/server/ike.key" "$pki/private/withheld.key"
ip addr add 192.0.2.1/32 dev lo
ip route add blackhole 198.51.100.0/24 table 101
ip rule add pref 456 fwmark 165 lookup 101
nft add table inet operator
network_state() {
    ip -o link show
    ip -o -4 addr show
    ip -4 route show table all
    ip -4 rule show
    nft list ruleset
}
network_state >"$work/before"
systemctl start ssh-gate.service
pid=$(main_pid)
[[ $pid -gt 0 ]]
echo "${step}_OK"

step=OPTIONAL_VPN
python3 -I - <<'PY'
import json
import subprocess
import time

deadline = time.monotonic() + 20
while time.monotonic() < deadline:
    status = json.loads(subprocess.check_output(["ssh-gate", "status"], timeout=5))
    groups = {g["name"]: g for g in status["groups"]}
    vpn = groups["employees"]
    if vpn["phase"] == "failed":
        assert status["ready"] and groups["local"]["ready"]
        assert not vpn["ready"] and vpn["epoch"] == 4
        assert "restart limit reached" in vpn["reason"] and "ike.key" in vpn["reason"]
        break
    time.sleep(0.1)
else:
    raise SystemExit("VPN failure not reported")
PY
check_socks 1081
systemctl is-active --quiet ssh-gate.service
[[ $(main_pid) == "$pid" && $(systemctl show -p NRestarts --value ssh-gate.service) == 0 ]]
network_state >"$work/after"
cmp "$work/before" "$work/after"
echo "${step}_OK"

step=ADMIN_ACCESS
ssh-gate status >/dev/null
if setpriv --reuid=nobody --regid=nogroup --clear-groups ssh-gate status \
        >"$work/output" 2>"$work/denied"; then
    false
fi
[[ ! -s $work/output ]]
grep -Fq 'administrative commands require root' "$work/denied"
echo "${step}_OK"
echo INSTALL_OK
