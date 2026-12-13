#!/bin/bash
[[ ${SSH_GATE_GUEST_SCENARIO:-} == traffic && ${BASH_SOURCE[0]} != "$0" && $0 -ef /mnt/payload/guest.sh ]] || exit 2
# shellcheck source=scripts/v1/e6.sh
source ./e6.sh

# Count every local question, but compare only test traffic with the exact
# sequence of probes. The guest may perform unrelated lookups at any time.
check_local_dns() {
    local stage=$1
    kill -0 "$fallback_pid" || return 2
    : >/tmp/dns-observed || return 2
    awk -v stage="$stage" '
        $2 == "BACKGROUND" { background++; next }
        { print > "/tmp/dns-observed" }
        END {
            printf "DNS_COUNTS %s total=%d background=%d background_probes=2 watched=%d\n", stage, NR, background-2, NR-background
        }
    ' /run/local-dns || return 2
    cmp -s /tmp/probe /tmp/dns-observed
}

# A reachable resolver in the gateway namespace catches both a system lookup
# and a direct connection to the address intended for the SSH server.
fallback_dns() {
    local i
    # Keep both libc and Go on the same local resolver even if the image
    # runs systemd-resolved or replaces its generated resolv.conf.
    sed -i 's/^hosts:.*/hosts: files dns/' /etc/nsswitch.conf
    grep -qx 'hosts: files dns' /etc/nsswitch.conf
    printf 'nameserver 127.0.0.1\n' >/tmp/e6-resolv.conf
    mount --bind /tmp/e6-resolv.conf /etc/resolv.conf
    : >/run/dns-test-names
    python3 -I - <<'PY' &
from pathlib import Path
import socket
import socketserver
import struct
import threading

def classify(q):
    labels = []
    pos = 12
    while pos < len(q) and 0 < q[pos] <= 63:
        labels.append(q[pos+1:pos+1+q[pos]].lower())
        pos += 1 + q[pos]
    if q[4:6] != b"\0\1" or pos + 5 > len(q) or q[pos] != 0:
        return "INVALID", 0
    # Match the entire test zone, including future names. The client also
    # registers each explicit query before sending it, regardless of zone.
    name = b".".join(labels)
    if labels[-2:] in ([b"example", b"org"], [b"vpn", b"ssh-gate"]):
        kind = "TEST"
    elif name in Path("/run/dns-test-names").read_bytes().splitlines():
        kind = "TEST"
    else:
        kind = "BACKGROUND"
    return kind, pos + 5

def answer(q, transport, port):
    kind, end = classify(q)
    # Record no host names, addresses or raw DNS payloads.
    with open("/run/local-dns", "a") as log:
        log.write(f"{transport}_{port} {kind}\n")
    if not end:
        return b""
    a = struct.pack("!HHHIH", 0xc00c, 1, 1, 60, 4) + socket.inet_aton("198.51.100.10")
    return q[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + q[12:end] + a

class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        while frame := self.rfile.read(2):
            size = int.from_bytes(frame, "big")
            response = answer(self.rfile.read(size), "TCP", self.server.server_address[1])
            self.wfile.write(len(response).to_bytes(2, "big") + response)

class UDP(socketserver.DatagramRequestHandler):
    def handle(self):
        self.wfile.write(answer(self.packet, "UDP", self.server.server_address[1]))

for port in (53, 3053):
    for server, handler in ((socketserver.ThreadingTCPServer, TCP), (socketserver.UDPServer, UDP)):
        dns = server(("127.0.0.1", port), handler)
        threading.Thread(target=dns.serve_forever, daemon=True).start()
Path("/run/local-dns-ready").touch()
threading.Event().wait()
PY
    fallback_pid=$!
    for ((i=0; i<50; i++)); do
        [[ -e /run/local-dns-ready ]] && break
        sleep .1
    done
    [[ -e /run/local-dns-ready ]]
    python3 -I -c 'import socket; assert socket.gethostbyname("probe.example.org") == "198.51.100.10"'
    printf 'UDP_53 TEST\n' >/tmp/probe
    dns_exchange background.invalid 198.51.100.10 53
    grep -qx 'TCP_53 BACKGROUND' /run/local-dns
    grep -qx 'UDP_53 BACKGROUND' /run/local-dns
    check_local_dns CONTROL

    # Only the explicit probes below are allowed. Never copy a live log
    # into the expected results, even during the negative control.
    dns_exchange extra.control.Example.ORG 198.51.100.10 53
    vpn_dns extra.control.test 198.51.100.10 3053
    if check_local_dns NEGATIVE; then
        return 1
    else
        [[ $? == 1 ]]
    fi
    printf '%s TEST\n' TCP_53 UDP_53 TCP_3053 UDP_3053 >>/tmp/probe
    check_local_dns PROBES
    echo DNS_NEGATIVE_CONTROL_OK
}

vpn_dns() {
    local name=${1%.}
    printf '%s\n' "${name,,}" >>/run/dns-test-names
    dns_exchange "$@"
}

dns_exchange() {
    local -a enter=(ip netns exec client)
    local host=10.77.0.1
    if [[ $# == 3 ]]; then
        enter=()
        host=127.0.0.1
    fi
    "${enter[@]}" python3 -I - "$1" "$2" "$host" "${3:-53}" <<'PY'
import socket
import struct
import sys

name, want, host, port = sys.argv[1:]
labels = b"".join(bytes([len(c)]) + c.encode() for c in name.split("."))
question = labels + b"\0\0\1\0\1"
for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
    with socket.socket(socket.AF_INET, kind) as s:
        s.settimeout(6)
        s.connect((host, int(port)))
        q = struct.pack("!HHHHHH", 0xcafe, 0x100, 1, 0, 0, 0) + question
        if kind == socket.SOCK_STREAM:
            s.sendall(len(q).to_bytes(2, "big") + q)
            with s.makefile("rb") as f:
                size = int.from_bytes(f.read(2), "big")
                reply = f.read(size)
                assert len(reply) == size
        else:
            s.send(q)
            reply = s.recv(512)
        tx, flags, questions, answers, ns, extra = struct.unpack("!6H", reply[:12])
        assert tx == 0xcafe and flags & 0x8200 == 0x8000
        assert (questions, ns, extra) == (1, 0, 0) and reply[12:len(q)] == question
        if want == "SERVFAIL":
            assert flags & 15 == 2 and answers == 0 and len(reply) == len(q)
        else:
            assert flags & 15 == 0 and answers == 1
            assert reply[len(q):].startswith((b"\xc0\x0c", labels + b"\0"))
            assert reply[-14:-10] == b"\0\1\0\1" and reply[-6:] == b"\0\4" + socket.inet_aton(want)
PY
}

# The listener responds only after FIN. Check the original wire bytes as well
# as the actual path. A clear SNI overrides DNS. A marked outer SNI must not.
check_hello() {
    ip netns exec client python3 -I - "$1" <<'PY'
import os
import socket
import sys

def vector(data):
    return len(data).to_bytes(2, "big") + data

def hello(ech):
    extensions = b"\0\0" + vector(vector(b"\0" + vector(b"outer.example.org")))
    if ech:
        outer = bytes.fromhex("000001000101") + vector(os.urandom(32)) + vector(os.urandom(80))
        extensions += b"\xfe\x0d" + vector(outer)
    body = b"\x03\x03" + os.urandom(32) + bytes.fromhex("000002002f0100") + vector(extensions)
    msg = b"\1" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + vector(msg)

for ech, path in ((False, "direct"), (True, sys.argv[1])):
    with socket.create_connection(("198.51.100.12", 18082), timeout=6) as s:
        sent = hello(ech)
        s.sendall(sent)
        s.shutdown(socket.SHUT_WR)
        with s.makefile("rb") as stream:
            assert stream.read() == path.encode() + b"\n" + sent
PY
}

check_summary() {
    web client -f https://stats.vpn.example.org/api/stats/summary |
        python3 -I -c '
import json, sys
d = json.load(sys.stdin)
assert d["vpn_peers"] == 2 and d["ssh_servers"] == 1
assert d["ssh_connected"] is (sys.argv[1] == "up")
' "$1"
}

sa_ids() {
    sw client --list-sas | awk '/ESTABLISHED|INSTALLED/{print $2}'
}

check_rekey() {
    local i
    sa_ids >/tmp/before-ids
    [[ $(wc -l </tmp/before-ids) == 2 ]]
    sw client --rekey --child trial >/tmp/child.log 2>&1
    sw client --rekey --ike trial >/tmp/ike.log 2>&1
    for ((i=0; i<50; i++)); do
        sa_ids >/tmp/after-ids
        if paste /tmp/before-ids /tmp/after-ids |
            awk 'NF != 2 || $1 == $2 {bad=1} END {exit bad || NR != 2}'; then
            break
        fi
        sleep .1
    done
    [[ $i -lt 50 ]]
    /usr/bin/ssh-gate sessions list >/tmp/rekeyed
    cmp /tmp/two /tmp/rekeyed
    vpn_data client
    connect_check
}

step=DNS_CONTROL
fallback_dns
e6_setup true
connect_open

step=PROXIES
for proxy in socks5://127.0.0.1:1080 http://127.0.0.1:3128; do
    [[ $(proxy_path "$proxy" 10) == direct ]]
    [[ $(proxy_path "$proxy" 11) == ssh ]]
done
echo "${step}_DIRECT_SSH_OK"

step=TWO_DEVICES
vpn_up client
/usr/bin/ssh-gate sessions list >/tmp/one
vpn_up tablet
/usr/bin/ssh-gate sessions list >/tmp/two
python3 -I - <<'PY'
import json
one, two = (json.load(open(path)) for path in ("/tmp/one", "/tmp/two"))
assert len(one) == 1 and len(two) == len(set(two)) == 2 and one[0] in two
assert all(session.startswith("ike/") for session in two)
PY
# Count outer UDP packets at the client before IPv4 reassembly. Reject
# fragments on this path only, after both IKE negotiations have completed.
[[ $(< /sys/class/net/underlay0/mtu) == 1500 ]]
ip netns exec client nft -f - <<'NFT'
table netdev e6_mtu {
    chain receive {
        type filter hook ingress device "underlay1" priority -500; policy accept;
        ip saddr 192.0.2.1 ip protocol udp ip frag-off & 0x3fff != 0 counter drop
        ip saddr 192.0.2.1 udp sport 4500 counter
    }
}
NFT
for net in client tablet; do
    v6=$(ip -n "$net" -o -6 addr show scope global)
    [[ -z $v6 ]]
    vpn_data "$net"
    [[ $(ip netns exec "$net" curl -fsS --noproxy '*' --max-time 5 http://198.51.100.11:18080/path) == ssh ]]
done
check_summary up
ip netns exec client nft -j list table netdev e6_mtu | python3 -I -c '
import json, sys
fragments, tunnel = [expr["counter"] for item in json.load(sys.stdin)["nftables"]
                     for expr in item.get("rule", {}).get("expr", []) if "counter" in expr]
assert fragments["packets"] == 0 and tunnel["bytes"] >= 262144
'
ip netns exec client nft delete table netdev e6_mtu
echo TRAFFIC_MTU_OK
connect_check
echo "${step}_IPV4_ONLY_HTTPS_OK"

step=DNS
vpn_dns stats.vpn.example.org 10.77.0.1
check_hello direct
vpn_dns origin.example.org 198.51.100.12
[[ $(wc -l </run/relay-dns) == 2 ]]
echo "${step}_UDP_TCP_OK"

step=ECH
check_hello ssh
[[ $(wc -l </run/relay-dns) == 2 ]]
check_local_dns ECH
echo "${step}_SNI_HALF_CLOSE_OK"

step=REKEY
check_rekey
echo "${step}_OK"

step=RECONNECT
vpn_down client
vpn_up client
/usr/bin/ssh-gate sessions list >/tmp/reconnected
python3 -I - <<'PY'
import json
one, two, new = (set(json.load(open(path))) for path in ("/tmp/one", "/tmp/two", "/tmp/reconnected"))
assert len(new) == 2 and new & two == two - one
PY
vpn_data client
vpn_data tablet
check_summary up
connect_check
echo "${step}_DATA_OK"

# Two clients and one reconnect. Neither the Child SA nor the IKE SA
# rekey may report an extra connection or a failed handshake.
step=TRAFFIC_IKE_LOG
python3 -I - <<'PY'
import json, subprocess, time

expected = set(json.load(open("/tmp/two"))) | set(json.load(open("/tmp/reconnected")))
assert len(expected) == 3
deadline = time.monotonic() + 5
while True:
    data = subprocess.run(["journalctl", "-b", "-q", "-u", "ssh-gate.service", "-o", "cat",
                           "--no-pager", "--grep", "IKEv2 handshake"],
                          stdout=subprocess.PIPE, timeout=5)
    if data.returncode not in (0, 1):
        raise SystemExit("journal read failed")
    events = [json.loads(line) for line in data.stdout.splitlines()]
    if len(events) >= 6:
        break
    if time.monotonic() >= deadline:
        raise SystemExit("missing handshake records after reconnect")
    time.sleep(.1)
assert len(events) == 6
starts = [e["attempt"] for e in events if e["result"] == "pending"]
ends = [e for e in events if e["result"] == "established"]
assert len(set(starts)) == 3 and set(starts) == {e["attempt"] for e in ends}
assert {e["session"] for e in ends} == expected
PY
echo "${step}_OK"

step=SSH_OUTAGE
systemctl stop e6-relay
if IFS= read -rt 5 -u "$connect_fd" reply; then
    false
else
    [[ $? == 1 && -z $reply ]]
fi
connect_close
status=$(curl -sS --max-time 5 --noproxy '' --proxy http://127.0.0.1:3128 \
    -o /dev/null -w '%{http_code}' http://198.51.100.11:18080/path)
[[ $status == 503 ]]
check_summary down
vpn_dns stats.vpn.example.org 10.77.0.1
vpn_dns unavailable.example.org SERVFAIL
check_local_dns OUTAGE
[[ $(proxy_path socks5://127.0.0.1:1080 10) == direct ]]
vpn_data client
echo "${step}_HTTPS_DIRECT_NO_FALLBACK_OK"

step=SSH_RECONNECT
e6_start_sshd e6-return
connect_open
check_summary up
vpn_dns origin.example.org 198.51.100.12
[[ $(wc -l </run/relay-dns) == 4 ]]
check_local_dns RECONNECT
connect_check
connect_close
echo SSH_RECONNECT_DATA_OK
echo TRAFFIC_OK
