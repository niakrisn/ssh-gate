#!/bin/bash
# Shared by the disposable guest scenarios. All identities are local to the VM.
[[ ${BASH_SOURCE[0]} != "$0" && ${SSH_GATE_GUEST_SCENARIO:-} =~ ^(traffic|recovery(-critical)?|devices)$ ]] || exit 2

base=/etc/ssh-gate/pki/company
db=/var/lib/ssh-gate/identity/state.db
sock=/run/ssh-gate/control.sock
declare -A charon_pid

e6_link() {
    local net=$1 iface=$2 subnet=$3
    ip netns add "$net"
    ip link add "${iface}0" type veth peer name "${iface}1" netns "$net"
    ip addr add "$subnet.1/24" dev "${iface}0"
    ip link set "${iface}0" up
    ip -n "$net" link set lo up
    ip -n "$net" addr add "$subnet.2/24" dev "${iface}1"
    ip -n "$net" link set "${iface}1" up
}

e6_network() {
    local host
    e6_link client underlay 192.0.2
    e6_link tablet second 192.0.3
    ip -n tablet route add 192.0.2.1/32 via 192.0.3.1
    e6_link relay relay 203.0.113
    e6_link target wan 172.16.0

    # Both paths reach the same target. The target observes a different peer
    # address on each path, even when the response bodies are identical.
    ip -n relay link add exit0 type veth peer name exit1 netns target
    ip -n relay addr add 172.16.1.1/24 dev exit0
    ip -n relay link set exit0 up
    ip -n target addr add 172.16.1.2/24 dev exit1
    ip -n target link set exit1 up
    for host in 10 11 12; do
        ip -n target addr add "198.51.100.$host/32" dev lo
    done
    ip route add 198.51.100.0/24 via 172.16.0.2
    ip -n relay route add 198.51.100.0/24 via 172.16.1.2
}

e6_target() {
    ip netns exec target python3 -I - <<'PY' &
import http.server
from pathlib import Path
import socketserver
import threading

def path(peer):
    return {"172.16.0.1": b"direct", "172.16.1.1": b"ssh"}[peer[0]]

class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"v" * 262144 if self.path == "/data" else path(self.client_address)
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        if self.request.getsockname()[0] == "198.51.100.11" and path(self.client_address) != b"ssh":
            return
        while data := self.request.recv(65536):
            self.request.sendall(data)

class AfterFIN(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(8)
        body = self.rfile.read()
        self.wfile.write(path(self.client_address) + b"\n" + body)

for server in (http.server.ThreadingHTTPServer(("", 18080), Origin),
               socketserver.ThreadingTCPServer(("", 18081), Echo),
               socketserver.ThreadingTCPServer(("198.51.100.12", 18082), AfterFIN)):
    threading.Thread(target=server.serve_forever, daemon=True).start()
Path("/run/target-ready").touch()
threading.Event().wait()
PY
}

e6_ssh() {
    local keys=/var/lib/ssh-gate/relay i
    install -m 700 -d "$keys"
    ssh-keygen -q -t ed25519 -N '' -f "$keys/ssh_key"
    ssh-keygen -q -t ed25519 -N '' -f /tmp/hostkey
    ssh-keygen -lf /tmp/hostkey.pub | awk '{print "exit",$2}' >"$keys/ssh_known_hosts.europe"
    useradd -m -p '*' relay
    install -d -m 700 -o relay -g relay /home/relay/.ssh
    install -m 600 -o relay -g relay "$keys/ssh_key.pub" /home/relay/.ssh/authorized_keys
    chown -R ssh-gate:ssh-gate "$keys"
    install -d -m 755 /run/sshd
    cat >/tmp/sshd <<'SSH'
Port 2222
ListenAddress 203.0.113.2
HostKey /tmp/hostkey
AllowUsers relay
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowTcpForwarding local
PermitOpen 127.0.0.1:3053 127.0.0.1:8443 198.51.100.11:18080 198.51.100.11:18081 198.51.100.12:18082
PidFile /tmp/sshd.pid
SSH
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
        -subj '/CN=example' -addext 'subjectAltName=IP:127.0.0.1' \
        -keyout /tmp/server.key -out /tmp/server.crt -days 1
    install -m 644 /tmp/server.crt /usr/local/share/ca-certificates/relay.crt
    update-ca-certificates
    ip netns exec relay python3 -I - <<'PY' &
import http.server
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import threading

class DNS(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        while size := self.rfile.read(2):
            q = self.rfile.read(int.from_bytes(size, "big"))
            assert q[12:] == b"\x06origin\x07example\x03org\0\0\1\0\1"
            a = struct.pack("!HHHIH", 0xc00c, 1, 1, 60, 4) + socket.inet_aton("198.51.100.12")
            reply = q[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + q[12:] + a
            with open("/run/relay-dns", "ab") as log:
                log.write(b"A\n")
            self.wfile.write(len(reply).to_bytes(2, "big") + reply)

class Health(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_HEAD

    def log_message(self, *args):
        pass

health = http.server.ThreadingHTTPServer(("127.0.0.1", 8443), Health)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/tmp/server.crt", "/tmp/server.key")
health.socket = context.wrap_socket(health.socket, server_side=True)
dns = socketserver.ThreadingTCPServer(("127.0.0.1", 3053), DNS)
threading.Thread(target=dns.serve_forever, daemon=True).start()
Path("/run/relay-ready").touch()
health.serve_forever()
PY
    for ((i=0; i<100; i++)); do
        [[ -f /run/target-ready && -f /run/relay-ready ]] && break
        sleep .1
    done
    [[ -f /run/target-ready && -f /run/relay-ready ]]
    e6_start_sshd e6-relay
}

e6_start_sshd() {
    systemd-run --unit="$1" -p NetworkNamespacePath=/run/netns/relay /usr/sbin/sshd -D -e -f /tmp/sshd
}

e6_config() {
    cat >/etc/ssh-gate/config.yaml <<YAML
authentication:
  company:
    type: x509
    admins: [alice]
    organization: Example
    domain: vpn.example.org
resolvers:
  local: {type: system}
  remote: {type: tcp, servers: ["127.0.0.1:3053"]}
upstreams:
  direct: {transport: direct, resolver: local}
  europe:
    transport: ssh
    resolver: remote
    key_dir: /var/lib/ssh-gate/relay
    health_url: https://127.0.0.1:8443
    health_interval: 1s
    health_timeout: 1s
    servers: [{id: exit, address: "203.0.113.2:2222", user: relay, transports: 1}]
ingresses:
  workstation: {type: socks5, listen: "127.0.0.1:1080"}
  browser: {type: http, listen: "127.0.0.1:3128"}
  employees:
    type: ikev2
    listen: "192.0.2.1"
    id: vpn.example.org
    pool: 10.77.0.0/24
    authentication: company
    dns_upstream: europe
    records: {service.example.org: [10.77.0.1]}
    critical: $1
    stats: {enabled: true}
access: {default: allow}
routing:
  default: direct
  rules:
    - match: {destination: 198.51.100.11/32}
      upstream: europe
    - match: {domain: origin.example.org}
      upstream: europe
YAML
    install -Dm644 /usr/share/ssh-gate/vpn.conf /etc/systemd/system/ssh-gate.service.d/vpn.conf
    systemctl daemon-reload
}

sw() {
    local pid=${charon_pid[$1]}
    shift
    timeout 15 nsenter --target "$pid" --mount --net -- swanctl "$@"
}

vpn_load() {
    local dir=/tmp/$1/swanctl identity=${4:-} addr=192.0.2.2
    [[ $1 != tablet ]] || addr=192.0.3.2
    if [[ -z $identity ]]; then
        identity=$(openssl x509 -in "$2" -noout -ext subjectAltName | sed -n 's/^ *DNS:\([^,]*\).*/\1/p')
    fi
    [[ -n $identity ]]
    install -m 600 "$2" "$dir/x509/client.crt"
    install -m 600 "$3" "$dir/private/client.key"
    cat >"$dir/swanctl.conf" <<CONF
connections {
 trial {
  version = 2
  local_addrs = $addr
  remote_addrs = 192.0.2.1
  proposals = aes256gcm16-prfsha256-curve25519
  send_cert = always
  vips = 0.0.0.0, ::
  rekey_time = 0
  local {
   auth = pubkey
   id = $identity
   certs = client.crt
  }
  remote {
   auth = pubkey
   id = vpn.example.org
  }
  children {
   trial {
    esp_proposals = aes256gcm16
    remote_ts = 0.0.0.0/0
    rekey_time = 0
   }
  }
 }
}
CONF
    sw "$1" --load-all --clear --noprompt >"/tmp/$1/load.log" 2>&1
}

e6_client() {
    local dir=/tmp/$1 i
    install -d -m 700 "$dir" "$dir/run" "$dir/swanctl/"{x509ca,x509,private}
    install -m 600 "$base/server/ca.crt" "$dir/swanctl/x509ca/ca.crt"
    ip netns exec "$1" unshare -m --propagation private bash -seu -- "$dir" >"$dir/charon.log" 2>&1 <<'NS' &
        mount --bind "$1/swanctl" /etc/swanctl
        mount --bind "$1/run" /run
        exec /usr/sbin/charon-systemd
NS
    charon_pid[$1]=$!
    for ((i=0; i<100; i++)); do
        [[ -S $dir/run/charon.vici ]] && break
        sleep .1
    done
    [[ -S $dir/run/charon.vici ]]
    vpn_load "$1" "$base/private/$2/client.crt" "$base/private/$2/client.key"
}

vpn_up() {
    sw "$1" --initiate --child trial >"/tmp/$1/initiate.log" 2>&1
    sw "$1" --list-sas | grep -q INSTALLED
    ip -n "$1" route get 198.51.100.10 | grep -q 'src 10\.77\.0\.'
}

vpn_down() {
    local sas
    # A previous revocation or TUN loss can leave only the client side up.
    sw "$1" --terminate --ike trial --force --timeout 1 >"/tmp/$1/terminate.log" 2>&1 || true
    sas=$(sw "$1" --list-sas)
    [[ -z $sas ]]
}

vpn_data() {
    ip netns exec "$1" curl -fsS --noproxy '*' --max-time 5 http://198.51.100.10:18080/data |
        python3 -I -c 'import sys; assert sys.stdin.buffer.read() == b"v" * 262144'
}

web() {
    local net=$1
    shift
    ip netns exec "$net" curl -sS --noproxy '*' --max-time 5 \
        --resolve stats.vpn.example.org:443:10.77.0.1 --cacert "$base/server/ca.crt" "$@"
}

e6_setup() {
    step=NETWORK
    systemctl stop ssh-gate
    e6_network
    e6_target
    e6_ssh
    echo NETWORK_OK

    step=SERVICE
    e6_config "$1"
    /usr/bin/ssh-gate pki init company >/dev/null
    /usr/bin/ssh-gate pki issue company alice --device phone >/tmp/result1
    /usr/bin/ssh-gate pki issue company alice --device tablet >/tmp/result2
    id=$(python3 -I -c 'import json; print(json.load(open("/tmp/result1"))["ID"])')
    id2=$(python3 -I -c 'import json; print(json.load(open("/tmp/result2"))["ID"])')
    [[ -n $id && -n $id2 && $id != "$id2" && -s $db ]]
    /usr/bin/ssh-gate -t
    systemctl start ssh-gate
    [[ -S $sock ]]
    /usr/bin/ssh-gate status >/tmp/status
    echo SERVICE_OK

    step=CLIENTS
    e6_client client "$id"
    e6_client tablet "$id2"
    echo CLIENTS_OK
}

proxy_path() {
    curl -fsS --max-time 4 --noproxy '' --proxy "$1" "http://198.51.100.$2:18080/path"
}

connect_check() {
    local token="check-$RANDOM-$RANDOM" reply
    printf '%s\n' "$token" >&"$connect_fd"
    IFS= read -rt 5 -u "$connect_fd" reply
    [[ $reply == "${1-$token}" ]]
}

connect_open() {
    local reply i step=CONNECT
    for ((i=0; i<60; i++)); do
        if [[ $(proxy_path http://127.0.0.1:3128 11 2>/dev/null) == ssh ]]; then break; fi
        sleep .2
    done
    [[ $i -lt 60 ]]
    exec {connect_fd}<>/dev/tcp/127.0.0.1/3128
    printf 'CONNECT 198.51.100.11:18081 HTTP/1.1\r\nHost: 198.51.100.11:18081\r\n\r\n' >&"$connect_fd"
    IFS= read -rt 5 -u "$connect_fd" reply
    [[ $reply == 'HTTP/1.1 200 '* ]]
    IFS= read -rt 5 -u "$connect_fd" reply
    [[ $reply == $'\r' ]]
    connect_check
    if connect_check wrong; then
        echo NEGATIVE_CONTROL_FAIL >&2
        return 1
    fi
    connect_check
    echo "${step}_NEGATIVE_CONTROL_OK"
}

connect_close() {
    exec {connect_fd}>&-
}
