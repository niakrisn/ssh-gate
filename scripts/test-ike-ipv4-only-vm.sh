#!/bin/bash
set -Eeuo pipefail
# Only run in a disposable VM without external network access.
if [ "${SSH_GATE_DISPOSABLE_VM:-}" != 1 ] || ! systemd-detect-virt --vm --quiet ||
   [ "$(ip -o link show | wc -l)" -ne 1 ] || ! mountpoint -q /mnt/payload; then
    echo "requires an isolated disposable VM and mounted package payload" >&2
    exit 1
fi
trap 'rc=$?; echo "IKE_TEST_FAILED rc=$rc line=$LINENO"; ip -4 -N rule show; ip -4 route show table all; ip netns exec client ip -4 addr show || true; ip netns exec client ip xfrm state || true; ip netns exec client swanctl --list-sas || true; systemctl --no-pager --full status ssh-gate-transparent || true; journalctl -u ssh-gate-transparent -n 40 --no-pager || true; tail -n 60 /tmp/charon.log || true' ERR
export DEBIAN_FRONTEND=noninteractive
dpkg -i /mnt/payload/debs/*.deb
systemctl stop strongswan-starter.service || true
systemctl mask systemd-networkd-wait-online.service
systemctl enable --now systemd-networkd nftables
mkdir -p /dev/net
[ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200
dpkg -i /mnt/payload/new.deb
systemctl stop ssh-gate.service || true
/usr/sbin/ssh-gate-vpn-pki init >/dev/null
/usr/sbin/ssh-gate-vpn-pki issue trial >/dev/null
ip netns add client
ip netns add target
ip link add underlay0 type veth peer name underlay1
ip link set underlay1 netns client
ip addr add 192.0.2.1/24 dev underlay0
ip link set underlay0 up
ip -n client link set lo up
ip -n client addr add 192.0.2.2/24 dev underlay1
ip -n client link set underlay1 up
ip link add wan0 type veth peer name wan1
ip link set wan1 netns target
ip -n target link set lo up
ip -n target addr add 198.51.100.10/32 dev wan1
ip -n target link set wan1 up
ip -n target route add 198.51.100.1/32 dev wan1
ip -n target route add default via 198.51.100.1 dev wan1
cat >/etc/systemd/network/20-wan0.network <<'NET'
[Match]
Name=wan0
[Network]
Address=198.51.100.1/32
[Route]
Destination=198.51.100.10/32
Scope=link
NET
systemctl restart systemd-networkd
ip link set wan0 up
for i in $(seq 1 100); do ip route show 198.51.100.10/32 | grep -q wan0 && break; sleep .1; done
ip route show 198.51.100.10/32 | grep -q wan0
ip netns exec target python3 -m http.server 18080 --bind 198.51.100.10 --directory /tmp >/tmp/http.log 2>&1 &
cat > /etc/ssh-gate/transparent.yaml <<'YAML'
proxy:
  transparent:
    listen: ["0.0.0.0:15001"]
    allowed_clients: ["10.77.0.0/24"]
dns:
  relay:
    listen: ["10.77.0.1:53"]
    allowed_clients: ["10.77.0.0/24"]
    local_records:
      - name: "stats.niakrisn.ru"
        ipv4: "10.77.0.1"
vpn:
  ikev2:
    listen: "192.0.2.1"
    id: "sg.niakrisn.ru"
    cert_file: /etc/ssh-gate/vpn/server.crt
    key_file: /run/credentials/ssh-gate-transparent.service/server.key
    client_ca_file: /etc/ssh-gate/vpn/client-ca.crt
    pool: 10.77.0.0/24
    dns: [10.77.0.1]
    tun: veepvpn
    mark: 0x2
    table: 101
    pref: 200
stats:
  listen: "10.77.0.1:443"
  cert_file: /etc/ssh-gate/vpn/web.crt
  key_file: /run/credentials/ssh-gate-transparent.service/web.key
  admin_client_ids: []
routing:
  direct:
    rules: ["ip:198.51.100.10/32"]
health:
  listen: 127.0.0.1:9091
storage:
  directory: /var/lib/ssh-gate-transparent
YAML
mkdir -p /etc/iproute2
printf '101 vpn_test_table\n' >> /etc/iproute2/rt_tables
systemctl start ssh-gate-transparent
systemctl is-active --quiet ssh-gate-transparent
echo IKE_SERVICE_READY
# Model the operator restart after an upgrade. Together with the later
# restart this spends three starts before the two recovery attempts.
systemctl restart ssh-gate-transparent
mkdir -p /etc/swanctl/x509ca /etc/swanctl/x509 /etc/swanctl/private
cp /etc/ssh-gate/vpn/client-ca.crt /etc/swanctl/x509ca/ca.crt
cp /etc/ssh-gate/clients/trial/client.crt /etc/swanctl/x509/client.crt
cp /etc/ssh-gate/clients/trial/client.key /etc/swanctl/private/client.key
cat >/etc/swanctl/swanctl.conf <<'CONF'
connections {
 trial {
  version = 2
  local_addrs = 192.0.2.2
  remote_addrs = 192.0.2.1
  proposals = aes256gcm16-prfsha256-curve25519
  vips = 0.0.0.0, ::
  rekey_time = 0
  local {
   auth = pubkey
   id = trial.vpn.ssh-gate
   certs = client.crt
  }
  remote {
   auth = pubkey
   id = sg.niakrisn.ru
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
ip netns exec client /usr/lib/ipsec/charon >/tmp/charon.log 2>&1 &
for i in $(seq 1 100); do [ -S /run/charon.vici ] && break; sleep .1; done
[ -S /run/charon.vici ]
ip netns exec client swanctl --load-all
ip netns exec client swanctl --initiate --child trial
ip netns exec client swanctl --list-sas
ip -n client -6 addr show
if ip -n client -6 addr show | grep -q 'fd00:10:10:'; then
    echo UNUSABLE_IPV6_ASSIGNED
    exit 1
fi
echo IPV6_NOT_ASSIGNED

# Exercise the encrypted data path, local DNS and mTLS statistics endpoint.
printf 'vpn-ok\n' > /tmp/ssh-gate-vpn-check.txt
ip netns exec client python3 - <<'PYTEST'
import socket, ssl, struct, urllib.request
with urllib.request.urlopen("http://198.51.100.10:18080/ssh-gate-vpn-check.txt", timeout=8) as response:
    assert response.read() == b"vpn-ok\n"
q = b"\x53\x47\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"\x05stats\x08niakrisn\x02ru\x00" + struct.pack("!HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(8); s.sendto(q, ("10.77.0.1", 53)); data = s.recv(4096)
assert data[:2] == b"\x53\x47" and b"\x0a\x4d\x00\x01" in data
context = ssl.create_default_context(cafile="/etc/ssh-gate/vpn/client-ca.crt")
context.load_cert_chain("/etc/ssh-gate/clients/trial/client.crt", "/etc/ssh-gate/clients/trial/client.key")
with socket.create_connection(("10.77.0.1", 443), timeout=8) as raw:
    with context.wrap_socket(raw, server_hostname="stats.niakrisn.ru") as tls:
        tls.sendall(b"GET /api/stats/summary HTTP/1.1\r\nHost: stats.niakrisn.ru\r\nConnection: close\r\n\r\n")
        assert b"200 OK" in tls.recv(4096)
PYTEST
echo VPN_DATA_DNS_STATS_OK
ip netns exec client swanctl --terminate --ike trial --timeout 1 || true
systemctl restart ssh-gate-transparent
ip netns exec client swanctl --initiate --child trial
ip netns exec client swanctl --list-sas | grep -q ESTABLISHED
echo VPN_CLIENT_RECONNECT_AFTER_RESTART_OK

# Keep unrelated state visible throughout the recovery checks.
nft add table inet vpn_unrelated
ip route add blackhole 203.0.113.0/24 table 102
nft delete table inet ssh_gate_vpn
for _ in $(seq 1 80); do nft list table inet ssh_gate_vpn >/dev/null 2>&1 && break; sleep .1; done
nft list table inet ssh_gate_vpn >/dev/null
ip addr del 10.77.0.1/24 dev veepvpn
for _ in $(seq 1 80); do ip -4 addr show dev veepvpn | grep -q '10.77.0.1/24' && break; sleep .1; done
ip -4 addr show dev veepvpn | grep -q '10.77.0.1/24'
ip -4 route del local default dev lo table 101
for _ in $(seq 1 80); do ip -4 route show table 101 2>/dev/null | grep -q 'local default dev lo' && break; sleep .1; done
ip -4 route show table 101 | grep -q 'local default dev lo'
ip -4 rule del pref 200 fwmark 0x2 table 101
for _ in $(seq 1 80); do ip -4 -N rule show | grep '^200:.*fwmark 0x2.*lookup 101' >/dev/null && break; sleep .1; done
ip -4 -N rule show | grep '^200:.*fwmark 0x2.*lookup 101' >/dev/null
nft list table inet vpn_unrelated >/dev/null
ip -4 route show table 102 | grep -q 'blackhole 203.0.113.0/24'
echo VPN_RULES_RECOVERED_WITH_FOREIGN_STATE_OK

restart_after_loss() {
    local old_pid=$1
    for _ in $(seq 1 200); do
        local new_pid
        new_pid=$(systemctl show -p MainPID --value ssh-gate-transparent)
        if [ "$new_pid" -gt 0 ] && [ "$new_pid" != "$old_pid" ] && systemctl is-active --quiet ssh-gate-transparent; then return 0; fi
        sleep .1
    done
    return 1
}
old_pid=$(systemctl show -p MainPID --value ssh-gate-transparent)
ip link delete veepvpn
restart_after_loss "$old_pid"
ip netns exec client swanctl --terminate --ike trial --timeout 1 || true
ip netns exec client swanctl --initiate --child trial
ip netns exec client swanctl --list-sas | grep -q ESTABLISHED
echo VPN_CLIENT_RECONNECT_AFTER_TUN_LOSS_OK
# The fifth start must still be available without resetting the counter.
old_pid=$(systemctl show -p MainPID --value ssh-gate-transparent)
kill -9 "$old_pid"
restart_after_loss "$old_pid"
ip netns exec client swanctl --terminate --ike trial --timeout 1 || true
ip netns exec client swanctl --initiate --child trial
ip netns exec client swanctl --list-sas | grep -q ESTABLISHED
ip netns exec client python3 -c 'import urllib.request; assert urllib.request.urlopen("http://198.51.100.10:18080/ssh-gate-vpn-check.txt", timeout=8).read() == b"vpn-ok\n"'
nft list table inet vpn_unrelated >/dev/null
ip -4 route show table 102 | grep -q 'blackhole 203.0.113.0/24'
echo VPN_CLIENT_RECONNECT_AFTER_SIGKILL_OK
