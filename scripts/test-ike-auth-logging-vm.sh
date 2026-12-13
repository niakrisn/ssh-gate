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
    remote_ts = 198.51.100.10/32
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
# A certificate from a different CA is rejected and the reason is logged.
/usr/sbin/ssh-gate-vpn-pki --root /tmp/other-pki init >/dev/null
/usr/sbin/ssh-gate-vpn-pki --root /tmp/other-pki issue forged >/dev/null
cp /tmp/other-pki/clients/forged/client.crt /etc/swanctl/x509/forged.crt
cp /tmp/other-pki/clients/forged/client.key /etc/swanctl/private/forged.key
sed -i -e 's/trial.vpn.ssh-gate/forged.vpn.ssh-gate/' -e 's/certs = client.crt/certs = forged.crt/' /etc/swanctl/swanctl.conf
ip netns exec client swanctl --load-all
if ip netns exec client swanctl --initiate --child trial; then
    echo UNTRUSTED_CLIENT_ACCEPTED
    exit 1
fi
journalctl -u ssh-gate-transparent -b --no-pager | grep -F 'certificate chain rejected'
echo IKE_AUTH_FAILURE_LOGGED
