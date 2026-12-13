#!/bin/bash
set -Eeuo pipefail
# Only run in a disposable, disconnected VM with the package payload mounted.
if [ "${SSH_GATE_DISPOSABLE_VM:-}" != 1 ] || ! systemd-detect-virt --vm --quiet ||
   [ "$(ip -o link show | wc -l)" -ne 1 ] || ! mountpoint -q /mnt/payload; then
    echo "requires an isolated disposable VM and a mounted package payload" >&2
    exit 1
fi
trap 'rc=$?; echo "VM_TEST_FAILED rc=$rc line=$LINENO"; journalctl -u ssh-gate-transparent -n 60 --no-pager || true' ERR
export DEBIAN_FRONTEND=noninteractive
dpkg -i /mnt/payload/libmnl*.deb /mnt/payload/libnftnl*.deb /mnt/payload/libxtables*.deb /mnt/payload/libjansson*.deb /mnt/payload/libnftables*.deb /mnt/payload/nftables*.deb
dpkg -i /mnt/payload/new.deb
[ "$(dpkg-query -W -f='${Status}' ssh-gate)" = 'install ok installed' ]
test -s /etc/ssh-gate/config.yaml
test -s /etc/ssh-gate/transparent.yaml
systemd-analyze verify /usr/lib/systemd/system/ssh-gate-transparent.service
echo VPN_UNIT_VERIFY_OK
for obsolete in /etc/ssh-gate/vpn-network.conf /etc/systemd/network/70-ssh-gate-vpn.netdev /etc/systemd/network/70-ssh-gate-vpn.network /usr/sbin/ssh-gate-vpn-network /usr/lib/systemd/system/ssh-gate-vpn-network.service; do
    if dpkg-query -L ssh-gate | grep -Fxq "$obsolete"; then echo "OBSOLETE_PACKAGED $obsolete"; exit 1; fi
done
! systemctl is-enabled --quiet ssh-gate-transparent
! systemctl is-active --quiet ssh-gate-transparent
test ! -e /etc/ssh-gate/vpn/server.key
if systemctl start ssh-gate-transparent; then echo VPN_WITHOUT_PKI_STARTED; exit 1; fi
! systemctl is-active --quiet ssh-gate-transparent
journalctl -u ssh-gate-transparent -b --no-pager | grep -Ei 'server\.key|credential'
echo INSTALL_DEFAULTS_NO_PKI_OK
printf '\n# operator setting\n' >> /etc/ssh-gate/transparent.yaml
dpkg --force-confold -i /mnt/payload/new.deb
grep -qx '# operator setting' /etc/ssh-gate/transparent.yaml
echo REINSTALL_OPERATOR_CONFIG_OK
systemctl stop ssh-gate.service || true
mkdir -p /dev/net
[ -c /dev/net/tun ] || mknod /dev/net/tun c 10 200
/usr/sbin/ssh-gate-vpn-pki init >/dev/null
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
    listen: "127.0.0.1"
    id: "sg.niakrisn.ru"
    cert_file: /etc/ssh-gate/vpn/server.crt
    key_file: /run/credentials/ssh-gate-transparent.service/server.key
    client_ca_file: /etc/ssh-gate/vpn/client-ca.crt
    pool: 10.77.0.0/24
    dns: [10.77.0.1]
    tun: veepvpn
health:
  listen: 127.0.0.1:9091
storage:
  directory: /var/lib/ssh-gate-transparent
YAML
systemctl reset-failed ssh-gate-transparent || true
mv /etc/ssh-gate/vpn/web.key /etc/ssh-gate/vpn/web.key.saved
systemctl start ssh-gate-transparent
systemctl is-active --quiet ssh-gate-transparent
ip -4 addr show dev veepvpn | grep -F '10.77.0.1/24'
nft list table inet ssh_gate_vpn >/dev/null
echo VPN_WITHOUT_STATS_KEY_OK
systemctl restart ssh-gate-transparent
systemctl is-active --quiet ssh-gate-transparent
ip -4 addr show dev veepvpn | grep -F '10.77.0.1/24'
echo VPN_RESTART_OK
nft delete table inet ssh_gate_vpn
for _ in $(seq 1 50); do nft list table inet ssh_gate_vpn >/dev/null 2>&1 && break; sleep .1; done
nft list table inet ssh_gate_vpn >/dev/null
systemctl is-active --quiet ssh-gate-transparent
echo VPN_NFT_RECOVERY_OK
systemctl stop ssh-gate-transparent
! ip link show veepvpn >/dev/null 2>&1
python3 - <<'PY'
from pathlib import Path
p = Path('/etc/ssh-gate/transparent.yaml')
s = p.read_text().replace('    allowed_clients: ["10.77.0.0/24"]\nvpn:',
                          '    allowed_clients: ["10.77.0.0/24"]\n    local_records:\n      - name: "stats.niakrisn.ru"\n        ipv4: "10.77.0.1"\nvpn:')
s += '\nstats:\n  listen: "10.77.0.1:443"\n  cert_file: /etc/ssh-gate/vpn/web.crt\n  key_file: /run/credentials/ssh-gate-transparent.service/web.key\n  admin_client_ids: []\n'
p.write_text(s)
PY
systemctl reset-failed ssh-gate-transparent || true
if systemctl start ssh-gate-transparent; then echo STATS_WITHOUT_KEY_STARTED; exit 1; fi
! systemctl is-active --quiet ssh-gate-transparent
journalctl -u ssh-gate-transparent -b --no-pager | grep -F 'stats HTTPS certificate and key'
echo STATS_WITHOUT_KEY_REFUSED
systemctl stop ssh-gate-transparent || true
ip link add veepvpn type dummy
systemctl reset-failed ssh-gate-transparent || true
systemctl start ssh-gate-transparent || true
for _ in $(seq 1 250); do journalctl -u ssh-gate-transparent -b --no-pager | grep -q 'Start request repeated too quickly' && break; sleep .1; done
journalctl -u ssh-gate-transparent -b --no-pager | grep -F 'Start request repeated too quickly'
journalctl -u ssh-gate-transparent -b --no-pager | grep -F 'create VPN interface veepvpn'
ip -d link show veepvpn | grep -F dummy
! systemctl is-active --quiet ssh-gate-transparent
ip link del veepvpn
echo VPN_CONFLICT_RESTART_LIMIT_OK
