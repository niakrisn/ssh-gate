# Gateway host: SSH transport for the VPN

One systemd service keeps a single `ssh -N -T -w 70:70` connection to the exit
host open. It starts after `systemd-networkd` has created `tun70`, runs as the
transport account with no capabilities, and restarts itself after a pause. It
creates no interface, changes no route and owns nothing besides that process.
Checked on Debian 13: systemd 257.13, OpenSSH 10.0p2, kernel 6.12.118.

Create the account first (`useradd --system --shell /usr/sbin/nologin
ssh-gate-vpn`, `usermod -p '*' ssh-gate-vpn`) and install the `networkd` files
from this directory. `tun70` must belong to that account, otherwise the transport
cannot open the device without privileges.

## Install

Generate a key for the transport and put its public half on the exit host as
described in `deploy/vpn/exit/README.md`. Never reuse the proxy key.

```sh
ssh-keygen -t ed25519 -N '' -f /etc/ssh-gate/vpn_transport_ed25519
chown ssh-gate-vpn:ssh-gate-vpn /etc/ssh-gate/vpn_transport_ed25519
chmod 0600 /etc/ssh-gate/vpn_transport_ed25519
install -m 0644 -o root -g root deploy/vpn/gateway/ssh_config.example /etc/ssh-gate/vpn-transport.conf
```

Edit `HostName` and, if needed, `Port` in `/etc/ssh-gate/vpn-transport.conf`.
Read the host key from the exit host over a channel you already trust, check the
fingerprint against what the operator of that host published, and pin it. Only
the pinned key is ever accepted: `UserKnownHostsFile` points at this file and
`GlobalKnownHostsFile` at `/dev/null`, so neither a host-wide file nor DNS can
approve another key.

```sh
candidate=$(mktemp)
ssh-keyscan -t ed25519 -p "$VPN_EXIT_PORT" "$VPN_EXIT_HOST" > "$candidate"
ssh-keygen -lf "$candidate"
```

Compare the printed fingerprint with the value the exit host published over a
trusted channel. Only then pin it; `ssh-keyscan` uses `host` for port 22 and
`[host]:port` for other ports:

```sh
install -D -m 0640 -o root -g ssh-gate-vpn "$candidate" \
    /etc/ssh-gate/vpn_known_hosts
rm -f "$candidate"
```

One key belongs in that file. If the fingerprint does not match, stop: the
transport will refuse the connection anyway, and pinning an unverified key is
the failure this file exists to prevent.

Install and check the unit:

```sh
install -m 0644 -o root -g root deploy/vpn/gateway/systemd/ssh-gate-vpn-transport.service \
    /etc/systemd/system/
systemd-analyze verify /etc/systemd/system/ssh-gate-vpn-transport.service
ssh -F /etc/ssh-gate/vpn-transport.conf -G vpn-exit | grep -E '^(hostname|port|user|userknownhostsfile|globalknownhostsfile|stricthostkeychecking|exitonforwardfailure|controlmaster) '
systemctl daemon-reload
systemctl enable --now ssh-gate-vpn-transport.service
```

## Check that the tunnel works, not that the unit is running

`ActiveState=active` says nothing about the tunnel: the unit is active while the
exit host is unreachable and while a wrong host key is pinned. Readiness is a
packet that comes back, so probe with a bounded `ping` bound to the interface.

```sh
systemctl is-active ssh-gate-vpn-transport
timeout 4 ping -c 1 -W 2 -I tun70 "$VPN_EXIT_LINK_ADDR"; echo "rc=$?"
journalctl -b -u ssh-gate-vpn-transport --no-pager | tail -20
```

Expected while healthy: `rc=0`; after a break `rc=1`, or `rc=124` when the probe
itself hit its timeout. Measured on a Debian 13 stand with these options: a peer
that stops answering was noticed by the client 96 s after the last successful
packet (`Timeout, server <host> not responding.`) and a new process started 15 s
later; a peer that closed the connection produced `Connection to <host> closed by
remote host.` within a second and one reconnect attempt every `RestartSec`. No
operator command is needed for recovery.

The journal says which half failed:

- `Host key verification failed.` or `REMOTE HOST IDENTIFICATION HAS CHANGED` —
  the pinned key does not match. Correct the pin, do not delete it.
- `channel 0: open failed: connect failed: open failed` and
  `Tunnel forwarding failed`, exit code 255 — the exit host refused the tunnel:
  check `PermitTunnel`, the requested remote number and whether another
  session holds the device. The failed process exits; systemd retries after
  the configured delay.
- The same `Tunnel forwarding failed` right after a silent loss: the exit host
  could not allocate its own tun device, because the half-open session of the
  lost connection still holds it. It clears by itself (76 s measured from the
  first such refusal to a working start), `ClientAliveInterval` on the exit host
  shortens it.
- `ip tuntap show` naming another owner for `tun70` — check `[Tun] User=` in
  the `.netdev` file against `User=` in the unit.

Stopping the `sshd` listener on the exit host is not enough: in OpenSSH 10 the
listener and the session are separate processes, and the session keeps the tunnel
attached. Stop both, the listener by its own `PidFile`, then check that nothing
listens on the port any more.

## Stop and rollback

```sh
systemctl disable --now ssh-gate-vpn-transport.service
ip -o link show tun70          # the device stays: systemd-networkd owns it
```

Stopping the unit ends the transport process and nothing else. `tun70` and its
address stay configured, the proxy service and its keys are untouched, and no
route or firewall rule was added by this unit, so there is nothing to unwind
besides the unit itself.
