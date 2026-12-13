# Transparent IKEv2 VPN network

The opt-in `ssh-gate-transparent.service` runs the IKEv2 responder, DNS relay
and transparent TCP proxy in one process. It creates a non-persistent TUN,
assigns the first host address of the configured VPN pool, configures the
policy rule and local route, and manages `inet ssh_gate_vpn` with nftables.
The VPN unit is disabled after a fresh package installation. PKI and client
profiles are created separately with `ssh-gate-vpn-pki`.

## Configuration

Edit `/etc/ssh-gate/transparent.yaml`, prepare the server and client CA
certificates, then start the service:

```sh
sudo systemd-analyze verify /usr/lib/systemd/system/ssh-gate-transparent.service
sudo systemctl enable --now ssh-gate-transparent
curl -fsS http://127.0.0.1:9091/readyz
sudo journalctl -u ssh-gate-transparent -b
```

The `vpn.ikev2` settings include `pool`, `dns`, `tun`, `mark`, `table`, and
`pref`. The default network is `10.77.0.0/24`, its gateway and DNS relay are
`10.77.0.1`, and the default TUN is `veepvpn`. The default mark, routing table,
and rule priority are `0x1`, `100`, and `100`. The transparent proxy port
comes from its listen address. All VPN client prefixes must match the pool;
the announced DNS and DNS relay must match the pool gateway. Restart the
service to apply a configuration change.

Reserve the selected mark, routing table and priority for ssh-gate. The name
`inet ssh_gate_vpn` is also reserved: ssh-gate may replace this table. It
refuses a conflicting route or policy rule, and refuses to attach to an
existing interface with the configured TUN name. It does not modify other
nftables tables.

Existing installations are not migrated automatically. Before starting the
new service, the operator must remove old networkd definitions, reload networkd configuration, and remove the old helper
service and any conflicting legacy objects as appropriate for the host. Do
not remove unrelated rules or interfaces.

## Recovery and limitations

The process observes network and nftables notifications and periodically
checks the actual state. Missing or changed objects are restored; a persistent
conflict or repeated changes cause the VPN process to stop with the object and
error in the journal. systemd retries a bounded number of starts. A removed TUN
requires a service restart and existing client sessions reconnect.

There can be a short interval between an external ruleset change and its
detection; this design does not guarantee uninterrupted filtering during that
interval. Readiness reports local network and listener readiness, not successful
IKE authentication, client routing, or the health of the SSH exit.

The VPN data path supports IPv4 TCP and the configured DNS relay. It does not
provide general IPv6 or UDP forwarding. Client routing determines which
traffic is sent into the tunnel; verify it on each client.

Stop the service with `sudo systemctl disable --now ssh-gate-transparent`.
The service releases its temporary TUN and its managed network state; it does
not delete PKI or issued client profiles.
