# ssh-gate 1.0.0 on Debian 13

Use a separate, clean system. Installing over 0.8 is unsupported and the
package refuses the upgrade. There is no migration of settings, state, keys
or client profiles. Keep the 0.8 installation available until acceptance.
The switch and return procedures below require an operator decision.

On first installation, including after a purge with no previous version
recorded, a nonempty `/var/lib/ssh-gate` causes the installer to stop
before unpacking. Archive existing state separately and prepare a clean
location. Reinstalling the same installed 1.0 version preserves its state.

## Local proxy

Check the DEB version and SHA-256 against the separate acceptance record.
On a clean Debian 13 amd64 test host, run the following as root from the
directory containing the package.

```sh
deb=./ssh-gate_1.0.0-1~deb13u1_amd64.deb
dpkg-deb -f "$deb" Version
sha256sum "$deb"
apt install "$deb"
runuser -u ssh-gate -- /usr/bin/ssh-gate -t --config /etc/ssh-gate/config.yaml
systemctl is-active ssh-gate.service
ssh-gate status
```

Installation starts one service as `ssh-gate`. SOCKS5 listens on
`127.0.0.1:1080`. Only destinations in `127.0.0.0/8` are allowed, via Direct
and the system resolver. Check readiness at `http://127.0.0.1:9090/readyz`.
This setup needs no VPN credentials, TUN device or network capabilities.
Keep anonymous listeners on a trusted interface.

The package also provides `example.yaml` with HTTP on `127.0.0.1:3128` and
`compose.yaml` in `/usr/share/doc/ssh-gate`. Read the guides there with
`zcat -f /usr/share/doc/ssh-gate/INSTALL.md*` and
`zcat -f /usr/share/doc/ssh-gate/ACCEPTANCE.md*`. For a fresh test setup,
copy `example.yaml` to `/etc/ssh-gate/config.yaml` before adding the VPN below.
Keep local edits when updating a configured 1.0 installation.

Run `-t` as the service user after each edit. It checks YAML, references,
known listener conflicts and read access to configured materials without
creating keys, a database or listeners. It cannot reserve ports, verify
TUN access or validate all keys. Missing default server files for an
optional VPN can produce a warning with exit code zero. Resolve the warning
before relying on the VPN. A configuration error exits with 78.
Apply changes with `systemctl restart ssh-gate.service` after validation.

## Add SSH and managed IKEv2

Start from the two-proxy example. Stop the new service before offline setup.
Create `/etc/ssh-gate/vpn.yaml`, then enable `include: [vpn.yaml]` in
`config.yaml`. Includes resolve relative to the including file. Their rules
run before the parent's rules, in list order and lexicographic order within
each glob. Keep the files readable by `ssh-gate`.

Replace the example addresses, names, administrator, SSH user, permitted
destination and health URL. Set the VPN ID to a name that clients can
resolve to the gateway before connecting. Use a free IPv4 pool. The
resolver and HTTPS health target must be reachable through the SSH exit.
This example permits VPN TCP to one destination over SSH. The two local
proxies retain their loopback-only Direct rules.

```yaml
authentication:
  company: {type: x509, organization: Example, domain: vpn.example.org, admins: [alice]}
resolvers:
  remote: {type: tcp, servers: ["192.0.2.53:53"]}
upstreams:
  europe:
    transport: ssh
    resolver: remote
    health_url: https://health.example.org
    servers: [{id: exit, address: "203.0.113.2:22", user: relay, transports: 1}]
ingresses:
  employees:
    type: ikev2
    listen: "192.0.2.1"
    id: vpn.example.org
    pool: 10.77.0.0/24
    mtu: 1360
    authentication: company
    dns_upstream: europe
    critical: false
    stats: {enabled: true}
access:
  rules:
    - match: {ingress: employees, destination: 198.51.100.10/32}
      action: allow
routing:
  rules:
    - match: {ingress: employees}
      upstream: europe
```

The default SSH directory `/var/lib/ssh-gate/ssh/<group>` is writable by the
service. It can generate a missing key pair and save the first host key for
each server ID. Authorize only `ssh_key.pub` on the exit. For an explicit
`key_dir` outside `/var/lib/ssh-gate`, prepare **all three files** before
starting. The service runs with `ProtectSystem=strict`.

* `ssh_key` is the private key, readable by the service. Limit access to the
  service and root.
* `ssh_key.pub` contains the matching OpenSSH public key on one line. A
  comment is fine. Omit authorized_keys options.
* `ssh_known_hosts.<group>` contains a verified `server-id SHA256:fingerprint`
  line for each server. Here the file is `ssh_known_hosts.europe` and the
  ID is `exit`. Verify fingerprints independently. A changed pin fails.

The optional IKEv2 `mtu` setting controls the gateway's TUN interface.
It accepts 1280 through 1500 bytes and defaults to 1360. This leaves
room for IP, UDP and ESP headers on a typical 1500-byte path. A smaller
outer path may need a lower setting. A value of 1500 can cause large TCP
transfers and HTTPS to stall on paths that drop IP fragments.

Restart ssh-gate after editing the configuration. The service restores
the configured MTU if it changes while the gateway is running. Check
`ip link show dev veepvpn` and test a new TCP connection. The setting
does not change the client's network interface or discover the path MTU.

Reserve UDP 500/4500, `veepvpn`, mark 1, table 100, rule priority 100,
TCP TPROXY port 15001 and the nftables table `inet ssh_gate_vpn`. The VPN
supports IPv4 TCP and dedicated DNS. Check that the selected resources
are free and that `/dev/net/tun` is available. The optional systemd
drop-in grants TUN access, `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` to
the **entire process**, including all proxies. Leave it out for proxy-only
installations.

## New certificates and first start

While the new service is stopped, run these commands as root. The installer
does not issue certificates. Use a fresh CA and new credentials for every
device. Never import an old CA, server key or device profile.

```sh
ssh-gate pki init company
ssh-gate pki issue company alice --device phone
ssh-gate pki list company
runuser -u ssh-gate -- /usr/bin/ssh-gate -t
install -Dm644 /usr/share/ssh-gate/vpn.conf /etc/systemd/system/ssh-gate.service.d/vpn.conf
systemctl daemon-reload
systemctl start ssh-gate.service
ssh-gate status
ssh-gate upstreams list
ssh-gate sessions list
```

Keep `/etc/ssh-gate/pki/company` owned by `root:ssh-gate` with mode 0750.
Only root should read `private` and `exports`. The service reads `server`.
The issue result names `ExportDir`. Deliver the device's `client.mobileconfig`
or `client.p12` through a protected channel. The Apple profile includes the
identity and password. Treat both files as secrets and exclude them from
logs and test reports.

The Apple profile and VPN connection share a name such as
`Example [a1b2c3d4] - vpn.example.org`. The eight characters come from the
profile UUID. Exporting the same certificate again keeps the label. A new
certificate gets a new profile UUID. Use the label to distinguish profiles,
and verify trust separately. Existing installations keep their old names
until the updated profile is installed.

Check the `employees` group in `ssh-gate status` and inspect
`journalctl -u ssh-gate.service`. With `critical: false` the proxy may be
ready while the VPN is down. After fixing the cause, validate and restart.
The gateway address, link state and MTU share a limit of three repairs
per minute. Each other managed object has its own repair limit. The group
can restart three times per minute. systemd allows five starts in 60
seconds with a 3-second restart delay. A configuration error requires
operator action.

### Known limitation in 1.0

On iPhone 13 mini with iOS 27.2.1, Safari returned HTTP 403 for the
administrative API because the gateway received no client certificate.
VPN connectivity and the public summary worked. Use the local CLI for
administration. Keep the certificate requirement enabled.

## Diagnose an IKEv2 connection

The service journal records handshake decisions even when the access log is off.
Filter by the current service invocation if the daemon has restarted.

```sh
journalctl -u ssh-gate.service -b -o cat --grep 'IKEv2 handshake'
```

Match `ingress`, `epoch` and `attempt` within one daemon run. These are local
identifiers. The first accepted exchange has `stage=ike_sa_init` and
`result=pending`. An early refusal can produce just one failure record.
Warnings may appear before the corresponding start record.

| Stage | Result or reason | What to check |
|---|---|---|
| ike_sa_init | no_matching_proposal | Check the IKE algorithms on both ends. |
| ike_sa_init | responder_busy | Check the current connection load and service state. |
| ike_intermediate | key_exchange_invalid, key_exchange_timeout | The optional additional key exchange failed or did not arrive. Check the client log and negotiated key exchange settings. |
| ike_auth | authentication_timeout | The exchange did not complete within two minutes. Check the client log and network path. The server cannot tell why the client stopped. |
| ike_auth | auth_missing, certificate_missing | Check that the profile selects certificate authentication and has a client certificate and key. |
| ike_auth | certificate_untrusted | Check the issuing CA against the provider, especially after replacing a profile or CA. |
| ike_auth | certificate_time_invalid, certificate_usage, certificate_invalid | Check the clock, certificate validity, chain and client authentication usage. |
| ike_auth | identity_mismatch, signature_invalid | Check the local identity, certificate names and matching private key on the client. |
| address | ipv4_missing, address_assignment_failed | Check the client's IPv4 request and free pool addresses. |
| session | certificate_inactive | Check the current device in `ssh-gate pki list`. A replaced, revoked or unknown certificate has no active entry. |
| session | registry_unavailable | The gateway has no confirmed device list. Check storage and service errors before replacing the profile. |
| session | registration_failed, session_stopping | Check lease registration and whether the VPN group is stopping. |
| child_sa | pending | Authentication succeeded. The client can request a data channel separately. |
| child_sa | child_missing, child_negotiation_failed | The session closed without a data channel or negotiation failed. Check the client's ESP proposals and traffic selectors. |
| child_sa | established | The gateway installed the first data channel. Match `session` with `ssh-gate sessions list`. This does not confirm delivery to the client or access to a website. |

These events omit client addresses, identities and certificate contents.
The service limits starts and each repeated failure code to 20 records per
second per ingress. A separate `IKEv2 handshake records limited` message
announces suppression. Successful connections are independent of this limit.
Packets without a usable IKE request may produce no record.

## Manage access

Run local commands as root. The control socket is `/run/ssh-gate/control.sock`.
The VPN statistics site is read-only. In this example, a valid certificate
for any device of `company/alice` grants access to the administrative views.
Change `admins` in the provider and restart to change that permission.

Choose the command for the intended operation.

* `ssh-gate pki export company alice --device phone` exports the active
  identity again without changing it.
* `ssh-gate pki reissue company alice --device phone` replaces the active
  certificate and closes its sessions. Install the new profile.
* `ssh-gate pki revoke company alice --device phone` revokes that device
  and closes its sessions. Check `pki list company` and `sessions list`.
  Other devices keep their access. To grant access again, use `pki issue`.
* `ssh-gate sessions terminate ID` closes a single session. The device can
  reconnect while its certificate is active.

After an interrupted change, check the device record. Retry the same
command with the original `--operation-id ID` when available. Starting
a new request can affect a newer certificate. A missing socket alone
cannot establish that the service is stopped. Offline changes require
exclusive ownership of the registry.

Back up the configuration and PKI securely and take a consistent copy of
`/var/lib/ssh-gate` with the service stopped and no offline commands running.
Keep `identity/state.db` and `identity/owner.lock` together with the original
ownership and modes. A missing database or marker alone prevents use.
Losing both can look like first use. Stop, restore the pair from the same
backup and reconcile subsequent revocations before granting access.

## Switch and return

1. Keep the 0.8 DEB, checksums, configuration and unit overrides. Store
   its PKI, SSH material and client profiles in a separate protected backup.
   Record each issued identity and device. Rehearse the return on a
   disposable snapshot with test material only.
2. Verify new profiles, DNS, permitted traffic and administrative HTTPS on
   the isolated 1.0 installation. Verify that 0.8 certificates fail for both
   IKEv2 and administrative HTTPS, even for the same user.
3. Before transferring any addresses or resources, stop the old
   `ssh-gate.service` and `ssh-gate-transparent.service` and prevent their
   automatic restart. Verify the listeners, TUN, routes, rules and table
   are free. Start 1.0 on the selected resources and repeat the checks.
4. Before returning, compare **every** still-valid old credential against
   the current authorization list and all revoked, replaced or blocked
   devices. A missing mapping or any risk of restoring access **blocks the
   return**. Version 0.8 cannot enforce those revocations with that CA.
5. Only after that check, stop 1.0, prevent its restart and verify resource
   release. Keep its state separate. Restore the verified 0.8 package and
   matching backup on the separate 0.8 installation. Check CA fingerprints,
   start its configured services and test SOCKS5, HTTP and an authorized
   IKEv2 device. Never downgrade in place.
