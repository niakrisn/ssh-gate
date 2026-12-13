# VPN CA and IKE identity rotation

This procedure replaces the VPN CA and server identity with `sg.niakrisn.ru`. It uses a separate staging root first; the active PKI must stay untouched until every client profile is verified and delivered.

The change interrupts all active IKEv2 tunnels. The server accepts the new CA after cutover, so clients with old profiles will not reconnect. There is no CRL or per-client revocation in this release.

## 1. Preflight

Run commands on `app-01.niakrisn.ru` as `root`.

1. Confirm the public DNS A record for `sg.niakrisn.ru` points to `201.24.123.145`. Do not proceed if it points elsewhere. The VPN listener address remains `201.24.123.145`; only the certificate and IKE identity change.
2. Confirm the package includes the updated `ssh-gate-vpn-pki` generator and that the installed service configuration is the expected deployment. The package install may restart the VPN service; schedule that separately before preparing the profiles.
3. Inventory every active client ID:

   ```sh
   ssh-gate-vpn-pki list
   ```

   Record the complete list, including `macos-primary`. Obtain the five new client IDs from the operator. Check each ID against the generator's accepted format and 51-character common-name limit before issuing anything.
4. Tell every client that the CA change will disconnect the VPN and require a new profile. Agree on a maintenance window and a protected delivery channel. A `.mobileconfig` contains the client identity and its PKCS#12 password; treat it as a private key.

## 2. Create a separate staging PKI

Use an absolute root that is not the active `/etc/ssh-gate` tree. Do not run `init` against the active root.

```sh
ROT=/var/lib/ssh-gate-vpn-pki/rotation-0.8.0-9
test ! -e "$ROT" || { printf 'staging root already exists: %s\n' "$ROT" >&2; exit 1; }
install -d -o root -g root -m 0700 "$ROT"
ssh-gate-vpn-pki --root "$ROT" init
```

This creates the new CA, the IKE and HTTPS server identities, and the VPN client CA copy under `$ROT`. It must not change `/etc/ssh-gate/pki` or `/etc/ssh-gate/vpn`.

Issue every ID from the active inventory, plus the four operator-approved IDs. For each ID, issue the client certificate and then export its profile:

```sh
ssh-gate-vpn-pki --root "$ROT" issue <client-id>
ssh-gate-vpn-pki --root "$ROT" export <client-id>
```

The staging exports are under `$ROT/exports/`. Reissue `macos-primary` as part of the inventory, but do not install its profile on macOS in this procedure.

## 3. Verify every staged identity

Do not copy any staged private key into an active path during verification.

Verify the staged CA is self-signed and verify both server certificates and every client certificate against it:

```sh
openssl verify -CAfile "$ROT/pki/ca.crt" "$ROT/pki/ca.crt"
openssl verify -CAfile "$ROT/pki/ca.crt" "$ROT/vpn/server.crt"
openssl verify -CAfile "$ROT/pki/ca.crt" "$ROT/vpn/web.crt"
openssl verify -CAfile "$ROT/pki/ca.crt" "$ROT/clients/<client-id>/client.crt"
```

For each certificate, check its subject and intended extensions without printing private-key material:

- CA: `CA:TRUE`, `keyCertSign`, `cRLSign`; subject includes `C=RU`, `ST=Moscow`, `L=Moscow`, `O=NiakrisnN`, `OU=IT`, `CN=DC VPN CA`, and `emailAddress=admin@niakrisn.ru`.
- IKE server certificate: `CN=sg.niakrisn.ru`, `SAN=DNS:sg.niakrisn.ru`, and `serverAuth`.
- HTTPS server certificate: `CN=stats.niakrisn.ru`, `SAN=DNS:stats.niakrisn.ru`, and `serverAuth`; it uses a different key from IKE.
- Each client: unique `CN` and `SAN=<client-id>.vpn.ssh-gate`, and `clientAuth`; no administrator email in client subjects.
- IKE and HTTPS server certificates have different public keys. Compare hashes of their DER-encoded public keys; do not output either private key.
- Each profile has the matching client identity, the staged CA, `RemoteAddress=sg.niakrisn.ru`, `RemoteIdentifier=sg.niakrisn.ru`, and its client `LocalIdentifier`; `PayloadCertificateUUID` points to the matching identity. `SupplementalMatchDomains` contains `stats.niakrisn.ru`, which is answered locally only while on VPN. `PayloadDisplayName` is `Work`, `OnDemandEnabled` is `0`, and `OnDemandRules` is absent. Its PKCS#12 opens with the password embedded in that profile and retains `PBES2/PBKDF2/AES-256-CBC` with `MAC SHA-256`.

Validate every `.mobileconfig` as a plist with `plutil -lint` on macOS. On Debian, where `plutil` may not be installed, parse it with Python's `plistlib`. Do not print or dump profiles: they contain private key material and the password. Check profile fields with a parser that reports only pass/fail, not their values.

Keep a checklist of all client IDs and mark an ID verified only after its certificate chain, extensions, profile, and PKCS#12 have passed. Deliver each verified profile directly to its intended recipient through the agreed protected channel. Do not send profiles by email or chat, or place them in shared storage.

## 4. Cutover checkpoint

Do not switch the server until all of the following are true:

- Every active client ID and all four new IDs have been issued and verified.
- Every recipient has received the correct new profile and is ready to install it.
- The operator has confirmed the maintenance window and clients have been warned of the interruption.
- The staged server and client certificates, profiles, and PKCS#12 containers pass the checks above.
- The designated rollback path is unused and available for a complete backup; matching old client profiles are available.

If any item is not confirmed, stop here. The old CA and server files remain active.

## 5. Back up and switch the server

The backup contains private keys. Keep it root-owned with mode `0700`, and do not print, upload, or include its contents in logs.

```sh
BACKUP=/var/lib/ssh-gate-vpn-pki/rollback-0.8.0-9
test ! -e "$BACKUP" || { printf 'rollback directory already exists: %s\n' "$BACKUP" >&2; exit 1; }
install -d -o root -g root -m 0700 "$BACKUP"
cp -a /etc/ssh-gate/pki/ca.key "$BACKUP/ca.key"
cp -a /etc/ssh-gate/pki/ca.crt "$BACKUP/ca.crt"
cp -a /etc/ssh-gate/vpn/server.key "$BACKUP/server.key"
cp -a /etc/ssh-gate/vpn/server.crt "$BACKUP/server.crt"
if [ -e /etc/ssh-gate/vpn/web.key ] && [ -e /etc/ssh-gate/vpn/web.crt ]; then
    cp -a /etc/ssh-gate/vpn/web.key "$BACKUP/web.key"
    cp -a /etc/ssh-gate/vpn/web.crt "$BACKUP/web.crt"
    printf 'web identity present\n' > "$BACKUP/web-state"
elif [ ! -e /etc/ssh-gate/vpn/web.key ] && [ ! -e /etc/ssh-gate/vpn/web.crt ]; then
    printf 'web identity absent\n' > "$BACKUP/web-state"
else
    printf 'incomplete active web certificate pair; stop\n' >&2
    exit 1
fi
chmod 0600 "$BACKUP/web-state"
cp -a /etc/ssh-gate/vpn/client-ca.crt "$BACKUP/client-ca.crt"
cp -a /etc/ssh-gate/transparent.yaml "$BACKUP/transparent.yaml"
cp -a /etc/ssh-gate/clients "$BACKUP/clients"
cp -a /var/lib/ssh-gate-vpn-pki/exports "$BACKUP/exports"
chmod 0700 "$BACKUP"
```

If any backup command fails, stop; do not switch until the complete backup exists and remains root-only. Recheck that every listed file is present and that the backup files and directory are not accessible to other users. Keep the VPN service stopped while replacing the files so it cannot read a mixed certificate set:

```sh
systemctl stop ssh-gate-transparent
# Do not issue or export clients during the cutover. Preserve the active
# directories before installing the staged client identities and profiles.
mv /etc/ssh-gate/clients "$BACKUP/clients-before-switch"
cp -a "$ROT/clients" /etc/ssh-gate/clients
mv /var/lib/ssh-gate-vpn-pki/exports "$BACKUP/exports-before-switch"
cp -a "$ROT/exports" /var/lib/ssh-gate-vpn-pki/exports
install -d -o root -g root -m 0700 /etc/ssh-gate/pki
install -d -o root -g root -m 0711 /etc/ssh-gate/vpn
install -o root -g root -m 0600 "$ROT/pki/ca.key" /etc/ssh-gate/pki/ca.key
install -o root -g root -m 0644 "$ROT/pki/ca.crt" /etc/ssh-gate/pki/ca.crt
install -o root -g root -m 0600 "$ROT/vpn/server.key" /etc/ssh-gate/vpn/server.key
install -o root -g root -m 0644 "$ROT/vpn/server.crt" /etc/ssh-gate/vpn/server.crt
install -o root -g root -m 0600 "$ROT/vpn/web.key" /etc/ssh-gate/vpn/web.key
install -o root -g root -m 0644 "$ROT/vpn/web.crt" /etc/ssh-gate/vpn/web.crt
install -o root -g root -m 0644 "$ROT/vpn/client-ca.crt" /etc/ssh-gate/vpn/client-ca.crt
```

If any install command fails, leave the service stopped and restore the complete old set using the rollback procedure below. Do not start with a mixed set of certificates.

Edit only `vpn.ikev2.id` in `/etc/ssh-gate/transparent.yaml` to `sg.niakrisn.ru`. Keep `listen=201.24.123.145`, pool `10.77.0.0/24`, DNS `10.77.0.1`, TUN name, and network/steering settings unchanged. Confirm the changed YAML value and installed certificate paths, then verify the service unit:

```sh
systemd-analyze verify /usr/lib/systemd/system/ssh-gate-transparent.service
```

This command checks the `systemd` unit, not the application YAML; the service parses that file at startup.

Then start the service and check that it is active and ready:

```sh
systemctl start ssh-gate-transparent
systemctl is-active ssh-gate-transparent
curl -fsS http://127.0.0.1:9091/readyz
```

Read the service journal for startup errors. Do not treat `/readyz` alone as proof that a VPN client can connect.

## 6. Verify a client and finish

On the test iPhone, install the new profile and connect. Verify the server certificate, VPN connection, DNS through `10.77.0.1`, and SSH access through the tunnel. Only after these checks pass should the old profile be removed from that device. Ask other recipients to install their delivered profiles and confirm reconnection.

Keep the old profiles available until the new CA and identity have been confirmed on the clients in scope. Retain the protected rollback directory according to the operator's key-retention policy. Do not move the staged CA private key into a service credential directory; the VPN service needs only the server private key.

## 7. Rollback

Rollback if the new service does not start, the server certificate is rejected, or the test client cannot complete the checks. Do not leave the server and clients trusting different CA generations.

1. Warn clients that the server is returning to the old CA and identity. Stop `ssh-gate-transparent`.
2. Restore the complete old set. Do not mix old and new files:

   ```sh
   install -o root -g root -m 0600 "$BACKUP/ca.key" /etc/ssh-gate/pki/ca.key
   install -o root -g root -m 0644 "$BACKUP/ca.crt" /etc/ssh-gate/pki/ca.crt
   install -o root -g root -m 0600 "$BACKUP/server.key" /etc/ssh-gate/vpn/server.key
   install -o root -g root -m 0644 "$BACKUP/server.crt" /etc/ssh-gate/vpn/server.crt
   if grep -qx 'web identity absent' "$BACKUP/web-state"; then
       rm -f /etc/ssh-gate/vpn/web.key /etc/ssh-gate/vpn/web.crt
   elif grep -qx 'web identity present' "$BACKUP/web-state"; then
       install -o root -g root -m 0600 "$BACKUP/web.key" /etc/ssh-gate/vpn/web.key
       install -o root -g root -m 0644 "$BACKUP/web.crt" /etc/ssh-gate/vpn/web.crt
   else
       printf 'unknown old web identity state; keep service stopped\n' >&2
       exit 1
   fi
   install -o root -g root -m 0644 "$BACKUP/client-ca.crt" /etc/ssh-gate/vpn/client-ca.crt
   cp -a "$BACKUP/transparent.yaml" /etc/ssh-gate/transparent.yaml
   # Preserve any partially installed new directories for inspection.
   if [ -e /etc/ssh-gate/clients ]; then
       mv /etc/ssh-gate/clients "$BACKUP/clients-after-switch"
   fi
   cp -a "$BACKUP/clients" /etc/ssh-gate/clients
   if [ -e /var/lib/ssh-gate-vpn-pki/exports ]; then
       mv /var/lib/ssh-gate-vpn-pki/exports "$BACKUP/exports-after-switch"
   fi
   cp -a "$BACKUP/exports" /var/lib/ssh-gate-vpn-pki/exports
   ```

   If any restore command fails, keep the service stopped until the complete old set is restored.
3. Verify the restored file permissions and configuration, then start the service and check its health.
4. On the test iPhone, reinstall or re-enable the old profile and verify VPN, DNS, and SSH access. Keep the new profiles aside; they will not authenticate against the restored CA.
5. Record the failure and preserve the staged files securely for diagnosis. Do not retry the cutover until the cause is understood and all clients are ready again.

A successful rollback restores one consistent old state on both server and client. A successful rotation requires the matching new CA and identity on the server and newly issued profiles on clients.
