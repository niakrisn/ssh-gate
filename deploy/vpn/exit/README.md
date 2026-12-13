# Exit host: SSH account for the VPN tunnel

The drop-in applies only to `ssh-gate-vpn`. Leave the proxy account and its existing permissions unchanged. Install only on an explicitly selected exit host; test on an isolated SSH server first. Interface addresses, forwarding and NAT are configured separately.

## Install

On Debian, create the dedicated account if it does not already exist. `*` is not a usable password and avoids the account-lock check seen with OpenSSH and `UsePAM no` in the test environment. Do not reuse a login account.

```sh
useradd --system --shell /usr/sbin/nologin ssh-gate-vpn
usermod -p '*' ssh-gate-vpn
```

Set `VPN_PUBLIC_KEY_FILE` to the path of the gateway's public key file. Check that it contains exactly one public key. Never copy the private key to the exit host. Install the public key in the root-owned path named by the drop-in:

```sh
ssh-keygen -l -f "$VPN_PUBLIC_KEY_FILE"
install -d -o root -g root -m 0755 /etc/ssh/authorized_keys
{
    printf 'tunnel="70" '
    cat "$VPN_PUBLIC_KEY_FILE"
} > /etc/ssh/authorized_keys/ssh-gate-vpn
chown root:root /etc/ssh/authorized_keys/ssh-gate-vpn
chmod 0644 /etc/ssh/authorized_keys/ssh-gate-vpn
```

`PermitTunnel` grants access to the account; `tunnel="70"` pins this key to device 70. Do not add a second key or a CA to the file. This account does not use the server-wide key command or trusted user CA. Do not add `restrict` or `DisableForwarding yes`: they also block the tunnel channel. `MaxSessions 0` blocks shell, command and subsystem sessions but not the tunnel, so no `ForceCommand` is needed.

## Verify before reloading

Save the effective settings for the proxy connection and the VPN account using `sshd -T -C`. Set `PROXY_CONTEXT` and `VPN_CONTEXT` to the actual connection values (for example, `user=ssh-gate-vpn,host=gateway,addr=192.0.2.10`). Compare the proxy settings before and after installing the drop-in; the output must not change. Check that the proxy has `permittunnel no` and that TCP forwarding is still allowed as before.

```sh
sshd -T -C "$PROXY_CONTEXT" > proxy.before
install -D -m 0644 deploy/vpn/exit/sshd_config.d/60-ssh-gate-vpn.conf \
    /etc/ssh/sshd_config.d/60-ssh-gate-vpn.conf
sshd -t
sshd -T -C "$PROXY_CONTEXT" > proxy.after
diff -u proxy.before proxy.after
sshd -T -C "$VPN_CONTEXT"
```

For `ssh-gate-vpn`, expect `permittunnel point-to-point`, `maxsessions 0`, `allowtcpforwarding no`, `allowstreamlocalforwarding no`, `authenticationmethods publickey`, the dedicated key path, `authorizedkeyscommand none`, and `trustedusercakeys none`. If a prior `Match` changes these results, stop before reload. When the checks pass, reload `ssh.service` on Debian.

On the isolated test server, prove that the VPN key can request `ssh -N -T -w 70:70`, but not a different remote number, a shell or command, or TCP forwarding. A rejection for a different remote number must reach the server; use the same valid **local** device with `-w 70:71`. Prove that the proxy key cannot request a tunnel but can still carry separate SOCKS5 and HTTP CONNECT requests. Use a verified server host key for every check. A live `ssh` process alone does not prove the tunnel opened or carried packets.

## Rollback

Stop the VPN transport before removing the drop-in. Run `sshd -t` and recheck the proxy settings before reloading `ssh.service`. Remove the dedicated account and public key only if no remaining service uses them.
