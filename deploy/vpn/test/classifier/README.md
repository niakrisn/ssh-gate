# T5 classifier bench: transparent TCP routing verified without a VPN

One self-contained bench that runs the plan's T5 matrix against the real
`ssh-gate` binary: TPROXY interception into the Go listener, the classifier
(SNI / DNS observation / default), routing through a real SSH `direct-tcpip`
tunnel and to direct control targets, the DNS relay over SSH, and the
negative paths. It runs inside one throwaway libvirt VM whose only visible
devices are a serial console and a disk: `--network none`. Every network is
a private network namespace inside that VM. Nothing here opens a public
listener, forwards to the Internet, or touches any existing VM, container
or host setting.

## What this proves (all 29 checks, one run, `pass=29 fail=0`)

| id | proves |
|---|---|
| A1 | HTTP proxy entry reaches a tunnel-routed target; access log `result:"ok"` |
| A2 | SOCKS5 entry reaches the same target through the tunnel |
| A3 | transparent TLS (TPROXY, mark, fwmark rule) reaches the tunnel target with verified certs |
| B1 | SNI matched a `direct:` rule; the name never reached the far resolver (client dialed an IP literal, so the gate needed no resolution) |
| B2 | `ip:203.0.113.11/32` rule routes by destination |
| B3 | proxy-path direct name resolved on the host resolver only |
| B4 | plain HTTP (no SNI) with a DNS observation follows the tunnel default |
| C1 | DNS observation (hint) of a `direct:` name routes direct, exit-side `PermitOpen` allows it |
| C2 | hint without a rule still goes to the tunnel |
| C3 | two names observed for one address: `dns_reason:"ambiguous"`, hint dropped, tunnel fallback, direct target never sees the flow |
| C4 | observation past its TTL: `dns_reason:"missing"`, tunnel fallback |
| D1 | ECH hello: `sni_reason:"ech"`, the inner name is not used |
| G1 | CNAME chain with glue over UDP through the relay |
| G2 | HTTPS (type 65) record through the relay (RFC 9460 wire form) |
| G3 | AAAA through the relay |
| G4 | NXDOMAIN propagates with rcode 3 |
| G5 | oversized UDP answer: TC set, client retries over TCP through the tunnel |
| E1 | `denied_destinations` refuses before any dial |
| E2 | source outside `allowed_clients` is refused, no access line |
| E3 | dialing the gateway's own address is refused |
| E4 | a client in another subnet gets no tunnel and no access record |
| F2 | `max_client_tunnels` quota: the second concurrent tunnel is refused (`SSH client tunnel limit reached`) |
| F2c | after the holder finishes, a new flow uses the freed slot |
| F3 | `PermitOpen` refusal at the exit surfaces as `result:"dial_error"`, client fails |
| F1a | killing the exit sshd (master and its whole child tree) breaks tunnel flows (`dial_error`) |
| F1b | with no tunnel, the relay answers SERVFAIL (rcode 2), not a hang |
| F1c | direct targets keep working while the tunnel is dead |
| F1d | after sshd returns, the tunnel re-admits and traffic flows again |
| G6 | no UDP/53 with another destination ever left the gateway namespace (counter stayed 0) |

## What this does NOT prove

- **No IKEv2, no `/dev/net/tun`, no real VPN.** The plan's own boundary:
  the client-side packet path and the VPN stack belong to the external
  implementation. This bench replaces "packets arrive from the tunnel" with
  netns + TPROXY and says so. `[PARTIAL-COVERAGE]` for anything iPhone- or
  VPN-client-shaped: no iPhone is or should be simulated here.
- **No veepin.** A separate source reading (veepin v0.9.9 + this repo's
  wiring) decided the DNS-hint feature: the inbound source check exists,
  but the internal address is reusable immediately and `ForgetClient` is
  never called, so DNS hints are not accepted as a security property on a
  real multi-client VPN. The hint checks above (C1-C4) prove the classifier
  logic, not a per-client address guarantee.
- **ECH is transport-only.** `D1` sends a synthetic ClientHello with an ECH
  extension and proves the gate does not use an unusable name; it does not
  test ECH semantics.
- **SSH-side refusal wording.** OpenSSH 10.0 logs neither the refused
  destination nor "administratively prohibited" for `PermitOpen` denials at
  DEBUG3; C3/F3 therefore prove refusal from the gate side (`dial_error` +
  the target never recording the flow).

## Observed gate behaviors worth knowing (documented, not fixed here)

- **`relay_error` on a fully delivered direct-TLS flow.** When a TLS target
  closes its connection completely (record + close_notify + FIN) before the
  client's FIN arrives, the relay's final `CloseWrite` lands on a closed
  socket and the access line gets `result:"relay_error"` although
  `bytes_down` is complete. Through the SSH exit this never happens
  (`CloseWrite` goes into the channel). B1 accepts both labels and says why.
- **The relay answers exactly-one-question queries.** A dual-question
  (A+AAAA in one packet, glibc >= 2.36 default) query is REFUSED by design
  (`dnsRelayCheckQuery`); with `options single-request` in resolv.conf the
  same relay answers. In this guest, glibc returned `EAI_AGAIN` even so,
  and the captured wire (AF_PACKET on the client link) showed its queries
  never left - a lab client-resolver limitation, not a relay bug. B4/F2
  therefore create the DNS observation with a real single-question query
  through the relay and connect by the returned IP with the original Host
  header; the classification under test is untouched.

## Layout and isolation

Six namespaces inside the VM: `t5-cli` (10.99.10.2, the VPN-client stand-in),
`t5-cli2` (10.99.11.2, must-not-be-served client), `t5-gw` (gate + DNS relay
+ TPROXY + both resolvers), `t5-exit` (two sshd instances: the main exit and
the quota exit), `t5-dir` (direct control targets 203.0.113.0/24), `t5-far`
(tunnel-side targets 198.51.100.0/24 and the far resolver). Interception is
`mangle` MARK + `TPROXY --on-ip 0.0.0.0 --on-port 15001` plus one fwmark
rule and one local table - exactly the shape the gateway README prescribes.
`ip_forward` is off in the gateway namespace; the only way a tunnel-bound
flow reaches its target is the SSH `direct-tcpip` channel.

On the libvirt host the bench owns only: the transient domain
`sshgate-classifier-t5-$TAG`, its directory `/var/tmp/sshgate-classifier-t5-$TAG`,
and its source directory `/var/tmp/sshgate-classifier-t5-src`. The base image
and kernel under `BASE=`/`KDIR=` are read through a qcow2 overlay - the base
is never written. The serial log is root-only.

## Running

```sh
# on the libvirt lab host, from this directory copied to /var/tmp/sshgate-classifier-t5-src
BIN=/var/tmp/sshgate-classifier-t5-src/ssh-gate TAG=t5-<rev> ./run.sh boot
./run.sh wait 600          # blocks until the T5_DONE marker
./run.sh log | grep T5RESULT
./run.sh collect /some/dir # serial copy for the journal
./run.sh destroy           # removes only the names above
```

`boot` needs `BIN` (linux/amd64) and `sudo -n`. Expected serial markers:
`T5FACTS netns_ok`, `T5_SERVICES up`, per-check `T5RESULT|<id>|ok|...`,
then `T5SUMMARY pass=29 fail=0`, `T5_DONE`.

## Run provenance (the recorded green run)

- binary `sha256 f1d74ea5aca17a9495f443b901c5ea17766e90347a74c6f133733c61c7b3e857`,
  built from the working tree at rev 465999c plus the uncommitted T4 files
- guest: kernel 6.12.118+deb13-amd64, OpenSSH_10.0p2 Debian-7+deb13u4,
  Python 3.13.5, iptables v1.8.11 (nf_tables)
- serial and matrix: kept in the private journal directory
  (`.qwen/tmp/classifier-t5/`), not in git; `run.sh destroy` after collection

The bench writes no secrets to the serial: keys are generated in-guest, the
pinned host key is a hash, and the serial carries no key material.
