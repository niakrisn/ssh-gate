# ssh-gate 1.0 acceptance procedure

This is a checklist for the candidate. Keep results, hashes, limitations
and the release decision in a separate record. Do not put credentials,
profiles, database files or raw IPsec logs in the record or the package.

## Identify the build

From the source root with Go 1.27.5, the pinned veepin sources and the
build prerequisites, run the following checks. Use Docker for packaging
and a host with `dpkg-deb` for inspection.

```sh
make verify
OUT=$(mktemp -d)
OUTPUT_ROOT="$OUT" VERSION=1.0.1 REVISIONS=1~deb13u1 bash packaging/build-debs.sh
bash scripts/v1/check-package.sh "$OUT"/dist/*.deb
sha256sum "$OUT"/dist/*.deb
dpkg-deb -x "$OUT"/dist/*.deb "$OUT/root"
sha256sum "$OUT/root/usr/bin/ssh-gate" "$OUT/root/usr/lib/systemd/system/ssh-gate.service"
```

Require one Debian 13 amd64 package, one unit, one conffile, no issued
keys and no legacy service. Inspect `/usr/share/doc/ssh-gate` in the
extracted tree for `example.yaml`, `compose.yaml` and both guides (possibly
compressed). Verify static Linux amd64 and arm64 builds and run the local
proxy container. Keep the 0.8 package and root build for comparison.
Recheck the hashes after any rebuild. Do not attribute results from an
earlier package to a new one.

## Isolated Debian 13 tests

Use a fresh disposable amd64 VM for **each** mode. Give it only loopback,
systemd, TUN support, the test tools and a read-only mount at `/mnt/payload`.
Include `new.deb`, offline dependencies, strongSwan, the test scripts from
`scripts/v1`, and `SHA256SUMS` covering each payload file except itself.
For `devices`, put the 0.8 reference package at
`/mnt/payload/reference/old.deb` and include `reference/old.deb` in
`SHA256SUMS`. Keep it out of the top level. The guest installs every
top-level `./*.deb` except `new.deb` as a dependency.

Prepare the Linux kernel tests in the patched Go workspace with
`go test -c -tags rule_netns -o "$OUT/netns.test" ./internal/network/linux`.
Include that executable and the matching list of test names as `tests`.
Use test identities and a separate test CA for the 0.8 controls.

Run `SSH_GATE_DISPOSABLE_VM=1 bash /mnt/payload/guest.sh install` as root in
the guest. Substitute each subsequent mode in its own new VM. Require exit
zero, the expected marker and evidence for each check. Missing checks,
unexpected errors and skipped required cases fail the run.

| Mode | Marker | Evidence |
|---|---|---|
| install | `INSTALL_OK` | Refusal without explicit confirmation, installed hashes, clean package audit, reinstall, local SOCKS5, service permissions, optional VPN failure with proxies still working |
| netns | `NETNS_OK` | Complete list of kernel tests, isolated namespaces, resource conflicts and nftables rollback |
| traffic | `TRAFFIC_OK` | Direct and SSH, real IKEv2, IPv4 TCP, DNS, HTTPS, rekey, reconnect and no DNS fallback on SSH failure. Require `TRAFFIC_MTU_OK` for traffic without outer UDP fragments on a 1500-byte path |
| recovery | `RECOVERY_OK` | Resource repair, new TUN generation, uninterrupted HTTP CONNECT, same PID, isolated optional failure. Require `RECOVERY_MTU_OK` for MTU repair with the same IKE session |
| devices | `DEVICES_OK` | Two devices, administrator checks, rejection of the old CA, reissue, revocation, lost CLI output (SIGPIPE), address reuse, database failure and restart. Require `DEVICES_IKE_LOG_OK` for matching handshake records with only the expected fields, failure code or session ID |
| recovery-critical | `RECOVERY_CRITICAL_OK` | Mandatory group failure, five starts and refusal of the sixth within 60 seconds on a fresh unit |

Keep all five main markers and the additional critical recovery result.
The `devices` scenario closes the CLI output pipe and retries the operation
by ID. Check a disconnected control socket separately with
`TestApplyDisconnect` in `internal/control/server_test.go`.
Rehearse the manual return in INSTALL.md on a separate snapshot, including
refusal for unknown or blocked devices and actual traffic after an allowed
return. Verify refusal of an in-place upgrade from 0.8.

## Compare matched workloads

Use clean Debian 13 amd64 guests with 2 vCPUs, 1536 MiB RAM and no added
network delay. Match the kernel, topology, listener settings, SSH server
group, transport count, routes and target service. Record these settings
beside the test logs. Use SOCKS5 IPv4 via Direct (`direct`), SOCKS5 IPv4
via SSH (`ssh`) and strongSwan 6.0.1 over IKEv2 via Direct (`vpn`).

For each path, warm up once with 10 transfers. Run three equal series
of 100 sequential HTTP requests, each on a fresh connection. Check HTTP
200 and all 262144 response body bytes. Start a monotonic timer immediately
before the client's TCP `socket.create_connection` call. Stop the timer
before sending the HTTP request, at the following points.

* `direct` and `ssh` finish when the client receives a successful SOCKS5
  CONNECT reply.
* `vpn` finishes when `connect()` succeeds, before the first write. This
  measures only the client connection to the transparent proxy. The
  connection from the proxy to the target may still be pending.

For each series sort the opening times and use ranks 50 and 95, in
microseconds. Discard legacy time-to-first-byte records and repeat the
measurements on both builds. Renaming fields cannot convert those timings.
Divide successful body bits by elapsed series time in seconds and by 1000 for
kbit/s. Sample `VmRSS` after every transfer and keep the largest sample.

Use separate result directories. Each contains one UTF-8 JSON object
per file, named `direct-1.json` through `direct-3.json` and likewise for
`ssh` and `vpn`. Additional series must be consecutive and complete for
both builds and all paths. Use exactly these fields.

| Fields | Meaning |
|---|---|
| `version`, `sha256` | Full Debian version and 64 lowercase hex characters from the tested DEB. Match against the recorded artifacts separately. |
| `profile`, `run`, `client` | Filename path name, one-based integer series number and client description |
| `cpu`, `ram_mib`, `delay_ms` | Integer vCPU count, RAM limit and added delay |
| `warmup`, `requests`, `bytes_per_request` | Integer counts per path and series, and body size |
| `result`, `errors` | Require `PASS` and integer zero |
| `rss_kib`, `open_p50_us`, `open_p95_us`, `throughput_kbps` | Positive integer measurements in the units above |

With Bash and Python 3 installed on the analysis host, run the following
from the source root. Point `RUN08` and `RUN10` at the two directories.

```sh
bash scripts/v1/test-compare.sh
bash scripts/v1/compare.sh "$RUN08" "$RUN10"
```

Missing measurements, `SKIP`, mixed workloads and request errors are
failures. Never substitute zero for missing data. Compare the maximum
sampled RSS and the medians of the per-series percentiles and throughput.
The change is relative to 0.8. Inspect the individual series too.
For 0.8, Direct and SSH measure only the proxy process and VPN measures
only the VPN process. Every 1.0 measurement covers the entire daemon.
These differences do not measure total host memory savings. Count
logical connections separately from retries and service probes. Include
Direct traffic in the 1.0 history. Investigate reproducible regressions
before accepting the candidate.

## Device checks and decision

Validate the Apple profile structure and test PKCS#12 import separately
from real device use. On a test Apple device install a newly issued
profile, connect over IKEv2 and verify IPv4 traffic and VPN DNS. With
the INSTALL.md example, `stats.vpn.example.org` should resolve locally
to `10.77.0.1`. Test `https://stats.vpn.example.org/api/admin/peers`
with an authorized client certificate and verify denial for an ordinary
user and for a revoked device. Record the device and OS version. Without
a device, record this scenario as **untested** even if file checks pass.

Reconcile the A1 through E7 results and obtain an independent final
review. Record the exact candidate hashes, each outstanding failure,
any excluded or untested scenarios, and the decision. An unexplained
failure or incomplete required check prevents unconditional acceptance.
The procedure does not publish an image or switch a production service.
