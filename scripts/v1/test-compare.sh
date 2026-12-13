#!/usr/bin/env bash
# Only synthetic records in a temporary directory.
set -euo pipefail
python3 -I - "$(dirname "$0")/compare.sh" <<'PY'
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def check(error=None, runs=3):
    p = subprocess.run(["bash", sys.argv[1], *dirs], text=True, capture_output=True)
    if error is None:
        assert p.returncode == 0, p.stderr
        assert f"runs={runs} " in p.stdout
        for profile in profiles:
            assert f"{profile} rss_kib {1000 + runs} {1000 + runs} +0.0%" in p.stdout
            assert f"{profile} open_p50_us " in p.stdout
            assert f"{profile} open_p95_us " in p.stdout
            lines = [line.split()[2:] for line in p.stdout.splitlines()
                     if line.startswith(f"{profile} throughput_kbps ")]
            (x, y, change), = lines
            assert (float(x), float(y), change) == (200, 300, "+50.0%")
    else:
        assert p.returncode != 0 and not p.stdout and error in p.stderr, (error, p)


profiles = ("direct", "ssh", "vpn")
with tempfile.TemporaryDirectory() as tmp:
    dirs = [Path(tmp) / v for v in ("0.8.0-13~deb13u1", "1.0.0~rc1-1~deb13u1")]
    for i, folder in enumerate(dirs):
        folder.mkdir()
        for profile in profiles:
            for run in (1, 2, 3, 4):
                row = dict(version=folder.name, sha256="ab"[i] * 64, profile=profile,
                           client="IKEv2" if profile == "vpn" else "SOCKS5", run=run,
                           warmup=10, requests=100, errors=0, rss_kib=1000 + run,
                           open_p50_us=10, open_p95_us=12,
                           throughput_kbps=999 if run == 1 else 200 + 100 * i,
                           bytes_per_request=262144, cpu=2, ram_mib=1536,
                           delay_ms=0, result="PASS")
                path = folder / f"{profile}-{run}.json"
                path.write_text(json.dumps(row))
    check(runs=4)
    for folder in dirs:
        for profile in profiles:
            (folder / f"{profile}-4.json").unlink()
    check()
    for key, value in (("ram_mib", 512), ("client", "other"), ("version", "1.0."),
                       ("sha256", "a" * 64)):
        saved = {p: p.read_text() for p in dirs[1].glob("*.json")}
        for p, data in saved.items():
            p.write_text(json.dumps({**json.loads(data), key: value}))
        check(key)
        for p, data in saved.items():
            p.write_text(data)
    path = dirs[1] / "vpn-3.json"
    row = json.loads(path.read_text())
    # A legacy time-to-first-byte record must not count as an opening time.
    legacy = row.copy()
    legacy["p50_us"] = legacy.pop("open_p50_us")
    legacy["p95_us"] = legacy.pop("open_p95_us")
    path.write_text(json.dumps(legacy))
    check("open_p50_us")
    path.unlink()
    check("vpn-3")
    for key, value in (("result", "SKIP"), ("errors", 1), ("open_p50_us", 13),
                       ("rss_kib", 0), ("throughput_kbps", "300"), ("errors", False),
                       ("open_p95_ms", 12), ("version", dirs[0].name), ("sha256", "d" * 64),
                       ("sha256", "bogus"), ("profile", "ssh"), ("run", 2),
                       ("cpu", 3), ("ram_mib", 512), ("delay_ms", 1), ("warmup", 0),
                       ("client", "other"), ("requests", 99), ("bytes_per_request", 42)):
        path.write_text(json.dumps({**row, key: value}))
        check(key)
    del row["open_p95_us"]
    path.write_text(json.dumps(row))
    check("open_p95_us")
    path.write_text('{"run": 1, "run": 2}')
    check("duplicate")
    path.write_text("{")
    check("vpn-3.json")
    path.unlink()
    (dirs[0] / path.name).unlink()
    check("vpn-3")
    print("compare: synthetic data OK")
PY
