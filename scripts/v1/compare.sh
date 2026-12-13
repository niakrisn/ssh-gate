#!/usr/bin/env bash
# Compare complete matched runs. See deploy/v1/ACCEPTANCE.md for the schema.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "usage: $0 RUN08 RUN10" >&2
    exit 2
fi

python3 -I - "$@" <<'PY'
import json
import re
import sys
from pathlib import Path
from statistics import median

profiles = ("direct", "ssh", "vpn")
settings = ("warmup", "requests", "bytes_per_request", "cpu", "ram_mib", "delay_ms")
metrics = ("rss_kib", "open_p50_us", "open_p95_us", "throughput_kbps")
fields = {*settings, *metrics, "version", "sha256", "client", "profile", "run", "result", "errors"}


def unique(pairs):
    row = {}
    for key, value in pairs:
        if key in row:
            raise ValueError(f"duplicate {key}")
        row[key] = value
    return row


def read(path, profile, run, prefix):
    try:
        row = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    except (OSError, ValueError) as exc:
        sys.exit(f"{path}: {exc}")

    def require(ok, field):
        if not ok:
            sys.exit(f"{path}: invalid {field}")

    require(isinstance(row, dict), "record")
    require(row.keys() == fields, f"fields {sorted(fields ^ row.keys())}")
    for key in ("run", *settings, *metrics, "errors"):
        value = row[key]
        minimum = 0 if key in ("delay_ms", "errors") else 1
        require(type(value) is int and value >= minimum, key)
    require(row["result"] == "PASS", "result")
    require(row["errors"] == 0, "errors")
    require(row["open_p50_us"] <= row["open_p95_us"], "open_p50_us / open_p95_us")
    require(row["profile"] == profile, "profile")
    require(row["run"] == run, "run")
    for key in ("version", "sha256", "client"):
        value = row[key]
        require(isinstance(value, str) and value.strip() and value.isprintable(), key)
    require(re.fullmatch(prefix + r"(?:[+~-][0-9A-Za-z]+(?:[.+~-][0-9A-Za-z]+)*)?",
                         row["version"]), "version")
    require(re.fullmatch("[0-9a-f]{64}", row["sha256"]), "sha256")
    return row


def match(path, row, reference, keys):
    for key in keys:
        if row[key] != reference[key]:
            sys.exit(f"{path}: mismatched {key}")


def load(folder, prefix):
    rows = {}
    for profile in profiles:
        for run in range(1, count + 1):
            path = folder / f"{profile}-{run}.json"
            row = read(path, profile, run, prefix)
            rows[profile, run] = row
            match(path, row, rows["direct", 1], ("version", "sha256", *settings))
            match(path, row, rows[profile, 1], ("client",))
    return rows


dirs = [Path(arg) for arg in sys.argv[1:]]
counts = [len(list(folder.glob("*.json"))) for folder in dirs]
count = max(3, max(counts) // len(profiles))
old = load(dirs[0], r"0\.8\.0-13")
new = load(dirs[1], r"1\.0\.[0-9]+")
if counts != [count * len(profiles)] * 2:
    sys.exit("unexpected JSON files")
a, b = old["direct", 1], new["direct", 1]
if a["sha256"] == b["sha256"]:
    sys.exit("same sha256 for different versions")
match(dirs[1], b, a, settings)
for profile in profiles:
    match(dirs[1] / f"{profile}-1.json", new[profile, 1], old[profile, 1], ("client",))

for row in (a, b):
    print(row["version"], row["sha256"])
print(f"runs={count}", *(f"{key}={a[key]}" for key in settings))
print("profile metric 0.8 1.0 change")
for profile in profiles:
    print(f"{profile} client={old[profile, 1]['client']} errors=0")
    for key in metrics:
        aggregate = max if key == "rss_kib" else median
        x, y = (aggregate(rows[profile, i][key] for i in range(1, count + 1))
                for rows in (old, new))
        print(profile, key, x, y, f"{(y / x - 1):+.1%}")
PY
