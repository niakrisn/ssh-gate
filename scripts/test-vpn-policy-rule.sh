#!/usr/bin/env bash
# Build outside the container; no source tree or host network in the test namespace.
set -euo pipefail
cd "$(dirname "$0")/.."
image=sg-nettest:trixie
arch=$(docker image inspect -f '{{.Architecture}}' "$image")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOVCS='*:off' GOWORK="$PWD/build/veepin.work" \
  go test -buildvcs=false -tags=rule_netns -c -o "$tmp/rules.test" .
run=(docker run --rm --pull=never --network=none --cap-drop=ALL -v "$tmp/rules.test:/rules.test:ro")
# Fail rather than skip if the integration binary is accidentally run without the harness.
if output=$("${run[@]}" "$image" /rules.test -test.run '^TestPolicyRuleRejectsPriorityCollision$' 2>&1); then
  printf '%s\n' 'unguarded test run unexpectedly succeeded' >&2; exit 1
fi
[[ $output == *'requires the isolated namespace harness'* ]] || { printf '%s\n' "$output" >&2; exit 1; }
printf '%s\n' 'namespace guard: refused unarmed run'
# Each test gets a fresh namespace; no broad rule flush, even after a failed test.
tests=(FailedReadbackCleanup RejectsPriorityCollision RejectsMarkOverlap RejectsDuplicate CreateRace IncompleteDump FamilyAndFullDump InvertedGoto)
if (( $# > 0 )); then
  for name in "$@"; do
    [[ " ${tests[*]} " == *" $name "* ]] || { printf 'unknown test: %s\n' "$name" >&2; exit 2; }
  done
  tests=("$@")
fi
status=0
for test in "${tests[@]}"; do
  printf 'namespace case: %s\n' "$test"
  opts=(--cap-add=NET_ADMIN)
  case $test in
    RejectsNoCapability) opts=() ;;
    # Only this container needs unshare and permission to map parent UID 0.
    RejectsParentNetnsAdoption) opts+=(--security-opt seccomp=unconfined --cap-add=SETFCAP) ;;
  esac
  output=$("${run[@]}" ${opts[@]+"${opts[@]}"} "$image" python3 -c '
import ctypes, os, subprocess, sys
name = "TestPolicyRule" + sys.argv[1]
args = ["/rules.test", "-rule-netns=" + os.readlink("/proc/self/ns/net"),
        "-test.v", "-test.timeout=65s", "-test.run=^" + name + "$"]
if name.endswith(("UnprivilegedAdoption", "ParentNetnsAdoption")):
    subprocess.run("ip -4 rule add pref 456 fwmark 0xa5 table 101".split(), check=True)
if name.endswith("ParentNetnsAdoption"):
    os.environ["RULE_PARENT_USERNS"] = os.readlink("/proc/self/ns/user")
    os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--", *args])
if name.endswith("UnprivilegedAdoption"):
    libc = ctypes.CDLL(None)
    assert libc.prctl(38, 1, 0, 0, 0) == 0  # PR_SET_NO_NEW_PRIVS
    assert libc.capset((ctypes.c_uint32*2)(0x20080522, 0), (ctypes.c_uint32*6)()) == 0
os.execv(args[0], args)' "$test" 2>&1) || status=1
  printf '%s\n' "$output"
  [[ $output == *"--- PASS: TestPolicyRule$test ("* && $output != *'--- SKIP:'* ]] || status=1
done
exit "$status"
