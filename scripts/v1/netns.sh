#!/bin/bash
[[ ${SSH_GATE_GUEST_SCENARIO:-} == netns && $0 -ef /mnt/payload/guest.sh ]] ||
    { echo "netns.sh requires guest.sh" >&2; exit 2; }

step=TEST_LIST
work=$(mktemp -d)
install -m 755 netns.test "$work/check-netns"
"$work/check-netns" -test.list '^Test(PolicyRule|VPNNetwork|VPNStartup|WatchNetns)' |
    sort >"$work/available"
sort tests >"$work/expected"
cmp "$work/expected" "$work/available"
for required in TestVPNNetworkExistingTUN TestVPNNetworkRejectsOccupiedInterfaceIndex \
                TestVPNNetworkRepairsMTU TestWatchNetns \
                TestVPNNetworkRenameDoesNotConfigureReplacement TestVPNNetworkRejectsRouteRuleConflict \
                TestPolicyRuleRejectsPriorityCollision TestVPNNetworkNftKernelTransactionRollback; do
    grep -Fxq "$required" "$work/available"
done
echo "${step}_OK"

base=$(readlink /proc/self/ns/net)
number=0
while IFS= read -r name; do
    [[ $name =~ ^Test[A-Za-z0-9_]+$ ]]
    number=$((number+1))
    step=KERNEL_$number
    unshare --net bash -eu -s -- "$base" "$work/check-netns" "$name" >"$work/log" 2>&1 <<'RUN'
        ns=$(readlink /proc/self/ns/net)
        [[ $ns != "$1" ]]
        ip link set lo up
        exec "$2" -rule-netns="$ns" -test.v -test.timeout=50s -test.run="^$3$"
RUN
    grep -Fq -- "--- PASS: $name (" "$work/log"
    grep -qx PASS "$work/log"
    if grep -Eq 'FAIL|SKIP' "$work/log"; then
        false
    fi
    echo "KERNEL_OK $number"
done <"$work/available"
[[ $number -gt 0 ]]
echo NETNS_OK
