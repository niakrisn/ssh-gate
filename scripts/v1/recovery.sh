#!/bin/bash
[[ ${SSH_GATE_GUEST_SCENARIO:-} =~ ^recovery(-critical)?$ &&
   ${BASH_SOURCE[0]} != "$0" && $0 -ef /mnt/payload/guest.sh ]] || exit 2
# shellcheck disable=SC1091
source ./e6.sh

work=$(mktemp -d)
unit=ssh-gate.service
if [[ $SSH_GATE_GUEST_SCENARIO == recovery-critical ]]; then
    e6_setup true
    step=RECOVERY_FRESH_UNIT
    systemctl stop "$unit"
    # Keep the package settings, but count starts separately from dpkg and setup.
    unit=e6-critical.service
    install -m644 /usr/lib/systemd/system/ssh-gate.service "/run/systemd/system/$unit"
    install -Dm644 /usr/share/ssh-gate/vpn.conf "/run/systemd/system/$unit.d/vpn.conf"
    systemctl daemon-reload
    # An operator-owned exact rule lets the first generation shut down cleanly
    # on conflict. Later starts must refuse the conflict without changing it.
    ip -4 rule add pref 100 fwmark 0x1 lookup 100
    systemctl start "$unit"
    echo "${step}_OK"
else
    systemctl start systemd-networkd.service
    e6_setup false
fi

foreign_state() {
    ip -4 -o addr show dev lo to 192.0.4.77/32
    ip -4 route show table 101
    ip -4 -N rule show pref 456
    nft -a list table inet e6_operator
}

vpn_state() {
    printf 'mtu %s\n' "$(< /sys/class/net/veepvpn/mtu)"
    ip -4 -o addr show dev veepvpn | awk '{print $4}'
    ip -4 route show table 100
    ip -4 -N rule show pref 100
    nft -s list table inet ssh_gate_vpn
}

wait_group() {
    python3 -I - "$1" "$2" <<'PY'
import json
import subprocess
import sys
import time

epoch, phase = int(sys.argv[1]), sys.argv[2]
deadline = time.monotonic() + 25
while time.monotonic() < deadline:
    status = json.loads(subprocess.check_output(["/usr/bin/ssh-gate", "status"], timeout=5))
    groups = {g["name"]: g for g in status["groups"]}
    vpn = groups["employees"]
    if vpn["epoch"] == epoch and vpn["phase"] == phase:
        assert status["ready"] and groups["browser"]["ready"]
        assert vpn["ready"] == (phase == "ready")
        if phase == "failed":
            assert "VPN rule conflict" in vpn["reason"]
        break
    time.sleep(.1)
else:
    raise SystemExit("VPN state timeout")
PY
}

check_service() {
    systemctl is-active --quiet "$unit"
    [[ $(systemctl show -p MainPID --value "$unit") == "$service_pid" ]]
    [[ $(systemctl show -p NRestarts --value "$unit") == 0 ]]
    foreign_state | cmp -s "$work/foreign" -
    connect_check
}

check_session() {
    /usr/bin/ssh-gate sessions list | python3 -I -c '
import json, sys
sessions = json.load(sys.stdin)
if sys.argv[1] == "empty":
    assert sessions in (None, [])
else:
    session, = sessions
    assert session.startswith("ike/" + sys.argv[1] + "/")
    print(session)
' "$1"
}

check_repair() {
    local deadline=$((SECONDS + 25))
    until vpn_state 2>/dev/null | cmp -s "$work/profile" -; do
        (( SECONDS < deadline )) || return 1
        sleep .1
    done
    wait_group 1 ready
    [[ $(< /sys/class/net/veepvpn/ifindex) == "$tun_index" ]]
    [[ $(check_session 1) == "$first_session" ]]
    vpn_data client
    check_service
    echo "${step}_OK"
}

step=RECOVERY_BASELINE
ip -4 addr add 192.0.4.77/32 dev lo
ip -4 route add blackhole 192.0.4.0/24 table 101
ip -4 rule add pref 456 fwmark 0xa4 lookup 101
nft add table inet e6_operator
nft add chain inet e6_operator keep
nft add rule inet e6_operator keep ip daddr 192.0.4.77 accept
foreign_state >"$work/foreign"
wait_group 1 ready
service_pid=$(systemctl show -p MainPID --value "$unit")
[[ $service_pid -gt 0 && /proc/$service_pid/exe -ef /usr/bin/ssh-gate ]]
vpn_state >"$work/profile"
grep -Fxq 'mtu 1360' "$work/profile"
grep -Fxq '10.77.0.1/24' "$work/profile"
grep -Fq 'local default dev lo' "$work/profile"
grep -Eq '^100:.*fwmark 0x1.*lookup 100$' "$work/profile"
grep -Eq 'tproxy ip to .*:15001' "$work/profile"
connect_open
step=RECOVERY_VPN
vpn_up client
vpn_data client
first_session=$(check_session 1)
check_service
echo "${step}_OK"

if [[ $SSH_GATE_GUEST_SCENARIO == recovery ]]; then
    tun_index=$(< /sys/class/net/veepvpn/ifindex)
    step=RECOVERY_MTU
    ip link set dev veepvpn mtu 1500
    check_repair
    step=RECOVERY_ADDRESS
    ip -4 addr del 10.77.0.1/24 dev veepvpn
    check_repair
    step=RECOVERY_ROUTE
    ip -4 route del local default dev lo table 100
    check_repair
    step=RECOVERY_RULE
    ip -4 rule del pref 100 fwmark 0x1 lookup 100
    check_repair
    step=RECOVERY_FIREWALL
    nft delete table inet ssh_gate_vpn
    check_repair
    step=RECOVERY_NETWORKD
    before=$(systemctl show -p InvocationID --value systemd-networkd.service)
    systemctl restart systemd-networkd.service
    systemctl is-active --quiet systemd-networkd.service
    [[ -n $before && $(systemctl show -p InvocationID --value systemd-networkd.service) != "$before" ]]
    check_repair

    step=RECOVERY_TUN
    ip link del dev veepvpn
    wait_group 2 ready
    [[ $(< /sys/class/net/veepvpn/ifindex) != "$tun_index" ]]
    vpn_state | cmp -s "$work/profile" -
    check_session empty
    check_service
    echo "${step}_OK"
    step=RECOVERY_RECONNECT
    vpn_down client
    vpn_up client
    vpn_data client
    check_session 2 >/dev/null
    check_service
    echo "${step}_OK"
fi

step=RECOVERY_CONFLICT
ip -4 rule add pref 100 fwmark 0x2 lookup 101
ip -4 -N rule show pref 100 >"$work/conflict"
grep -Eq '^100:.*fwmark 0x2.*lookup 101$' "$work/conflict"
if [[ $SSH_GATE_GUEST_SCENARIO == recovery ]]; then
    step=RECOVERY_OPTIONAL
    wait_group 2 failed
    check_session empty
    check_service
    journalctl --sync
    journalctl -b -u "$unit" --no-pager -o cat | grep -F 'VPN rule conflict' >/dev/null
    echo "${step}_OK"
else
    step=RECOVERY_START_LIMIT
    deadline=$((SECONDS + 60))
    # The service result can describe the previous process exit. Wait for
    # PID 1 to refuse the next start, then check the full sequence below.
    until systemctl is-failed --quiet "$unit" &&
        journalctl -b -u "$unit" _PID=1 --no-pager -q -n1 \
            --grep='Start request repeated too quickly' >/dev/null; do
        (( SECONDS < deadline )) || break
        sleep .2
    done
    journalctl --sync
    step=RECOVERY_JOURNAL
    python3 -I - "$unit" "$service_pid" <<'PY'
import json
import subprocess
import sys

unit, first_pid = sys.argv[1:]
state = subprocess.check_output(["systemctl", "show", unit, "-p",
    "Result,ActiveState,NRestarts,MainPID,RestartUSec,ExecMainStatus"], text=True)
props = dict(line.split("=", 1) for line in state.splitlines())
raw = subprocess.check_output(["journalctl", "-b", "-u", unit, "--no-pager", "-o", "json"])
starts, exits, denied, stops = [], [], [], []
failed, conflicts = set(), set()
attempts = 0
for line in raw.splitlines():
    event = json.loads(line)
    pid, msg = event.get("_PID"), event.get("MESSAGE", "")
    stamp = int(event["__MONOTONIC_TIMESTAMP"])
    if pid == "1" and event.get("UNIT") == unit:
        if event.get("MESSAGE_ID") == "7d4958e842da4a758f6c1cdc7b36dcc5":  # UNIT_STARTING
            starts.append(stamp)
        if "Main process exited, code=exited, status=1/" in msg:
            exits.append(stamp)
        if "Start request repeated too quickly" in msg:
            denied.append(stamp)
    elif event.get("_SYSTEMD_UNIT") == unit and msg.startswith("{"):
        record = json.loads(msg)
        reason = record.get("reason", "")
        if record.get("group") == "employees":
            if record.get("msg") == "ingress start failed" and "VPN rule conflict" in reason:
                attempts += 1
            if (record.get("phase") == "failed" and record.get("epoch") == 4
                    and "restart limit reached" in reason):
                failed.add(pid)
        if record.get("msg") == "daemon stopped":
            stops.append(pid)
            if "employees: restart limit reached: VPN rule conflict" in reason:
                conflicts.add(pid)

try:
    assert props["ActiveState"] == "failed" and props["MainPID"] == "0"
    assert props["RestartUSec"] == "3s" and props["ExecMainStatus"] == "1"
    assert len(starts) == 5
    assert len(exits) == len(stops) == len(set(stops)) == 5
    assert stops[0] == first_pid and set(stops) == failed == conflicts
    assert len(denied) == 1
    assert 0 < denied[0] - starts[0] < 60_000_000
    for start, end, following in zip(starts, exits, starts[1:] + denied):
        assert start < end < following
except AssertionError:
    for field in ("ActiveState", "Result"):
        print("RECOVERY_" + field.upper() + "_" + props[field].upper().replace("-", "_") + "_FAIL")
    print("RECOVERY_RESTARTS_FAIL", int(props["NRestarts"]))
    print("RECOVERY_EXIT_CODE_FAIL", int(props["ExecMainStatus"]))
    for name, items in (("STARTS", starts), ("EXITS", exits), ("STOPS", stops),
                        ("DENIED", denied), ("EXHAUSTED", failed), ("CONFLICTS", conflicts)):
        print("RECOVERY_" + name + "_FAIL", len(items))
    print("RECOVERY_ATTEMPTS_FAIL", attempts)
    if starts:
        print("RECOVERY_SPAN_MS_FAIL", (max(starts + exits + denied) - starts[0]) // 1000)
    raise SystemExit(1)
print("RECOVERY_FIVE_STARTS_OK", len(starts))
print("RECOVERY_CRITICAL_EXIT_OK", len(exits))
print("RECOVERY_LIMIT_MS_OK", (denied[0] - starts[0]) // 1000)
PY
    echo RECOVERY_SIXTH_DENIED_OK
fi
connect_close
step=RECOVERY_PRESERVE
ip -4 -N rule show pref 100 | cmp -s "$work/conflict" -
foreign_state | cmp -s "$work/foreign" -
echo "${step}_OK"
if [[ $SSH_GATE_GUEST_SCENARIO == recovery ]]; then
    echo RECOVERY_OK
else
    echo RECOVERY_CRITICAL_OK
fi
