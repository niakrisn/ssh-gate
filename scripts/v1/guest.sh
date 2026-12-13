#!/bin/bash
# Run one scenario per disposable Debian 13 VM, with no external NICs.
set -Eeuo pipefail

refuse() { echo "guest.sh: $*" >&2; exit 2; }
failed() {
    echo "${step}_FAIL $2"
    echo "${mode}_FAIL $2"
    exit "$1"
}
[[ $# == 1 ]] || refuse "unknown scenario or argument count"
unset SSH_GATE_GUEST_SCENARIO
readonly SSH_GATE_GUEST_SCENARIO=$1
case $SSH_GATE_GUEST_SCENARIO in
    install|netns|traffic|recovery|devices) scenario=$SSH_GATE_GUEST_SCENARIO ;;
    recovery-critical) scenario=recovery ;;
    *) refuse "unknown scenario" ;;
esac
[[ ${SSH_GATE_DISPOSABLE_VM:-} == 1 ]] || refuse "requires SSH_GATE_DISPOSABLE_VM=1"
[[ -s $(dirname -- "$0")/$scenario.sh ]] || refuse "missing scenario"

export LC_ALL=C DEBIAN_FRONTEND=noninteractive
mode=$(tr 'a-z-' 'A-Z_' <<<"$1")
step=ISOLATION
trap 'failed "$?" "$LINENO"' ERR
[[ $EUID == 0 ]]
systemd-detect-virt --vm --quiet
grep -qx 'ID=debian' /etc/os-release
grep -qx 'VERSION_ID="13"' /etc/os-release
[[ $(dpkg --print-architecture) == amd64 ]]
links=$(ip -o link show | awk -F ': ' '{print $2}')
[[ $links == lo ]]
[[ ! -e /etc/ssh-gate && ! -e /var/lib/ssh-gate ]]

step=PAYLOAD
[[ $0 -ef /mnt/payload/guest.sh ]]
cd /mnt/payload
mountpoint -q .
findmnt -rn -o OPTIONS -M /mnt/payload | grep -Eq '(^|,)ro(,|$)'
# Check coverage as well as hashes. An unlisted package must never reach dpkg.
special=$(find . ! -type d ! -type f -print -quit)
[[ -z $special ]]
files=$(find . -type f ! -path ./SHA256SUMS -printf '%P\n' | sort)
listed=$(cut -c67- SHA256SUMS | sed 's|^\./||' | sort)
[[ $files == "$listed" ]]
sha256sum --strict --quiet -c SHA256SUMS
bash -n "./$scenario.sh"
if [[ $scenario == netns ]]; then
    [[ -s tests && -s netns.test ]]
else
    [[ $(dpkg-deb -f new.deb Package) == ssh-gate ]]
fi
echo PREFLIGHT_OK

if [[ $scenario == install ]]; then
    step=UNCONFIRMED
    before=$(sha256sum /var/lib/dpkg/status)
    if env -u SSH_GATE_DISPOSABLE_VM bash /mnt/payload/guest.sh install 2>/dev/null; then
        false
    else
        [[ $? == 2 ]]
    fi
    [[ $(sha256sum /var/lib/dpkg/status) == "$before" ]]
    echo UNCONFIRMED_OK
fi

step=DEPENDENCIES
deps=()
for package in ./*.deb; do
    if [[ $package != ./new.deb ]]; then
        deps+=("$package")
    fi
done
[[ ${#deps[@]} -gt 0 ]]
systemctl mask strongswan.service
dpkg -i "${deps[@]}"
audit=$(dpkg --audit)
[[ -z $audit ]]
echo DEPENDENCIES_OK

if [[ $scenario != netns ]]; then
    step=PACKAGE
    dpkg -i ./new.deb
    [[ $(dpkg-query -W -f='${Status}' ssh-gate) == 'install ok installed' ]]
    audit=$(dpkg --audit)
    [[ -z $audit ]]
    systemctl is-active --quiet ssh-gate.service
    echo PACKAGE_OK
fi

step=SCENARIO
# shellcheck disable=SC1090
source "./$scenario.sh"
