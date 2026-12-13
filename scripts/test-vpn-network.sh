#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
image=sg-nettest:trixie
arch=$(docker image inspect -f '{{.Architecture}}' "$image")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOVCS='*:off' GOWORK="$PWD/build/veepin.work" \
  go test -buildvcs=false -tags=rule_netns -c -o "$tmp/vpn.test" .
docker run --rm --pull=never --network=none --cap-drop=ALL \
  -v "$tmp/vpn.test:/vpn.test:ro" "$image" \
  /vpn.test -test.v -test.run '^TestInspectVPNRoute'
tests=(ExclusiveTUN RejectsOccupiedInterfaceIndex RenameDoesNotConfigureReplacement NameRace CloseRemovesLink ExistingTUN FailureClosesTUN SuppliedTUNOwnership NftAtomicReplace NftFailurePreservesTable NftKernelTransactionRollback NftMatchesAndDetectsChange ReconcileRouteRule RejectsRouteRuleConflict RejectsForeignRuleUsingTable RejectsEarlierUnmarkedRule RepairsAddressAndTable CloseAfterTableRemoval RejectsUnexpectedInterfaceAddress SubscriptionLossIsNotDropped WatchRestoresTable WatchRestoresAddressAndRoute WatchStopsOnInterfaceLoss WatchFlappingStops EventLossResync PeriodicResync RepeatedSubscriptionLossStops WatchRepeatedLinkDownStops WatchRepeatedRuleDeletionStops ReconcileRestoresDeletedRule ReadyDuringHealthyReconcile ConflictClearsReadiness)
status=0
for name in "${tests[@]}"; do
  printf 'isolated network case: %s\n' "$name"
  output=$(docker run --rm --pull=never --network=none --cap-drop=ALL --cap-add=NET_ADMIN \
    --device /dev/net/tun:/dev/net/tun -v "$tmp/vpn.test:/vpn.test:ro" "$image" \
    sh -c 'exec /vpn.test -rule-netns="$(readlink /proc/self/ns/net)" -test.v -test.timeout=30s -test.run="^TestVPNNetwork'"$name"'$"' 2>&1) || status=1
  printf '%s\n' "$output"
  [[ $output == *"--- PASS: TestVPNNetwork$name ("* && $output != *'--- SKIP:'* ]] || status=1
done
for name in TestVPNStartupRemovesRouteAfterReadbackFailure TestVPNStartupReportsRouteCleanupFailure; do
  printf 'isolated network case: %s\n' "$name"
  output=$(docker run --rm --pull=never --network=none --cap-drop=ALL --cap-add=NET_ADMIN \
    --device /dev/net/tun:/dev/net/tun -v "$tmp/vpn.test:/vpn.test:ro" "$image" \
    sh -c 'exec /vpn.test -rule-netns="$(readlink /proc/self/ns/net)" -test.v -test.timeout=30s -test.run="^'"$name"'$"' 2>&1) || status=1
  printf '%s\n' "$output"
  [[ $output == *"--- PASS: $name ("* && $output != *'--- SKIP:'* ]] || status=1
done
exit "$status"
