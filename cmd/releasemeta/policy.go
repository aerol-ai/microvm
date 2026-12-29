package main

// Per-release policy that no code can derive. Change these in the release
// PR that needs it; release.yml picks them up from the tagged tree.

// upgradeFromMin is the oldest release that may upgrade straight to a build
// of this tree. Raise it when the release removes something an older
// release's upgrade path relied on: the old-schema code path of a one-way
// migration that release finalized, an FSM op or cross-node format that
// only the intermediate release taught the cluster. `aerolvm upgrade plan`
// then prints the releases to step through.
//
// It is also the oldest data plane this release's servers run beside
// after a servers-only rollout (checkScopeVersions in
// internal/cluster/rollout.go). A managed cell's customer may pin its data
// plane for up to 2 releases that change cluster state (an FSM ops version
// bump; plans/managed-sandbox-plane.md, Phase 7 item 1). Raising it above
// the release two state-changing releases back makes the leader refuse the
// servers' upgrade of a cell pinned that far behind, which breaks that
// promise: such a release needs the owner's sign-off first. release.yml
// checks it (-prior-releases, checkPinFloor) against the earlier releases'
// release.json (#2036).
//
// Release B of plans/firecracker-v1.18-kvm.md moves the KVM backend to
// Firecracker v1.18.0, which cannot load a stop snapshot v1.15.1 made. Only
// Release A records snapshot formats, boots such a stop fresh from its kept
// disks, and syncs unflushed sandboxes before the swap, so every node runs
// it first. v0.7.8 is the first tag after v0.7.7, the newest release when
// Release B was written: set it to Release A's own tag when that is cut
// (TestUpgradeFromMinIsReleaseAOnceFirecrackerMoves).
const upgradeFromMin = "v0.7.8"

// upgradeFromMinBreaksPin lets a release whose upgradeFromMin is above the
// release two state-changing releases back go out anyway (checkPinFloor
// then only warns). Set it only with the owner's sign-off, in the release
// PR, and say in the release notes which pinned data planes must move
// first. Unset it in the next release.
const upgradeFromMinBreaksPin = false

// hostSetupNeedsNetwork is true in a release whose install.sh host changes
// need packages or network access (plans/kubectl-style-cluster-ops.md §6.3
// step 7). An offline or --from rollout of such a release is refused at
// `upgrade plan`, before any node stops.
const hostSetupNeedsNetwork = false
