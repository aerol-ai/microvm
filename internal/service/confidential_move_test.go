package service

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// confidentialMover is the moving fake on a confidential Nitro node.
type confidentialMover struct{ *fakeMoverRuntime }

func (confidentialMover) Confidential() bool { return true }

// signingMoveCluster is a worker's view on a cluster whose servers sign
// tokens, or not yet.
type signingMoveCluster struct {
	*moveStubCluster
	signing bool
}

func (c *signingMoveCluster) ServerSigningRecord() (cluster.ServerSigning, bool) {
	return cluster.ServerSigning{SinceUnixNano: 1}, c.signing
}
func (c *signingMoveCluster) ServerSigningGate(bool) cluster.ServerSigningGate {
	return cluster.ServerSigningGate{}
}
func (c *signingMoveCluster) WriteServerSigning(context.Context, cluster.ServerSigningWrite, bool) (cluster.ServerSigning, error) {
	return cluster.ServerSigning{}, errors.New("not in this test")
}
func (c *signingMoveCluster) IsLeader() bool { return false }

const moveKMSRole = "arn:aws:iam::111122223333:role/payments"

// kmsMoveWorker is moveWorker on a confidential Nitro node with
// SB_CONFIDENTIAL_KMS_KEY_ARN, in a cluster whose servers sign, where a
// server recorded the sandbox as confidential.
func kmsMoveWorker(t *testing.T, self string, cipher *secrets.Cipher) (*Service, *fakeMoverRuntime, *signingMoveCluster) {
	t.Helper()
	svc, rt, stub := moveWorker(t, self, cipher)
	svc.firecracker = confidentialMover{rt}
	svc.admitter = capacity.New(capacity.HostInfo{CPUCores: 8, MemoryTotalMB: 16384, SupportedRuntimes: []string{models.RuntimeFirecrackerNitro}},
		capacity.Limits{CPUReservationRatio: 1, MemoryReservationRatio: 1}, nil)
	svc.cfg.EnableCluster = true
	svc.cfg.ConfidentialKMSKeyARN = "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	stub.confidential = true
	c := &signingMoveCluster{moveStubCluster: stub, signing: true}
	svc.AttachCluster(c)
	return svc, rt, c
}

// kmsSandboxOn stores a started confidential sandbox with an AWS role, as
// a KMS create leaves it.
func kmsSandboxOn(t *testing.T, svc *Service, id string) {
	t.Helper()
	ctx := context.Background()
	if err := svc.store.Create(ctx, &models.Sandbox{ID: id, Name: id, Image: "alpine@sha256:11", Runtime: models.RuntimeFirecrackerNitro,
		Status: models.SandboxStatusStarted, ContainerID: "vm", ToolboxToken: "guest-token", AuditIncarnationID: "inc-1", OwnerRef: "team:payments"}); err != nil {
		t.Fatal(err)
	}
	if err := svc.store.PutSandboxIdentity(ctx, store.SandboxIdentity{SandboxID: id, OwnerRef: "team:payments", RoleTag: "deploy",
		Audience: "sts.amazonaws.com", AWSRoleARN: moveKMSRole}); err != nil {
		t.Fatal(err)
	}
}

// A confidential sandbox whose disk key KMS wraps moves by its disk (D19):
// the source stops it for the move, the target pulls the stopped folder
// sealed for it, keeps the row and its cloud identity (so it may stop and
// start there, and gets its tokens there), and starts it once the
// placement names it. A recreate move is still refused, and the
// decommission's deadline stop stops it like any sandbox that can stop.
func TestConfidentialKMSSandboxMovesByItsDisk(t *testing.T) {
	ctx := context.Background()
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	if err != nil {
		t.Fatal(err)
	}
	src, srcRT, _ := kmsMoveWorker(t, "worker-a", cipher)
	srcRT.snapshot = bytes.Repeat([]byte("ciphertext disk "), 10_000)
	kmsSandboxOn(t, src, "sb-kms")
	srv := serveBundles(src, "worker-b")
	defer srv.Close()
	dst, dstRT, dstC := kmsMoveWorker(t, "worker-b", cipher)
	dstC.srv = srv

	if got := src.ReleaseForMove(ctx, []string{"sb-kms"}, nil)["sb-kms"]; !strings.HasPrefix(got, cluster.MoveRefusedPrefix) || !strings.Contains(got, "new, empty disk") {
		t.Fatalf("a recreate move answered %q", got)
	}
	if row, _ := src.store.Get(ctx, "sb-kms"); row.Status != models.SandboxStatusStarted || src.moves.known("sb-kms") {
		t.Fatalf("a refused recreate move stopped or fenced it: %s", row.Status)
	}
	if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1"); got != MoveReleased {
		t.Fatalf("release = %q", got)
	}
	if err := dst.ImportMove(ctx, "sb-kms", "worker-a", nil); err != nil {
		t.Fatalf("import: %v", err)
	}
	if !bytes.Equal(dstRT.imported, srcRT.snapshot) {
		t.Fatalf("the target got %d bytes of disk, want %d", len(dstRT.imported), len(srcRT.snapshot))
	}
	row, err := dst.store.Get(ctx, "sb-kms")
	if err != nil || row.Status != models.SandboxStatusStopped || row.StatusReason != statusReasonMovedIn || row.AuditIncarnationID != "inc-1" {
		t.Fatalf("target row = %+v, %v", row, err)
	}
	if row.Identity == nil || row.Identity.AWSRoleARN != moveKMSRole || row.Identity.RoleTag != "deploy" || dst.confidentialStopsOff(row) {
		t.Fatalf("the target row's identity %+v", row.Identity)
	}
	dstC.owner = "worker-b"
	if err := dst.StartMoved(ctx, "sb-kms", "inc-1", nil); err != nil {
		t.Fatalf("start after the swap: %v", err)
	}
	if row, _ := dst.store.Get(ctx, "sb-kms"); row.Status != models.SandboxStatusStarted {
		t.Fatalf("after start: %s", row.Status)
	}

	// At the decommission's deadline it stops like any sandbox that can.
	if got := dst.StopForDecommission(ctx, []string{"sb-kms"}, nil)["sb-kms"]; got != MoveStopped {
		t.Fatalf("the deadline stop answered %q", got)
	}
}

// A disk move the control plane cannot vouch for is refused: with no
// server's confidential record, or before servers sign, the target's
// release would read a row the source sent. The source refuses before it
// stops anything; the target refuses before it keeps anything.
func TestConfidentialKMSDiskMoveNeedsTheServersRecord(t *testing.T) {
	ctx := context.Background()
	cipher, _ := secrets.NewCipher("", filepath.Join(t.TempDir(), "cluster.key"))
	for _, tc := range []struct {
		name string
		edit func(*signingMoveCluster)
	}{
		{"no record", func(c *signingMoveCluster) { c.confidential = false }},
		{"servers do not sign", func(c *signingMoveCluster) { c.signing = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src, srcRT, srcC := kmsMoveWorker(t, "worker-a", cipher)
			srcRT.snapshot = []byte("ciphertext disk")
			kmsSandboxOn(t, src, "sb-kms")
			tc.edit(srcC)
			got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1")
			if !strings.HasPrefix(got, cluster.MoveRefusedPrefix) || !strings.Contains(got, "servers sign") {
				t.Fatalf("release = %q", got)
			}
			if row, _ := src.store.Get(ctx, "sb-kms"); row.Status != models.SandboxStatusStarted || src.moves.known("sb-kms") {
				t.Fatalf("a refused release stopped or fenced it: %s", row.Status)
			}

			// The target, when the source let it go anyway.
			srcC.confidential, srcC.signing = true, true
			if got := src.ReleaseForSnapshotMove(ctx, "sb-kms", "worker-b", "inc-1"); got != MoveReleased {
				t.Fatalf("release = %q", got)
			}
			srv := serveBundles(src, "worker-b")
			defer srv.Close()
			dst, dstRT, dstC := kmsMoveWorker(t, "worker-b", cipher)
			dstC.srv = srv
			tc.edit(dstC)
			if err := dst.ImportMove(ctx, "sb-kms", "worker-a", nil); err == nil || !strings.Contains(err.Error(), "servers sign") {
				t.Fatalf("import = %v", err)
			}
			if _, err := dst.store.Get(ctx, "sb-kms"); err == nil || dstRT.imported != nil || dst.movesIn.held("sb-kms", time.Now()) {
				t.Fatalf("a refused import kept something: row err %v", err)
			}
			if _, err := dst.store.GetSandboxIdentity(ctx, "sb-kms"); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("a refused import kept the identity: %v", err)
			}
		})
	}
}
