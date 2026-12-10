package cluster

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/capacity"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// Regression tests for the create's confidential field: placement sends
// such a create only to a node that runs confidential guests on a build
// that takes the field (capacity.Snapshot.ConfidentialProfile), with the
// profile asked for, and never falls back to an ordinary node.

// confidentialWorker is a roomy firecracker-nitro worker whose confidential
// guests run profile ("" for a node that is not confidential, or a build
// older than the field that still says it runs confidential guests).
func confidentialWorker(nodeID, profile string, guests bool) Member {
	m := slotWorker(nodeID, 16, []string{models.RuntimeFirecrackerNitro, models.RuntimeDocker})
	m.Capacity.ConfidentialGuests = guests
	m.Capacity.ConfidentialProfile = profile
	return m
}

func confidentialRequest(profile string) capacity.Request {
	return capacity.Request{CPU: 0.5, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro, NeedsConfidential: true, ConfidentialProfile: profile}
}

func TestSelectPlacementFiltersConfidentialBeforePowerOfTwo(t *testing.T) {
	c := slotCluster(
		confidentialWorker("worker-sealed", "sealed", true),
		confidentialWorker("worker-open", "open", true),
		// A build older than the field: confidential guests, no profile.
		confidentialWorker("worker-old", "", true),
		// A Nitro node in direct mode, the emptiest: without the filter
		// power-of-two-choices would pick it often.
		func() Member {
			m := confidentialWorker("worker-direct", "", false)
			m.Capacity.CPUBudget, m.Capacity.AvailableCPU = 96, 96
			return m
		}(),
	)
	for _, tc := range []struct {
		profile string
		allow   map[string]bool
	}{
		{"", map[string]bool{"worker-sealed": true, "worker-open": true}},
		{"sealed", map[string]bool{"worker-sealed": true}},
		{"open", map[string]bool{"worker-open": true}},
	} {
		t.Run("profile="+tc.profile, func(t *testing.T) {
			for i := range 40 {
				target, cands, err := c.SelectPlacementWithCandidates(confidentialRequest(tc.profile))
				if err != nil {
					t.Fatalf("iter %d: %v", i, err)
				}
				if !tc.allow[target.NodeID] {
					t.Fatalf("iter %d placed on %s", i, target.NodeID)
				}
				if !reflect.DeepEqual(candidateIDs(cands), tc.allow) {
					t.Fatalf("candidates %v, want exactly %v", candidateIDs(cands), tc.allow)
				}
			}
		})
	}
	// Without the field only the node in direct mode is a candidate: a
	// confidential node, an older build's included, takes only
	// confidential creates (plainNitroOnConfidential).
	_, cands, err := c.SelectPlacementWithCandidates(capacity.Request{CPU: 0.5, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro})
	if want := map[string]bool{"worker-direct": true}; err != nil || !reflect.DeepEqual(candidateIDs(cands), want) {
		t.Fatalf("no field: candidates=%v err=%v, want exactly %v", candidateIDs(cands), err, want)
	}
}

// directRequest is a firecracker-nitro create without the confidential
// field, the kind that runs only on a node in direct mode.
func directRequest() capacity.Request {
	return capacity.Request{CPU: 0.5, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro}
}

// TestSelectPlacementPlainNitroNeverOnAConfidentialNode: a create without
// the confidential field goes only to a Nitro node in direct mode, before
// power-of-two-choices, even when the confidential nodes are the emptiest.
// A confidential create still goes only to a confidential node, and other
// runtimes keep every node that offers them.
func TestSelectPlacementPlainNitroNeverOnAConfidentialNode(t *testing.T) {
	roomy := func(m Member) Member {
		m.Capacity.CPUBudget, m.Capacity.AvailableCPU = 96, 96
		return m
	}
	c := slotCluster(
		roomy(confidentialWorker("worker-sealed", "sealed", true)),
		roomy(confidentialWorker("worker-open", "open", true)),
		confidentialWorker("worker-direct-a", "", false),
		confidentialWorker("worker-direct-b", "", false),
	)
	for _, tc := range []struct {
		name string
		req  capacity.Request
		want map[string]bool
	}{
		{"plain nitro", directRequest(), map[string]bool{"worker-direct-a": true, "worker-direct-b": true}},
		{"confidential, any profile", confidentialRequest(""), map[string]bool{"worker-sealed": true, "worker-open": true}},
		{"confidential, sealed", confidentialRequest("sealed"), map[string]bool{"worker-sealed": true}},
		{"docker", capacity.Request{CPU: 0.5, MemoryMB: 128, Runtime: models.RuntimeDocker},
			map[string]bool{"worker-sealed": true, "worker-open": true, "worker-direct-a": true, "worker-direct-b": true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for i := range 40 {
				target, cands, err := c.SelectPlacementWithCandidates(tc.req)
				if err != nil || !tc.want[target.NodeID] {
					t.Fatalf("iter %d: target %q err %v, want one of %v", i, target.NodeID, err, tc.want)
				}
				if !reflect.DeepEqual(candidateIDs(cands), tc.want) {
					t.Fatalf("candidates %v, want exactly %v", candidateIDs(cands), tc.want)
				}
			}
		})
	}
}

// TestSelectPlacementNoDirectNitroNode: with no Nitro node in direct mode a
// plain create is refused with 409 placement_unsatisfiable naming why,
// never placed on a confidential node and never a retryable 503. A node in
// direct mode that is full, stale or drained is a capacity wait instead.
func TestSelectPlacementNoDirectNitroNode(t *testing.T) {
	before := expvarCount(schedulerCandidateRejects.Get("confidential_only"))
	confidentialOnly := slotCluster(confidentialWorker("worker-sealed", "sealed", true), confidentialWorker("worker-old", "", true),
		slotWorker("worker-docker", 16, []string{models.RuntimeDocker}))
	_, err := confidentialOnly.SelectPlacement(directRequest())
	if !errors.Is(err, ErrPlacementUnsatisfiable) || errors.Is(err, ErrNoPlacementTarget) || errors.Is(err, ErrConfidentialUnavailable) {
		t.Fatalf("only confidential nodes = %v, want ErrPlacementUnsatisfiable only", err)
	}
	if !strings.Contains(err.Error(), "no node in direct mode can take this firecracker-nitro create") || !strings.Contains(err.Error(), models.NitroConfidentialOnly) {
		t.Fatalf("message %q", err)
	}
	if after := expvarCount(schedulerCandidateRejects.Get("confidential_only")); after != before+2 {
		t.Fatalf("confidential_only rejects = %d, want %d", after, before+2)
	}
	// It crosses the agent's select-placement RPC as the same 409.
	if resp := SelectPlacementErrorResponse(err); !resp.PlacementUnsatisfiable || !strings.Contains(resp.Error, models.NitroConfidentialOnly) {
		t.Fatalf("agent answer = %+v", resp)
	}
	// A direct node exists, but the create's placement rule leaves only a
	// confidential one: the same 409, whose text is still true.
	labelled := confidentialWorker("worker-sealed-a", "sealed", true)
	labelled.Capacity.Labels = zoneLabels("zone-a")
	inZone := directRequest()
	inZone.Labels = zoneLabels("zone-a")
	_, err = slotCluster(labelled, confidentialWorker("worker-direct", "", false)).SelectPlacement(inZone)
	if !errors.Is(err, ErrPlacementUnsatisfiable) || !strings.Contains(err.Error(), "no node in direct mode can take this firecracker-nitro create") {
		t.Fatalf("a rule that leaves only a confidential node = %v", err)
	}
	// No Nitro node at all is the old answer: no target, which the router
	// explains as a runtime nobody offers.
	if _, err := slotCluster(slotWorker("worker-docker", 16, []string{models.RuntimeDocker})).SelectPlacement(directRequest()); !errors.Is(err, ErrNoPlacementTarget) {
		t.Fatalf("no Nitro node = %v, want ErrNoPlacementTarget", err)
	}

	full := confidentialWorker("worker-direct-full", "", false)
	full.Capacity.ReservedCPU = full.Capacity.CPUBudget
	stale := confidentialWorker("worker-direct-stale", "", false)
	stale.CapacityStale = true
	drained := confidentialWorker("worker-direct-drained", "", false)
	conf := confidentialWorker("worker-sealed", "sealed", true)
	req := directRequest()
	req.CPU = 1
	if _, err := slotCluster(full, conf).SelectPlacement(req); !errors.Is(err, ErrClusterAtCapacity) {
		t.Fatalf("the direct node full = %v, want ErrClusterAtCapacity", err)
	}
	if _, err := slotCluster(stale, conf).SelectPlacement(req); !errors.Is(err, ErrNoPlacementTarget) || errors.Is(err, ErrPlacementUnsatisfiable) {
		t.Fatalf("the direct node stale = %v, want a retryable ErrNoPlacementTarget", err)
	}
	dc := slotCluster(drained, conf)
	dc.fsm.drainedNodes["worker-direct-drained"] = true
	if _, err := dc.SelectPlacement(req); !errors.Is(err, ErrNoPlacementTarget) || errors.Is(err, ErrPlacementUnsatisfiable) {
		t.Fatalf("the direct node drained = %v, want a retryable ErrNoPlacementTarget", err)
	}
}

// TestSelectRecreationTargetKeepsPlainNitroDirect: a failover recreate of a
// plain Nitro sandbox goes only to a node in direct mode, on the recipient
// scan and the fast path alike, even when a server recorded it as
// confidential: its spec decides, as for a create.
func TestSelectRecreationTargetKeepsPlainNitroDirect(t *testing.T) {
	index := newGossipMemberIndex()
	index.upsert(confidentialWorker("worker-direct", "", false))
	index.upsert(confidentialWorker("worker-sealed", "sealed", true))
	c := &Cluster{nodeID: "leader", fsm: newPlacementFSM(), gossip: &gossipNode{memberIndex: index},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	spec := &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro}
	withRecipients := Placement{SandboxID: "sb-1", Spec: spec, SecretRef: "present", SecretVersion: secrets.RefVersion,
		SecretSealGeneration: 1, SecretRecipients: []string{"dead", "worker-direct", "worker-sealed"}}
	for range 20 {
		if target, err := c.selectRecreationTargetFor(withRecipients); err != nil || target.NodeID != "worker-direct" {
			t.Fatalf("recipient scan: target=%+v err=%v, want worker-direct", target, err)
		}
		if target, ok := c.selectRecreationTarget(Placement{Spec: spec}); !ok || target.NodeID != "worker-direct" {
			t.Fatalf("fast path: target=%+v ok=%v, want worker-direct", target, ok)
		}
	}
	// The recipient scan with the direct node gone has no target.
	if _, err := c.selectRecreationTargetFor(withRecipients, "worker-direct"); err == nil {
		t.Fatal("a plain Nitro recreate found a target with only a confidential node left")
	}
	recorded := withRecipients
	recorded.Confidential = true
	if _, err := c.selectRecreationTargetFor(recorded, "worker-direct"); err == nil {
		t.Fatal("a plain spec a server recorded as confidential found a confidential target")
	}
	// The same sandbox with the field, as every confidential create has it,
	// goes to the confidential node.
	withField := recorded
	withField.Spec = &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro,
		Confidential: &models.ConfidentialRequest{}}
	if target, err := c.selectRecreationTargetFor(withField, "worker-direct"); err != nil || target.NodeID != "worker-sealed" {
		t.Fatalf("confidential spec: target=%+v err=%v, want worker-sealed", target, err)
	}
}

// The leader's refusal of a plain Nitro create reserved on a confidential
// worker reaches the tenant through Classify, so it names no worker; the
// leader's log does.
func TestPlainNitroOwnerRefusalNamesNoWorker(t *testing.T) {
	sealed, direct := confidentialWorker("worker-sealed", "sealed", true), confidentialWorker("worker-direct", "", false)
	for _, fleet := range [][]Member{{sealed, direct}, {sealed}} {
		var logs bytes.Buffer
		c := slotCluster(fleet...)
		c.logger = slog.New(slog.NewTextHandler(&logs, nil))
		err := c.plainNitroOwnerRefusal(&plainNitroOwnerError{worker: "worker-sealed"})
		if err == nil || strings.Contains(err.Error(), "worker-sealed") {
			t.Fatalf("%d nodes: refusal %v names the worker", len(fleet), err)
		}
		if !strings.Contains(logs.String(), "worker=worker-sealed") {
			t.Fatalf("%d nodes: log %q lacks the worker", len(fleet), logs.String())
		}
	}
}

// TestAdmitReservationRefusesPlainNitroOnAConfidentialNode: a router on an
// older build of main may still reserve a plain Nitro create on a
// confidential node. The leader's re-check refuses it, and still takes a
// confidential create there and a plain one on a direct node. With a node
// in direct mode in the fleet the refusal is a retryable no-target, so the
// router places the create again; with none it is placement's 409.
func TestAdmitReservationRefusesPlainNitroOnAConfidentialNode(t *testing.T) {
	sealed, direct := confidentialWorker("worker-sealed", "sealed", true), confidentialWorker("worker-direct", "", false)
	members := []Member{sealed, direct}
	reserve := func(owner string, spec *models.CreateSandboxRequest) error {
		return admitReservationCommands(members, map[string]capacity.Request{}, map[string]map[string]int{}, map[string]int{}, 0,
			[]reservationCommand{{SandboxID: "sb-1", OwnerNodeID: owner, Spec: spec}})
	}
	plain := &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro}
	err := reserve("worker-sealed", plain)
	var onConfidential *plainNitroOwnerError
	if !errors.As(err, &onConfidential) || onConfidential.worker != "worker-sealed" {
		t.Fatalf("plain create on the confidential node = %v, want a plainNitroOwnerError", err)
	}
	if err := reserve("worker-direct", plain); err != nil {
		t.Fatalf("plain create on the direct node: %v", err)
	}
	confidential := *plain
	confidential.Confidential = &models.ConfidentialRequest{Profile: "sealed"}
	if err := reserve("worker-sealed", &confidential); err != nil {
		t.Fatalf("confidential create on the confidential node: %v", err)
	}

	// End to end, through the leader's admission of the reserve command.
	reserveCmd := command{Op: opReserve, SandboxID: "sb-old-router", OwnerNodeID: "worker-sealed", Spec: plain,
		IncarnationID: "inc-1", ExpiresUnix: time.Now().Add(time.Minute).Unix()}
	if err := slotCluster(sealed, direct).admitReservationCommand(reserveCmd); !errors.Is(err, ErrNoPlacementTarget) {
		t.Fatalf("leader, a direct node up = %v, want a retryable ErrNoPlacementTarget", err)
	}
	if err := slotCluster(sealed).admitReservationCommand(reserveCmd); !errors.Is(err, ErrPlacementUnsatisfiable) {
		t.Fatalf("leader, only a confidential node = %v, want ErrPlacementUnsatisfiable", err)
	}

	stale := direct
	stale.CapacityStale = true
	for _, tc := range []struct {
		name  string
		fleet []Member
		retry bool
	}{
		{"a direct node in the fleet", []Member{sealed, direct}, true},
		{"only confidential nodes", []Member{sealed, confidentialWorker("worker-old", "", true)}, false},
		// As in placement: a stale heartbeat is a wait, not a refusal.
		{"the direct node's heartbeat is stale", []Member{sealed, stale}, true},
		{"a direct node that runs no Nitro", []Member{sealed, slotWorker("worker-docker", 16, []string{models.RuntimeDocker})}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := slotCluster(tc.fleet...).plainNitroOwnerRefusal(onConfidential)
			switch {
			case tc.retry && (!errors.Is(err, ErrNoPlacementTarget) || errors.Is(err, ErrPlacementUnsatisfiable)):
				t.Fatalf("err = %v, want a retryable ErrNoPlacementTarget", err)
			case !tc.retry && (!errors.Is(err, ErrPlacementUnsatisfiable) || errors.Is(err, ErrNoPlacementTarget) || !strings.Contains(err.Error(), models.NitroConfidentialOnly)):
				t.Fatalf("err = %v, want the 409", err)
			}
			// Either way the answer crosses the leader hop as its status.
			want := http.StatusConflict
			if tc.retry {
				want = http.StatusServiceUnavailable
			}
			if got := ApplyErrorStatus(err); got != want {
				t.Fatalf("leader hop status = %d, want %d", got, want)
			}
		})
	}
}

// No node that can take it: 409 naming what is missing, never the
// retryable 503, and never an ordinary node.
func TestSelectPlacementConfidentialUnavailable(t *testing.T) {
	before := expvarCount(schedulerCandidateRejects.Get("confidential"))
	plain := slotCluster(confidentialWorker("worker-direct", "", false), confidentialWorker("worker-old", "", true))
	_, err := plain.SelectPlacement(confidentialRequest(""))
	if !errors.Is(err, ErrConfidentialUnavailable) || errors.Is(err, ErrNoPlacementTarget) {
		t.Fatalf("no confidential node = %v, want ErrConfidentialUnavailable only", err)
	}
	if !strings.Contains(err.Error(), "no node runs confidential sandboxes") {
		t.Fatalf("message %q", err)
	}
	if after := expvarCount(schedulerCandidateRejects.Get("confidential")); after != before+2 {
		t.Fatalf("confidential rejects = %d, want %d", after, before+2)
	}
	_, err = slotCluster(confidentialWorker("worker-sealed", "sealed", true)).SelectPlacement(confidentialRequest("open"))
	if !errors.Is(err, ErrConfidentialUnavailable) || !strings.Contains(err.Error(), `"open" profile`) {
		t.Fatalf("no node with the profile = %v, want ErrConfidentialUnavailable naming it", err)
	}
}

// A confidential create with an AWS role and restricted egress also needs a
// ready gateway on a confidential node (NeedsEgressGatewayIfConfidential,
// from main). The two rules meet in noPlacementTargetError: a fitting
// confidential node without a gateway is a gateway refusal (the node runs
// the right guests, it cannot reach KMS), and no fitting node at all is
// still the 409. Never a fallback to an ordinary node.
func TestSelectPlacementConfidentialFieldWithTheKMSGateway(t *testing.T) {
	req := confidentialRequest("sealed")
	req.NeedsEgressGatewayIfConfidential = true
	gateway := func(m Member, ready bool) Member {
		m.Capacity.EgressGatewayReady = ready
		return m
	}

	c := slotCluster(
		gateway(confidentialWorker("sealed-no-gw", "sealed", true), false),
		gateway(confidentialWorker("sealed-gw", "sealed", true), true),
		gateway(confidentialWorker("plain-gw", "", false), true),
	)
	for i := 0; i < 50; i++ {
		target, err := c.SelectPlacement(req)
		if err != nil || target.NodeID != "sealed-gw" {
			t.Fatalf("iter %d: %+v %v, want sealed-gw", i, target, err)
		}
	}

	_, err := slotCluster(
		gateway(confidentialWorker("sealed-no-gw", "sealed", true), false),
		gateway(confidentialWorker("plain-gw", "", false), true),
	).SelectPlacement(req)
	if !errors.Is(err, ErrNoEgressGatewayTarget) || errors.Is(err, ErrConfidentialUnavailable) {
		t.Fatalf("the only sealed node has no gateway = %v, want ErrNoEgressGatewayTarget", err)
	}

	_, err = slotCluster(
		gateway(confidentialWorker("open-gw", "open", true), true),
		gateway(confidentialWorker("plain-gw", "", false), true),
	).SelectPlacement(req)
	if !errors.Is(err, ErrConfidentialUnavailable) || errors.Is(err, ErrNoEgressGatewayTarget) {
		t.Fatalf("no sealed node at all = %v, want ErrConfidentialUnavailable", err)
	}
}

// A confidential node that is busy, stale or drained is a capacity wait:
// retryable, never 409.
func TestSelectPlacementConfidentialNodeUnavailableIsNotRefused(t *testing.T) {
	full := confidentialWorker("worker-full", "sealed", true)
	full.Capacity.ReservedCPU = full.Capacity.CPUBudget
	stale := confidentialWorker("worker-stale", "sealed", true)
	stale.CapacityStale = true
	drained := confidentialWorker("worker-drained", "sealed", true)
	other := confidentialWorker("worker-direct", "", false)
	req := confidentialRequest("sealed")
	req.CPU = 1
	if _, err := slotCluster(full, other).SelectPlacement(req); !errors.Is(err, ErrClusterAtCapacity) {
		t.Fatalf("confidential node full = %v, want ErrClusterAtCapacity", err)
	}
	if _, err := slotCluster(stale, other).SelectPlacement(req); !errors.Is(err, ErrNoPlacementTarget) || errors.Is(err, ErrConfidentialUnavailable) {
		t.Fatalf("confidential node with a stale heartbeat = %v, want a retryable ErrNoPlacementTarget", err)
	}
	c := slotCluster(drained, other)
	c.fsm.drainedNodes["worker-drained"] = true
	if _, err := c.SelectPlacement(req); !errors.Is(err, ErrNoPlacementTarget) || errors.Is(err, ErrConfidentialUnavailable) {
		t.Fatalf("confidential node drained = %v, want a retryable ErrNoPlacementTarget", err)
	}
}

// A placement rule no node satisfies is named first: it is the rule the
// caller wrote.
func TestSelectPlacementConfidentialAfterLabels(t *testing.T) {
	m := confidentialWorker("worker-sealed", "sealed", true)
	m.Capacity.Labels = zoneLabels("zone-a")
	req := confidentialRequest("sealed")
	req.Labels = zoneLabels("zone-b")
	if _, err := slotCluster(m).SelectPlacement(req); !errors.Is(err, ErrPlacementUnsatisfiable) {
		t.Fatalf("err = %v, want ErrPlacementUnsatisfiable", err)
	}
}

func TestCapacityRequestFromSpecCarriesConfidential(t *testing.T) {
	spec := &models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro, Confidential: &models.ConfidentialRequest{Profile: "sealed"}}
	if got := capacityRequestFromSpec(spec); !got.NeedsConfidential || got.ConfidentialProfile != "sealed" {
		t.Fatalf("request = %+v", got)
	}
	if got := capacityRequestFromSpec(&models.CreateSandboxRequest{Runtime: models.RuntimeFirecrackerNitro}); got.NeedsConfidential || got.ConfidentialProfile != "" {
		t.Fatalf("a plain spec needs a confidential node: %+v", got)
	}
}

// A failover recreate of a sandbox whose create asked for a confidential
// one goes only to a confidential node with its profile, on both the
// recipient-constrained scan and the fast path.
func TestSelectRecreationTargetRespectsConfidential(t *testing.T) {
	index := newGossipMemberIndex()
	index.upsert(confidentialWorker("worker-direct", "", false))
	index.upsert(confidentialWorker("worker-sealed", "sealed", true))
	c := &Cluster{nodeID: "leader", fsm: newPlacementFSM(), gossip: &gossipNode{memberIndex: index},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	spec := func(profile string) *models.CreateSandboxRequest {
		return &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 128, Runtime: models.RuntimeFirecrackerNitro,
			Confidential: &models.ConfidentialRequest{Profile: profile}}
	}
	sealedPlacement := func(profile string) Placement {
		return Placement{SandboxID: "sb-1", Spec: spec(profile), SecretRef: "present", SecretVersion: secrets.RefVersion,
			SecretSealGeneration: 1, SecretRecipients: []string{"dead", "worker-direct", "worker-sealed"}}
	}
	for range 20 {
		target, err := c.selectRecreationTargetFor(sealedPlacement("sealed"))
		if err != nil || target.NodeID != "worker-sealed" {
			t.Fatalf("sealed recipients: target=%+v err=%v, want worker-sealed", target, err)
		}
	}
	if _, err := c.selectRecreationTargetFor(sealedPlacement("open")); err == nil {
		t.Fatal("no recipient runs the open profile, yet a target was chosen")
	}
	secretless := Placement{Spec: spec("")}
	for range 20 {
		if target, ok := c.selectRecreationTarget(secretless); !ok || target.NodeID != "worker-sealed" {
			t.Fatalf("secretless fast path: target=%+v ok=%v, want worker-sealed", target, ok)
		}
	}
}

func TestSelectPlacementErrorResponseCarriesConfidentialUnavailable(t *testing.T) {
	resp := SelectPlacementErrorResponse(models.ConfidentialUnavailableError("open", true))
	if !resp.ConfidentialUnavailable || !resp.ConfidentialChecked || !strings.Contains(resp.Error, `"open" profile`) {
		t.Fatalf("resp = %+v", resp)
	}
}

func TestSelectPlacementAnswerSaysWhatItChecked(t *testing.T) {
	got := SelectPlacementAnswer(capacity.Request{Labels: zoneLabels("zone-a"), NeedsConfidential: true}, SelectPlacementResponse{Target: PlacementTarget{NodeID: "w"}})
	if !got.LabelsChecked || !got.ConfidentialChecked || got.Target.NodeID != "w" {
		t.Fatalf("answer = %+v", got)
	}
	if got := SelectPlacementAnswer(capacity.Request{}, SelectPlacementResponse{}); got.LabelsChecked || got.ConfidentialChecked {
		t.Fatalf("a plain request's answer claims checks: %+v", got)
	}
}

// Mixed versions on the agent path: a control plane too old to filter on
// the field answers without saying it checked, and the agent fails closed
// instead of trusting that target.
func TestAgentSelectPlacementConfidential(t *testing.T) {
	cases := []struct {
		name    string
		resp    SelectPlacementResponse
		needs   bool
		wantErr error
	}{
		{name: "unavailable keeps its sentinel", needs: true,
			resp: SelectPlacementErrorResponse(models.ConfidentialUnavailableError("sealed", true)), wantErr: ErrConfidentialUnavailable},
		{name: "old control plane fails closed", needs: true,
			resp: SelectPlacementResponse{Target: PlacementTarget{NodeID: "worker-x"}}, wantErr: ErrConfidentialPlacementUnsupported},
		{name: "current control plane", needs: true,
			resp: SelectPlacementResponse{Target: PlacementTarget{NodeID: "worker-x"}, ConfidentialChecked: true}},
		{name: "a plain create never needs the flag",
			resp: SelectPlacementResponse{Target: PlacementTarget{NodeID: "worker-x"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			capture := &agentControlPlaneCapture{}
			agent := newAgentControlPlaneHarness(t, capture.handler(t, func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodPost || r.URL.Path != PublicInternalSelectPlacementPath {
					return false
				}
				var req SelectPlacementRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Fatalf("decode: %v", err)
				}
				capture.appendSelectRequest(req)
				_ = json.NewEncoder(w).Encode(tc.resp)
				return true
			}), Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
			req := capacity.Request{CPU: 1}
			if tc.needs {
				req = confidentialRequest("sealed")
			}
			target, err := agent.SelectPlacement(req)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil || target.NodeID != "worker-x" {
				t.Fatalf("target=%+v err=%v", target, err)
			}
			if reqs := capture.selectRequestsSnapshot(); len(reqs) != 1 || reqs[0].Request.NeedsConfidential != tc.needs {
				t.Fatalf("the field must reach the control plane: %+v", reqs)
			}
		})
	}
	if !errors.Is(ErrConfidentialPlacementUnsupported, ErrNoPlacementTarget) {
		t.Fatal("an old control plane must read as a retryable no-target")
	}
	if errors.Is(ErrConfidentialUnavailable, ErrNoPlacementTarget) {
		t.Fatal("confidential_unavailable must not read as a retryable no-target")
	}
}
