package cluster

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// Every op whose answer can say "nothing changed": its first write with a
// stamp writes the stamp's event, and a retry (or a refusal it answers in
// its result) writes none. The retry must answer a result, not an error,
// so the row tests the no-change path and not the failed one.
func TestActionLogNoChangeWritesNoEvent(t *testing.T) {
	const stamp = int64(1000 * time.Hour)
	_, joinTok := testJoinToken(t, JoinRoleWorker, stamp, time.Hour, false)
	apiTok := newTokenRecord(t, "ci-deploy", "payments", controlplane.RoleRunner)
	place := command{Op: opPlace, SandboxID: "sb-a", OwnerNodeID: "w1", IncarnationID: "inc-a"}
	// The applier starts at the action-log gate; these rows need the apply
	// fixes' version. A retry names the incarnation it placed.
	toApplyFixes := activeCmd(applyFixesFSMOpsVersion, actionLogFSMOpsVersion, "v0.8.0", 100)
	placeAgain := command{Op: opPlace, SandboxID: "sb-a", OwnerNodeID: "w1", OwnerAPIURL: "https://w1", IncarnationID: "inc-a", ExpectedIncarnationID: "inc-a",
		Spec: &models.CreateSandboxRequest{Name: "app", CPU: 2}}
	placeBare := command{Op: opPlace, SandboxID: "sb-a", OwnerNodeID: "w1", IncarnationID: "inc-a", ExpectedIncarnationID: "inc-a"}
	rollout := applyCmd("r1", "v2", twoNodes()...)
	stage := nodeCmd(RolloutNodeUpdate{RolloutID: "r1", NodeID: "s1", State: upgradewire.NodeStaged, ExpectState: upgradewire.NodePending,
		Version: "v1", Arch: "amd64", PrevFiles: map[string]string{"sandboxd_linux_amd64": "old-s1"}}, 20)
	subCA := reqStep("ren-1")
	approve := approveProposal("p2", 1, "file-p2", "sig-2")
	approve.StampUnixNano = t0 + hr
	propose := putProposal("p2", 0, "file-p2", "console:alice")
	propose.StampUnixNano = t0
	// The cut-off shares (#2105): machine writes from the link side, which
	// no proposer stamps; a stamp that reaches one follows the rule all the
	// same. The grant is the first entry, so its id is 1, and the first
	// share issued after it is seq 2.
	grant := ccCmd(0, false, "", ccGrant(20))
	cutoff := func(op opCode, holder int, seq uint64) command {
		sc := CutoffShareCommand{HolderID: csHolder(holder), ShareSeq: seq}
		if op == opIssueCutoffShare {
			sc.GatewayID, sc.GrantID, sc.Amount = "gw", 1, csAmount(5, 10000, 20480)
		}
		return command{Op: op, CutoffShare: &sc}
	}
	window := func(action, reason string) command {
		return command{Op: opCutoffWindow, CutoffWindow: &CutoffWindowCommand{Action: action, Reason: reason}}
	}
	quotaPut := command{Op: opPutTeamQuota, StampUnixNano: 10, TeamQuota: &TeamQuotaRecord{Team: "risk", MaxSandboxes: 2}}
	poolPut := command{Op: opPutWarmPool, StampUnixNano: 1000, WarmPool: &WarmPoolRecord{Image: "python:3.12", Depth: 2}}
	tokenPut := command{Op: opPutAPIToken, StampUnixNano: 1, APIToken: &apiTok}
	rolePut := command{Op: opPutIdentityRole, StampUnixNano: 1, IdentityRole: &IdentityRoleRecord{Owner: "team:payments", Tag: "deploy", MinRole: "runner"}}
	drain := func(drained, byRollout bool) command {
		return command{Op: opSetNodeDrainState, NodeID: "w1", Drained: drained, RolloutDrain: byRollout, StampUnixNano: 5}
	}
	for _, tc := range []struct {
		name  string
		setup []command
		first command
		retry *command // nil: first again
		// nilAnswer: the op answers only nil, and the FSM's applyUnchanged
		// mark, not the answer, says the retry changed nothing.
		nilAnswer bool
	}{
		{name: "team quota", first: command{Op: opPutTeamQuota, StampUnixNano: 10, TeamQuota: &TeamQuotaRecord{Team: "risk", MaxSandboxes: 2}}},
		{name: "egress profile", first: command{Op: opPutEgressProfile, StampUnixNano: 1,
			EgressProfile: &EgressProfileRecord{Owner: "acct", Name: "python", AllowOut: []string{"pypi.org"}, HostnameCount: 1}}},
		{name: "warm pool", first: command{Op: opPutWarmPool, StampUnixNano: 1000, WarmPool: &WarmPoolRecord{Image: "python:3.12", Depth: 2}}},
		{name: "identity role", first: command{Op: opPutIdentityRole, StampUnixNano: 1,
			IdentityRole: &IdentityRoleRecord{Owner: "team:payments", Tag: "deploy", MinRole: "runner"}}},
		{name: "kube warm depths", first: command{Op: opSetKubeWarmDepths, StampUnixNano: 1000,
			KubeWarm: []KubeWarmDepth{{Image: "python:3.12", Runtime: "gvisor", Depth: 3}}}},
		{name: "node deny", first: denyCmd("wkr-1", 100)},
		// The applier starts at the action-log gate (#2182), so the write moves
		// the version on from there.
		{name: "active version", first: activeCmd(fsmOpsVersion, actionLogFSMOpsVersion, "v0.8.0", 100), retry: ptrCmd(activeCmd(fsmOpsVersion, fsmOpsVersion, "v0.8.0", 1))},
		{name: "rollout", first: rollout},
		{name: "rollout refusal", setup: []command{rollout}, first: eventCmd("r1", evStop, 30), retry: ptrCmd(applyCmd("r9", "v3"))},
		{name: "rollout node", setup: []command{rollout}, first: stage},
		{name: "server signing", first: command{Op: opPutServerSigning, ServerSigning: &ServerSigningWrite{Signing: ServerSigning{Sealed: []byte("sealed-1"), SinceUnixNano: 100}}}},
		{name: "gateway keys", first: command{Op: opPutGatewayKeys, StampUnixNano: 1, GatewayKeys: gwKeys(3, "b", "a")},
			retry: ptrCmd(command{Op: opPutGatewayKeys, StampUnixNano: 2, GatewayKeys: gwKeys(3, "a", "b")})},
		{name: "sign-in proposal", first: propose},
		{name: "sign-in approval", setup: []command{propose}, first: approve},
		{name: "sub-CA renewal", first: command{Op: opSubCARenewal, StampUnixNano: 1, SubCARenewal: &subCA}},
		{name: "cell generation", first: genChangeCmd(genBoot(genID('a')))},
		{name: "operator version", first: command{Op: opSetOperatorVersion, StampUnixNano: 1, OperatorVersion: &OperatorVersionRecord{Version: "v0.7.0"}}},
		{name: "failover reassign", setup: []command{place},
			first: command{Op: opReassign, SandboxID: "sb-a", OwnerNodeID: "w2", ExpectedIncarnationID: "inc-a", ReassignCause: reassignCauseFailover}},
		{name: "run states", setup: []command{place}, first: command{Op: opSetRunStates, RunStates: []RunStateReport{runReport("sb-a", "w1", "inc-a", RunStateSuspended)}}},
		{name: "API token", first: command{Op: opPutAPIToken, StampUnixNano: 1, APIToken: &apiTok}},
		{name: "join token", first: putTokenCmd(joinTok, stamp)},
		{name: "join", setup: []command{putTokenCmd(joinTok, stamp)}, first: admitCmd(joinTok.ID, "wkr-1", JoinRoleWorker, testKey("wkr-1"), stamp)},
		{name: "join by certificate", first: certAdmitCmd("wkr-2", JoinRoleWorker, testKey("wkr-2"), stamp)},
		{name: "adoption", first: command{Op: opAdoptNodes, StampUnixNano: stamp, JoinAdopt: &JoinAdoptCommand{Nodes: []AdmittedNode{
			{NodeID: "srv-1", Role: JoinRoleServer, KeyHash: testKey("srv-1")}}}}},
		{name: "rekey", setup: []command{putTokenCmd(joinTok, stamp), admitCmd(joinTok.ID, "wkr-1", JoinRoleWorker, testKey("k1"), stamp)},
			first: command{Op: opRekeyNode, StampUnixNano: stamp + 1, JoinRekey: &JoinRekeyCommand{NodeID: "wkr-1", OldKeyHash: testKey("k1"), NewKeyHash: testKey("k1b"), NotAfterUnixNano: stamp + 100}}},
		{name: "artifact epoch", first: command{Op: opAllocateArtifactEpoch, ArtifactKind: "template", NodeID: "w1", ArtifactHolder: "h"}},
		{name: "brake release", setup: []command{setBrakeCmd(true, BrakeReasonShare, alT0)}, first: releaseBrakeCmd("ravi", "zone lost", alT0)},
		{name: "create control", first: ccCmd(0, true, "db migration", nil)},
		{name: "create control conflict", first: ccCmd(0, true, "db migration", nil), retry: ptrCmd(ccCmd(0, true, "another reason", nil))},
		{name: "cut-off share issue", setup: []command{grant}, first: cutoff(opIssueCutoffShare, 1, 0)},
		{name: "cut-off share ack", setup: []command{grant, cutoff(opIssueCutoffShare, 1, 0)}, first: cutoff(opAckCutoffShare, 1, 2)},
		{name: "cut-off share expiry", setup: []command{grant, cutoff(opIssueCutoffShare, 1, 0)}, first: cutoff(opExpireCutoffShare, 1, 2)},
		{name: "cut-off window open", first: window(cutoffWindowOpen, cutoffOpenMissedSync)},
		// The owner's confirm of a restored row (restore_holds.go): the
		// repeat finds the version moved and rewrites nothing.
		{name: "restored confirm", setup: []command{place, genChangeCmd(genBoot(genID('a'))), genChangeCmd(genRestore(genID('b'), genID('a'), 1))},
			first: restoredConfirmCmd("w1", genID('b'), RestoredPlacementRow{SandboxID: "sb-a", IncarnationID: "inc-a", Version: 1})},
		{name: "cut-off window close refused", setup: []command{grant, cutoff(opIssueCutoffShare, 1, 0), cutoff(opExpireCutoffShare, 1, 2)},
			first: cutoff(opIssueCutoffShare, 2, 0), retry: ptrCmd(window(cutoffWindowClose, ""))},
		// Ops that answer only nil: the apply's applyUnchanged mark is the
		// "nothing changed" (#2098 R3-2). Each is a route's whole write.
		{name: "team quota delete", setup: []command{quotaPut}, first: command{Op: opDeleteTeamQuota, TeamQuota: &TeamQuotaRecord{Team: "risk"}}, nilAnswer: true},
		{name: "warm pool delete", setup: []command{poolPut}, first: command{Op: opDeleteWarmPool, WarmPool: &WarmPoolRecord{Image: "python:3.12"}}, nilAnswer: true},
		{name: "API token delete", setup: []command{tokenPut}, first: command{Op: opDeleteAPIToken, APITokenID: apiTok.ID}, nilAnswer: true},
		{name: "identity role delete", setup: []command{rolePut}, first: command{Op: opDeleteIdentityRole, IdentityRole: &IdentityRoleRecord{Owner: "team:payments", Tag: "deploy"}}, nilAnswer: true},
		{name: "join token delete", setup: []command{putTokenCmd(joinTok, stamp)}, first: command{Op: opDeleteJoinToken, JoinTokenID: joinTok.ID}, nilAnswer: true},
		{name: "drain", first: drain(true, false), nilAnswer: true},
		{name: "uncordon", setup: []command{drain(true, false)}, first: drain(false, false), nilAnswer: true},
		// The rollout's uncordon of a deleted node it found cordoned: the
		// cordon stays, so the write changes nothing. The applier's active
		// version (the action-log gate) is past rolloutCordonFSMOpsVersion,
		// here and in the next row.
		{name: "rollout uncordon of a deleted node", setup: []command{denyCmd("w1", 2)},
			first: drain(true, false), retry: ptrCmd(drain(false, true)), nilAnswer: true},
		// The operator's cordon of a node only the rollout drained: the
		// drain mark stays, but the node now stays cordoned after its step
		// (WasCordoned), so the cordon is logged once (#2149 review P3-1).
		{name: "operator cordon of a node the rollout drained", setup: []command{
			applyCmd("r1", "v0.7.1", &RolloutNodeRecord{NodeID: "w1", Tier: rolloutTierWorker, State: upgradewire.NodePending, Order: 1}), drain(true, true)},
			first: drain(true, false), nilAnswer: true},
		// The token uncarry: a retry, or ids already lifted, lifts nothing;
		// the first lift in a new cell generation is a new record.
		{name: "token uncarry", setup: []command{genChangeCmd(genBoot(genID('a')))}, first: uncarryCmd(genID('a'), false, "tok_1"), nilAnswer: true},
		{name: "token uncarry of ids already lifted", setup: []command{genChangeCmd(genBoot(genID('a'))), uncarryCmd(genID('a'), false, "tok_1")},
			first: uncarryCmd(genID('a'), false, "tok_2"), retry: ptrCmd(uncarryCmd(genID('a'), false, "tok_2", "tok_1")), nilAnswer: true},
		{name: "token uncarry all after ids", setup: []command{genChangeCmd(genBoot(genID('a'))), uncarryCmd(genID('a'), false, "tok_1")},
			first: uncarryCmd(genID('a'), true), retry: ptrCmd(uncarryCmd(genID('a'), false, "tok_1")), nilAnswer: true},
		{name: "token uncarry in a new cell generation", setup: []command{genChangeCmd(genBoot(genID('a'))), uncarryCmd(genID('a'), false, "tok_1"),
			genChangeCmd(genRestore(genID('b'), genID('a'), 1))}, first: uncarryCmd(genID('b'), false, "tok_1"), nilAnswer: true},
		// From applyFixesFSMOpsVersion a place sent again after its answer
		// was lost writes the row it finds, with its spec or without
		// (#2608, fsm_apply_fixes.go).
		{name: "place retry", setup: []command{toApplyFixes}, first: placeAgain, nilAnswer: true},
		{name: "place retry with no spec", setup: []command{toApplyFixes}, first: placeAgain, retry: ptrCmd(placeBare), nilAnswer: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newALApplier(t)
			for _, c := range tc.setup {
				if err := asApplyErr(a.apply(c)); err != nil {
					t.Fatalf("setup %d: %v", c.Op, err)
				}
			}
			stamped := func(c command, action string) command {
				c.ActionLogStamp = &ActionLogEvent{Action: action, Actor: "Ravi at Aerol", ActorKind: "fleet_ticket", At: alT0}
				return c
			}
			if res := a.apply(stamped(tc.first, "first")); asApplyErr(res) != nil {
				t.Fatalf("first: %v", res)
			} else if u, ok := res.(actionLogUnchanged); ok && u.unchangedForActionLog() {
				t.Fatalf("first answered no change: %+v", res)
			}
			if n := alActionCount(a, "first"); n != 1 {
				t.Fatalf("first wrote %d events, want 1", n)
			}
			retry := tc.first
			if tc.retry != nil {
				retry = *tc.retry
			}
			res := a.apply(stamped(retry, "retry"))
			if err := asApplyErr(res); err != nil {
				t.Fatalf("retry failed (%v): the row must test a no-change answer", err)
			}
			if tc.nilAnswer {
				if res != nil {
					t.Fatalf("retry answered %T %+v, want nil", res, res)
				}
			} else if u, ok := res.(actionLogUnchanged); !ok || !u.unchangedForActionLog() {
				t.Fatalf("retry answered %T %+v, want a no-change answer", res, res)
			}
			if n := alActionCount(a, "retry"); n != 0 {
				t.Fatalf("retry wrote %d events, want none", n)
			}
		})
	}
}

func ptrCmd(c command) *command { return &c }

func alActionCount(a *alApplier, action string) int {
	n := 0
	for _, e := range a.page().Events {
		if e.Action == action {
			n++
		}
	}
	return n
}

// actionLogOpAnswers is, for every op, a value of each type its apply can
// answer besides nil and an error. An op listed with none answers only nil
// or an error; an apply of it that changed nothing it names (a delete of an
// entry that is not there) sets the FSM's applyUnchanged mark and writes no
// event, and every other apply of it that does not fail writes its stamp's
// event. TestActionLogNoChangeWritesNoEvent has a nilAnswer row for each op
// a route's call writes alone.
// TestActionLogNoChangeRuleCoversEveryOp fails on an op not listed here.
var actionLogOpAnswers = map[string][]any{
	"opPlace": nil, "opDelete": nil, "opUpsertSpec": nil, "opAddExposedPort": nil, "opRemoveExposedPort": nil,
	"opReserve": nil, "opCancelReserve": nil, "opSetNodeDrainState": nil, "opOrphanOwner": nil, "opClaimOrphan": nil,
	"opReserveBatch": nil, "opAddCustomDomain": nil, "opRemoveCustomDomain": nil, "opUpsertVolume": nil,
	"opDeleteVolume": nil, "opPutVolumeAttach": nil, "opDeleteVolumeAttach": nil, "opPruneAuditACL": nil,
	"opUpdateSecretRecipients": nil, "opBeginDelete": nil, "opRetireNodeStorage": nil, "opRevokeNodeStorage": nil,
	"opPublishArtifactCatalog": nil, "opReportStorageObligations": nil, "opDeleteEgressProfile": nil,
	"opRegisterSnapshotNode": nil, "opForgetSnapshotNode": nil, "opDeleteWarmPool": nil,
	"opDeleteIdentityRole": nil, "opDeleteTeamQuota": nil, "opAckVolumeReclaim": nil, "opClaimVolumeReclaim": nil,
	"opDeleteJoinToken": nil, "opMoveHandoff": nil, "opRecordMoveAudit": nil, "opSetBrake": nil,

	"opReassign":              {reassignApplyResult{}},
	"opAllocateArtifactEpoch": {artifactEpochApplyResult{}},
	"opPutEgressProfile":      {egressProfileApplyResult{}},
	"opPutAPIToken":           {apiTokenApplyResult{}},
	"opPutWarmPool":           {warmPoolApplyResult{}},
	"opPutIdentityKeys":       {identityKeysApplyResult{}},
	"opPutIdentityRole":       {identityRoleApplyResult{}},
	"opPutTeamQuota":          {teamQuotaApplyResult{}},
	"opDenyNode":              {nodeDenyApplyResult{}},
	"opPutJoinToken":          {joinTokenApplyResult{}},
	"opAdmitNode":             {JoinAdmitResult{}},
	"opAdmitNodeByCert":       {JoinAdmitResult{}},
	"opAdoptNodes":            {JoinAdoptResult{}},
	"opRekeyNode":             {rekeyApplyResult{}},
	"opSetActiveVersion":      {activeVersionApplyResult{}},
	"opRolloutCommand":        {rolloutApplyResult{}},
	"opRolloutNode":           {rolloutApplyResult{}},
	"opSetRunStates":          {RunStateWriteResponse{}},
	"opSetKubeWarmDepths":     {kubeWarmApplyResult{}},
	"opPutServerSigning":      {serverSigningApplyResult{}},
	"opReleaseBrake":          {brakeReleaseApplyResult{}},
	"opPutGatewayKeys":        {gatewayKeysApplyResult{}},
	"opSignInProposal":        {signInApplyResult{}},
	"opApproveSignIn":         {signInApplyResult{}},
	"opSetOperatorVersion":    {operatorVersionApplyResult{}},
	"opSubCARenewal":          {subCARenewalApplyResult{}},
	"opSetCellGeneration":     {cellGenerationApplyResult{}},
	"opSetCreateControl":      {createControlApplyResult{}},
	"opIssueCutoffShare":      {cutoffShareApplyResult{}}, "opAckCutoffShare": {cutoffShareApplyResult{}},
	"opExpireCutoffShare": {cutoffShareApplyResult{}}, "opCutoffWindow": {cutoffWindowApplyResult{}},
	"opRegisterCutoff": {CutoffRegisterResult{}},

	// The token uncarry answers nil or an error (fsm_token_uncarry.go).
	"opUncarryAPITokens": nil,
	// The owner's confirm of its restored rows (restore_holds.go).
	"opConfirmRestoredPlacements": {RestoredConfirmResult{}},
	// A node's held list after a restore (restore_hold_reports.go).
	"opReportRestoreHolds": {RestoreHoldReportResult{}},
	// The admin's end of a frozen row's freeze (unplaced_decide.go).
	"opAdminEndFreeze": {AdminEndFreezeResult{}},
	// A node's word that its copies of deleted lifetimes are gone
	// (delete_proof_await.go).
	"opConfirmDestroyed": {DestroyedConfirmResult{}},
	// A token's first use answers the record it wrote; a token gone or
	// already used answers nil and sets applyUnchanged
	// (fsm_token_first_use.go).
	"opMarkAPITokenFirstUse": {apiTokenApplyResult{}},
	// A revoke that ended a pending renewal names it; every other delete
	// answers nil, as before the gate (fsm_tokens.go).
	"opDeleteAPIToken": {apiTokenApplyResult{}},

	// A stamp on opActionLog is never read (recordStampedActionLocked):
	// the entry is the event.
	"opActionLog": nil,
}

// actionLogAlwaysAChange is each answer type with no "nothing changed"
// case, and why.
var actionLogAlwaysAChange = map[string]string{
	"identityKeysApplyResult": "a compare-and-set on the key set's generation: a retry of the same write is refused, as an error",
}

// The guard on the no-change rule. Every op is listed in
// actionLogOpAnswers; every answer type either implements
// actionLogUnchanged or is in actionLogAlwaysAChange, and one with a field
// that says "nothing changed" must implement it.
//
// The replay rule this guards (see actionLogUnchanged): whether an op's
// answer writes its stamp's event is fixed from the version where a stamp
// can first ride the op, actionLogFSMOpsVersion for every op here. A new op
// decides when it is added. Changing an existing op's answer later needs a
// new FSM gate, or servers on two builds past the gate would write
// different outboxes.
func TestActionLogNoChangeRuleCoversEveryOp(t *testing.T) {
	ops, resultTypes := actionLogScanFSM(t)
	for _, op := range ops {
		if _, ok := actionLogOpAnswers[op]; !ok {
			t.Errorf("%s is not in actionLogOpAnswers: list what its apply answers besides nil and an error", op)
		}
	}
	known := map[string]bool{}
	for _, op := range ops {
		known[op] = true
	}
	listed := map[string]bool{}
	for op, answers := range actionLogOpAnswers {
		if !known[op] {
			t.Errorf("actionLogOpAnswers lists %s, which is not an op", op)
		}
		for _, v := range answers {
			rt := reflect.TypeOf(v)
			listed[rt.Name()] = true
			_, says := v.(actionLogUnchanged)
			reason, always := actionLogAlwaysAChange[rt.Name()]
			switch {
			case says && always:
				t.Errorf("%s implements actionLogUnchanged and is in actionLogAlwaysAChange (%s)", rt.Name(), reason)
			case !says && !always:
				t.Errorf("%s (%s) neither implements actionLogUnchanged nor is in actionLogAlwaysAChange", rt.Name(), op)
			case !says:
				for _, f := range []string{"Changed", "Retry", "Replay", "Refused", "Skipped", "Applied"} {
					if _, has := rt.FieldByName(f); has {
						t.Errorf("%s has %s, an answer that can say nothing changed, but does not implement actionLogUnchanged", rt.Name(), f)
					}
				}
			}
		}
	}
	for name := range actionLogAlwaysAChange {
		if !listed[name] {
			t.Errorf("actionLogAlwaysAChange lists %s, which no op answers", name)
		}
	}
	for _, name := range resultTypes {
		if !listed[name] {
			t.Errorf("%s is an apply result type but no op in actionLogOpAnswers answers it", name)
		}
	}
}

// actionLogScanFSM reads this package's source for every opCode constant,
// every type named *ApplyResult, and every type an apply method returns as
// a composite literal.
func actionLogScanFSM(t *testing.T) (ops, resultTypes []string) {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	types := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.ValueSpec:
						if id, ok := s.Type.(*ast.Ident); ok && id.Name == "opCode" {
							for _, n := range s.Names {
								ops = append(ops, n.Name)
							}
						}
					case *ast.TypeSpec:
						if strings.HasSuffix(s.Name.Name, "ApplyResult") {
							types[s.Name.Name] = true
						}
					}
				}
			case *ast.FuncDecl:
				if d.Recv == nil || d.Body == nil || !strings.HasPrefix(d.Name.Name, "apply") || !actionLogOnFSM(d) {
					continue
				}
				ast.Inspect(d.Body, func(n ast.Node) bool {
					if _, ok := n.(*ast.FuncLit); ok {
						return false
					}
					ret, ok := n.(*ast.ReturnStmt)
					if !ok {
						return true
					}
					for _, r := range ret.Results {
						if cl, ok := r.(*ast.CompositeLit); ok {
							if id, ok := cl.Type.(*ast.Ident); ok {
								types[id.Name] = true
							}
						}
					}
					return true
				})
			}
		}
	}
	for n := range types {
		resultTypes = append(resultTypes, n)
	}
	sort.Strings(ops)
	sort.Strings(resultTypes)
	if len(ops) < 60 {
		t.Fatalf("found %d ops; the scan is broken", len(ops))
	}
	return ops, resultTypes
}

func actionLogOnFSM(d *ast.FuncDecl) bool {
	if len(d.Recv.List) != 1 {
		return false
	}
	star, ok := d.Recv.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	id, ok := star.X.(*ast.Ident)
	return ok && id.Name == "placementFSM"
}
