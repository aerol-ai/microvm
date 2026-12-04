package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/auditlog"
)

func hex96(c string) string { return strings.Repeat(c, 96) }

func TestRecordGuestAttestation(t *testing.T) {
	verified := runtime.GuestAttestation{
		SandboxID: "sb-c1", Owner: "team:acme", Verified: true, Check: "verified",
		PCR0: hex96("a"), PCR16: hex96("b"), PCR17: hex96("c"), PCR18: hex96("d"),
		DocumentSHA256: strings.Repeat("e", 64), Nonce: strings.Repeat("f", 64),
	}
	wantRef := "pcr0=" + hex96("a") + " pcr16=" + hex96("b") + " pcr17=" + hex96("c") + " pcr18=" + hex96("d") +
		" document=sha256:" + strings.Repeat("e", 64) + " nonce=" + strings.Repeat("f", 64)
	for _, tc := range []struct {
		name                       string
		rec                        runtime.GuestAttestation
		result, reason, ref, owner string
	}{
		{name: "verified", rec: verified, result: "success", reason: "verified", ref: wantRef, owner: "team:acme"},
		{name: "refused for a PCR, with what the document claimed", rec: func() runtime.GuestAttestation {
			r := verified
			r.Verified, r.Check = false, "pcr"
			return r
		}(), result: "failure", reason: "pcr", ref: wantRef, owner: "team:acme"},
		{name: "no document: the nonce only", rec: runtime.GuestAttestation{SandboxID: "sb-c1", Check: "no_document", Nonce: strings.Repeat("f", 64)},
			result: "failure", reason: "no_document", ref: "nonce=" + strings.Repeat("f", 64)},
		{name: "the guest failed before anything", rec: runtime.GuestAttestation{SandboxID: "sb-c1", Check: "guest_failed"},
			result: "failure", reason: "guest_failed"},
		{name: "a reason off the list is recorded as error", rec: runtime.GuestAttestation{SandboxID: "sb-c1", Check: "anything\nelse"},
			result: "failure", reason: "error"},
		{name: "verified with another reason is not trusted", rec: runtime.GuestAttestation{SandboxID: "sb-c1", Verified: true, Check: "pcr"},
			result: "failure", reason: "error"},
		{name: "values that are not hex stay out of ref", rec: runtime.GuestAttestation{SandboxID: "sb-c1", Check: "pcr",
			PCR0: "zz", PCR16: "ab cd", PCR18: hex96("A"), Nonce: strings.Repeat("1", 129), DocumentSHA256: "12"},
			result: "failure", reason: "pcr", ref: "document=sha256:12"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit := &memSecretAuditSink{}
			svc := &Service{cluster: cluster.NewNoop("node-a", "", ""), secretAudit: audit}
			svc.RecordGuestAttestation(context.Background(), tc.rec)
			evs := audit.Events()
			if len(evs) != 1 {
				t.Fatalf("recorded %d events", len(evs))
			}
			ev := evs[0]
			if ev.Kind != KindGuestAttestation || ev.SandboxID != "sb-c1" || ev.Result != tc.result || ev.Reason != tc.reason ||
				ev.Ref != tc.ref || ev.OwnerRef != tc.owner || ev.NodeID != "node-a" || ev.Actor != "node-a" || ev.EventID == "" || ev.Time.IsZero() {
				t.Fatalf("event %+v", ev)
			}
			if ev.Caller != nil || ev.Request != nil || ev.IdentityConfig != nil {
				t.Fatalf("a guest_attestation record uses no field newer than the kind: %+v", ev)
			}
		})
	}
}

// Every check's code is on the reason list, so none is recorded as error.
func TestGuestAttestationReasonsCoverEveryCheck(t *testing.T) {
	for _, c := range []string{"verified", "measure_mismatch", "no_document", "guest_failed", "nsm_error", "malformed", "root", "chain",
		"certificate_dates", "signature", "digest", "timestamp", "nonce", "debug_mode", "pcr", "release_refused"} {
		if !guestAttestationReasons[c] {
			t.Errorf("%q is not on the reason list", c)
		}
	}
	if len(guestAttestationReasons) != 16 {
		t.Errorf("the reason list has %d codes; a new one needs a line here and in the docs", len(guestAttestationReasons))
	}
}

// The sandbox's audit identity wins when the service knows it (a start: the
// row exists); a create's pending incarnation is stamped, with the owner the
// guest measured.
func TestRecordGuestAttestationIdentity(t *testing.T) {
	audit := &memSecretAuditSink{}
	svc := &Service{cluster: cluster.NewNoop("node-a", "", ""), secretAudit: audit}
	svc.auditIdentityCache = map[string]auditIdentity{"sb-started": {incarnationID: "inc-row", ownerRef: "team:row", complete: true}}
	svc.pendingAuditIncarnation = map[string]string{"sb-new": "inc-pending"}
	svc.RecordGuestAttestation(context.Background(), runtime.GuestAttestation{SandboxID: "sb-started", Owner: "team:measured", Check: "verified", Verified: true})
	svc.RecordGuestAttestation(context.Background(), runtime.GuestAttestation{SandboxID: "sb-new", Owner: "team:measured", Check: "verified", Verified: true})
	evs := audit.Events()
	if len(evs) != 2 || evs[0].IncarnationID != "inc-row" || evs[0].OwnerRef != "team:row" ||
		evs[1].IncarnationID != "inc-pending" || evs[1].OwnerRef != "team:measured" {
		t.Fatalf("events %+v", evs)
	}
	// No sandbox, no service: nothing, and no panic.
	svc.RecordGuestAttestation(context.Background(), runtime.GuestAttestation{Check: "verified"})
	var nilSvc *Service
	nilSvc.RecordGuestAttestation(context.Background(), runtime.GuestAttestation{SandboxID: "sb-x"})
	if len(audit.Events()) != 2 {
		t.Fatal("recorded a result with no sandbox")
	}
}

// Written by the real file sink, the record chains like any other and the
// auditor's verifier passes the file; and an older build, which knows no
// guest_attestation kind, re-marshals it byte for byte, so its hash holds.
func TestGuestAttestationRecordChains(t *testing.T) {
	dir := t.TempDir()
	sink, err := newFileAuditSinkFrom(dir, fileAuditSinkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{cluster: cluster.NewNoop("node-a", "", ""), secretAudit: sink}
	svc.RecordGuestAttestation(context.Background(), runtime.GuestAttestation{
		SandboxID: "sb-c1", Owner: "team:acme", Verified: true, Check: "verified",
		PCR0: hex96("a"), PCR16: hex96("b"), PCR17: hex96("c"), PCR18: hex96("d"), Nonce: strings.Repeat("f", 64),
	})
	svc.RecordGuestAttestation(context.Background(), runtime.GuestAttestation{SandboxID: "sb-c2", Check: "debug_mode", PCR0: hex96("0")})
	if err := sink.Sync(); err != nil {
		t.Fatal(err)
	}
	sink.Close()
	path := filepath.Join(dir, secretAuditFileName)
	if _, err := scanSecretAuditChain(path); err != nil {
		t.Fatalf("the chain does not verify: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auditlog.ScanChain(bytes.NewReader(raw), auditlog.ScanOptions{}); err != nil {
		t.Fatalf("aerolvm audit verify's scan fails: %v", err)
	}
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for sc.Scan() {
		var ev auditlog.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Kind != KindGuestAttestation {
			continue
		}
		n++
		again, _ := json.Marshal(ev)
		if !bytes.Equal(again, sc.Bytes()) {
			t.Fatalf("a guest_attestation line does not re-marshal byte for byte:\n got %s\nwant %s", again, sc.Bytes())
		}
	}
	if n != 2 {
		t.Fatalf("%d guest_attestation records in the file, want 2", n)
	}
}
