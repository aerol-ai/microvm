package cluster

import (
	"errors"
	"fmt"

	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// The orchestrator sub-CA's renewal, replicated (plans/managed-sandbox-
// plane.md Phase 5 item 3, ER20; pkg/subcawire has the flow). One record
// per cell: the open renewal, or the last one. Three steps move it, each
// an opSubCARenewal entry:
//
//	request   none or installed ─► pending (CSR, current certificate)
//	sign      pending ─► signed (the customer's root signed it)
//	installed signed ─► installed (the cell's issuer signs with it)
//
// Every step is safe to apply twice: the same step on the same renewal
// changes nothing, so a retried proposal or a replayed log writes the same
// record. The leader checks the certificates before it proposes
// (subca_renewal.go); the apply checks only what the record needs, so it
// stays a pure function of the entry and the record on every replica.

const (
	// opSubCARenewal moves the sub-CA renewal one step.
	opSubCARenewal opCode = 63

	// subCARenewalFSMOpsVersion is the build that applies opSubCARenewal.
	// The next free number on main; it moves up if another version lands
	// first (TestFSMOpsVersionGatesAreUnique).
	subCARenewalFSMOpsVersion = 34
)

// Steps of opSubCARenewal.
const (
	subCAStepRequest   = "request"
	subCAStepSign      = "sign"
	subCAStepInstalled = "installed"
)

// SubCARenewalStep is opSubCARenewal's payload. A request carries the CSR
// and the current certificate; sign carries the certificate; installed
// only the ID.
type SubCARenewalStep struct {
	Step        string `json:"step"`
	ID          string `json:"id"`
	CSR         string `json:"csr,omitempty"`
	Current     string `json:"current,omitempty"`
	Certificate string `json:"certificate,omitempty"`
}

// subCARenewalApplyResult is the leader FSM's answer: the record after the
// entry, and whether the entry moved it.
type subCARenewalApplyResult struct {
	Record  subcawire.Renewal
	Changed bool
}

// errSubCARenewal is a step the record cannot take: the apply refuses it
// the same way on every replica.
var errSubCARenewal = errors.New("placementFSM: opSubCARenewal")

func (f *placementFSM) applySubCARenewalLocked(cmd command) (any, error) {
	in := cmd.SubCARenewal
	if in == nil || in.ID == "" {
		return nil, fmt.Errorf("%w: needs a renewal ID", errSubCARenewal)
	}
	cur := f.subCARenewal
	same := cur != nil && cur.ID == in.ID
	switch in.Step {
	case subCAStepRequest:
		if in.CSR == "" || in.Current == "" {
			return nil, fmt.Errorf("%w: a request needs the CSR and the current certificate", errSubCARenewal)
		}
		// An open renewal stays the one: the same request again, or
		// another while it is open, changes nothing and answers it.
		if cur != nil && cur.State() != subcawire.StateInstalled {
			return subCARenewalApplyResult{Record: *cur}, nil
		}
		if same {
			// The installed renewal's own request, replayed.
			return subCARenewalApplyResult{Record: *cur}, nil
		}
		f.subCARenewal = &subcawire.Renewal{ID: in.ID, CSR: in.CSR, Current: in.Current, RequestedAt: cmd.StampUnixNano}
	case subCAStepSign:
		if in.Certificate == "" {
			return nil, fmt.Errorf("%w: sign needs the certificate", errSubCARenewal)
		}
		if !same {
			return nil, fmt.Errorf("%w: no renewal %s is open", errSubCARenewal, in.ID)
		}
		if cur.Certificate == in.Certificate {
			return subCARenewalApplyResult{Record: *cur}, nil
		}
		if cur.Certificate != "" {
			return nil, fmt.Errorf("%w: renewal %s is already signed with another certificate", errSubCARenewal, in.ID)
		}
		next := *cur
		next.Certificate, next.SignedAt = in.Certificate, cmd.StampUnixNano
		f.subCARenewal = &next
	case subCAStepInstalled:
		if !same || cur.Certificate == "" {
			return nil, fmt.Errorf("%w: no signed renewal %s", errSubCARenewal, in.ID)
		}
		if cur.InstalledAt != 0 {
			return subCARenewalApplyResult{Record: *cur}, nil
		}
		next := *cur
		next.InstalledAt = cmd.StampUnixNano
		f.subCARenewal = &next
	default:
		return nil, fmt.Errorf("%w: unknown step %q", errSubCARenewal, in.Step)
	}
	return subCARenewalApplyResult{Record: *f.subCARenewal, Changed: true}, nil
}

// subCARenewalView returns a copy of the record, or nil.
func (f *placementFSM) subCARenewalView() *subcawire.Renewal {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return cloneSubCARenewal(f.subCARenewal)
}

// restoreSubCARenewalLocked takes the record from a snapshot; an older
// snapshot has none.
func (f *placementFSM) restoreSubCARenewalLocked(r *subcawire.Renewal) {
	f.subCARenewal = nil
	if r != nil && r.ID != "" {
		f.subCARenewal = cloneSubCARenewal(r)
	}
}

func cloneSubCARenewal(r *subcawire.Renewal) *subcawire.Renewal {
	if r == nil {
		return nil
	}
	cp := *r
	return &cp
}
