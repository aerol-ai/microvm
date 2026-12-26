package cluster

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/aerol-ai/microvm/internal/identity"
)

// The console's proposal of a new identity file, on the leader of a split
// cell (plan Phase 4i, #2168 part 1). The route (pkg/api/v1
// signin_console.go) is Aerol's on a remote cell: a fleet ticket, the
// cell's PAT or its operator token. ProposeSignIn checks the proposal's
// shape, as the apply does; this checks the file too, before the log, so
// a file no gateway could approve takes no room among the
// MaxSignInProposals that wait.
//
// None of it is a trust check. The customer's gateways run the same checks
// and more before an admin may approve (internal/service
// identity_approval.go proposalChecks), and every data node again before it
// uses a file (internal/identity approved_file.go). It reads no FSM rule,
// so it needs no gate: a refusal adds nothing to the log.

// ProposeSignInFile puts a console proposal after the file checks below,
// and answers it as ProposeSignIn does. A withdraw has no file and goes
// straight to ProposeSignIn.
func (c *Cluster) ProposeSignInFile(ctx context.Context, w SignInProposalWrite) (*SignInProposal, error) {
	if !c.ServesLink() {
		return nil, ErrSignInOff
	}
	if !w.Withdraw && checkSignInProposal(&w) == nil {
		var cur *SignInFile
		if c.fsm != nil {
			cur = c.fsm.signInView().Current
		}
		if err := checkProposedFile(w, cur); err != nil {
			return nil, err
		}
	}
	return c.ProposeSignIn(ctx, w)
}

// checkProposedFile refuses a file a gateway would never approve:
//   - a control or invisible character, or bytes that are not UTF-8
//     (identity.HiddenRune): what the customer's admin reads could differ
//     from the file;
//   - a file that does not parse as an identity file;
//   - a jwks_file the base version does not hold as it is
//     (identity.JWKSFileChanges): the customer cannot see the keys a path
//     points at, so a console change may keep one and never add or change
//     one (#2168 decision 2).
//
// The jwks_file rule needs the base's file, which the cell holds only as
// its current version. So it runs when the proposal names the current
// version. At base 0 the base is the install Helm file, which only the
// gateways and the nodes read; they check it there. Any other base is
// refused by the apply as stale or past the current version, or answered
// as a retry of what it stored, and a retry must keep that answer after
// the current version moved on.
func checkProposedFile(w SignInProposalWrite, cur *SignInFile) error {
	if r, line, found := identity.HiddenRune(w.Content); found {
		if r == utf8.RuneError {
			return fmt.Errorf("%w: line %d of the file holds bytes that are not UTF-8", ErrSignInInvalid, line)
		}
		return fmt.Errorf("%w: line %d of the file holds %U, a control or invisible character: no gateway approves it", ErrSignInInvalid, line, r)
	}
	next, err := identity.Parse(w.Content)
	if err != nil {
		return fmt.Errorf("%w: the file does not parse: %v", ErrSignInInvalid, err)
	}
	if cur == nil || cur.Version == 0 || w.BaseVersion != cur.Version {
		return nil
	}
	// A current file this build cannot parse holds no jwks_file it can
	// read, so every jwks_file of the proposal counts as new.
	prev, _ := identity.Parse(cur.Content)
	if names := identity.JWKSFileChanges(prev, next); len(names) > 0 {
		return fmt.Errorf("%w: the file adds or changes the jwks_file of issuer %s: a console change may not, since the customer cannot see the keys a path points at; the customer sets one in their Helm values",
			ErrSignInInvalid, strings.Join(names, ", "))
	}
	return nil
}
