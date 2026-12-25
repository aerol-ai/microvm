package cluster

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// The routes of a split cell's sign-in state (fsm_signin.go), on the
// cell's servers. GET is the feed a gateway reads; POST approve is a
// gateway's write of an approval it signed and kept in its Secret
// (pkg/api/v1 signin.go).
const (
	PublicInternalSignInPath        = "/v1/cluster/internal/signin"
	PublicInternalSignInApprovePath = "/v1/cluster/internal/signin/approve"
)

// SignInCurrentParam, set to 1 on the feed, asks for the current file
// alone. Every gateway reads it each signing pass, and the proposals can
// hold several files of up to identity.MaxFileBytes each. A server of a
// build before #2168 ignores it and sends the proposals too.
const SignInCurrentParam = "current"

// signInRefusals gives each refused write its status. A status alone does
// not name the sentinel (two share 404, four share 409), so the caller
// restores it from the message, which carries the sentinel's text
// (signInRefusal).
var signInRefusals = []struct {
	err    error
	status int
}{
	{ErrSignInOff, http.StatusNotFound},
	{ErrSignInInvalid, http.StatusBadRequest},
	{ErrSignInUnknown, http.StatusNotFound},
	{ErrSignInExpired, http.StatusGone},
	{ErrSignInStale, http.StatusConflict},
	{ErrSignInMismatch, http.StatusConflict},
	{ErrSignInProposalExists, http.StatusConflict},
	{ErrSignInTooMany, http.StatusConflict},
}

// SignInWriteStatus is the status a route answers a refused sign-in write
// with. What a retry, here or on another server, may fix (a lost leader,
// an older server, a timeout) is 503.
func SignInWriteStatus(err error) int {
	for _, r := range signInRefusals {
		if errors.Is(err, r.err) {
			return r.status
		}
	}
	return http.StatusServiceUnavailable
}

// signInRefusal turns a route's refusal back into its sentinel, so the
// gateway acts on ErrSignInStale and the rest the same on either side of
// the hop. Anything else is returned as it came.
func signInRefusal(err error) error {
	var se statusError
	if !errors.As(err, &se) {
		return err
	}
	for _, r := range signInRefusals {
		if se.status == r.status && strings.Contains(se.message, r.err.Error()) {
			return fmt.Errorf("%w: %v", r.err, err)
		}
	}
	return err
}

// PublishSignInApproval has the leader take an approval this gateway
// signed and wrote to its Secret. It goes only to servers that prove
// their role (doServerJSON), and is tried on the next server until the
// leader takes it. It answers the current file, or the cell's refusal as
// its sentinel (ErrSignInStale and the rest).
func (a *Agent) PublishSignInApproval(ctx context.Context, w SignInApproveWrite) (*SignInFile, error) {
	var out SignInFile
	if err := a.doServerJSON(ctx, http.MethodPost, PublicInternalSignInApprovePath, w, &out); err != nil {
		return nil, signInRefusal(err)
	}
	return &out, nil
}

// FetchSignIn reads the feed from the first server that answers. A server
// that lags a little may hold an older version; a gateway keeps the
// highest version it has checked, from any source, and never goes back.
func (a *Agent) FetchSignIn(ctx context.Context) (SignInState, error) {
	var out SignInState
	if err := a.doServerJSON(ctx, http.MethodGet, PublicInternalSignInPath, nil, &out); err != nil {
		return SignInState{}, signInRefusal(err)
	}
	return out, nil
}

// FetchSignInCurrent reads the current approved file alone, nil when the
// cell holds none, from the first server that answers (as FetchSignIn).
func (a *Agent) FetchSignInCurrent(ctx context.Context) (*SignInFile, error) {
	var out SignInState
	if err := a.doServerJSON(ctx, http.MethodGet, PublicInternalSignInPath+"?"+SignInCurrentParam+"=1", nil, &out); err != nil {
		return nil, signInRefusal(err)
	}
	return out.Current, nil
}
