package models

import (
	"errors"
	"fmt"
	"time"
)

// ErrGuestAgentTimeout marks a VM whose guest agent did not answer within
// the node's handshake timeout (SB_FIRECRACKER_HANDSHAKE_TIMEOUT) while the
// caller still waited. The API answers 500, with words that name the
// setting (apihttp.Classify): the request was not bad, the node knows the
// call failed and undid it, and an operator on a slow host can raise the
// setting (issue #1499). GuestAgentTimeoutError carries it.
var ErrGuestAgentTimeout = errors.New("the guest agent did not answer in time")

// GuestAgentTimeoutError is ErrGuestAgentTimeout with the time that ran
// out and the handshake's own error.
type GuestAgentTimeoutError struct {
	// Limit is the handshake timeout that ran out.
	Limit time.Duration
	// Err is the last dial or read error. It can name host paths (the
	// VM's jail), so it goes to the node's log, never into an API answer.
	Err error
}

// Error is the handshake's error, then Hint: the line the node logs.
func (e *GuestAgentTimeoutError) Error() string {
	if e.Err == nil {
		return e.Hint()
	}
	return e.Err.Error() + "; " + e.Hint()
}

// Hint says how long the node waited and which setting to raise. It is all
// this server's own words, so the API can send it whole.
func (e *GuestAgentTimeoutError) Hint() string {
	return fmt.Sprintf("the guest agent did not answer within %s: raise SB_FIRECRACKER_HANDSHAKE_TIMEOUT for slow hosts, such as a server that runs inside another VM (nested KVM)", e.Limit)
}

// Unwrap keeps the handshake's error in the chain, so a timeout still
// matches context.DeadlineExceeded (or os.ErrDeadlineExceeded): the create
// metrics count it as "timeout".
func (e *GuestAgentTimeoutError) Unwrap() error { return e.Err }

// Is makes errors.Is(err, ErrGuestAgentTimeout) hold.
func (e *GuestAgentTimeoutError) Is(target error) bool { return target == ErrGuestAgentTimeout }
