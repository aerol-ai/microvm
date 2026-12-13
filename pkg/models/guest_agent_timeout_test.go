package models

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"
)

// GuestAgentTimeoutError logs the handshake's error with the hint after it,
// keeps that error's chain (the create metrics count a timeout by
// context.DeadlineExceeded), and matches ErrGuestAgentTimeout however deep
// it is wrapped.
func TestGuestAgentTimeoutError(t *testing.T) {
	const hint = "the guest agent did not answer within 300ms: raise SB_FIRECRACKER_HANDSHAKE_TIMEOUT for slow hosts, such as a server that runs inside another VM (nested KVM)"
	dial := fmt.Errorf("vsock dial cid=3 port=1024: %w (last error: EOF)", context.DeadlineExceeded)
	read := fmt.Errorf("vsock read: %w", os.ErrDeadlineExceeded)
	for _, tc := range []struct {
		name     string
		err      *GuestAgentTimeoutError
		wantText string
		wantIs   error
	}{
		{name: "the dial loop ran out", err: &GuestAgentTimeoutError{Limit: 300 * time.Millisecond, Err: dial},
			wantText: dial.Error() + "; " + hint, wantIs: context.DeadlineExceeded},
		{name: "the ping read ran out", err: &GuestAgentTimeoutError{Limit: 300 * time.Millisecond, Err: read},
			wantText: read.Error() + "; " + hint, wantIs: os.ErrDeadlineExceeded},
		{name: "no error to wrap", err: &GuestAgentTimeoutError{Limit: 300 * time.Millisecond},
			wantText: hint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Hint(); got != hint {
				t.Fatalf("Hint() = %q, want %q", got, hint)
			}
			if got := tc.err.Error(); got != tc.wantText {
				t.Fatalf("Error() = %q, want %q", got, tc.wantText)
			}
			wrapped := fmt.Errorf("firecracker runtime: vsock handshake: %w", tc.err)
			if !errors.Is(wrapped, ErrGuestAgentTimeout) {
				t.Fatalf("errors.Is(%v, ErrGuestAgentTimeout) = false", wrapped)
			}
			if tc.wantIs != nil && !errors.Is(wrapped, tc.wantIs) {
				t.Fatalf("errors.Is(%v, %v) = false, want the handshake's chain kept", wrapped, tc.wantIs)
			}
			if got, ok := errors.AsType[*GuestAgentTimeoutError](wrapped); !ok || got.Limit != 300*time.Millisecond {
				t.Fatalf("errors.AsType = %v, %v; want the error with its limit", got, ok)
			}
		})
	}
	if errors.Is(context.DeadlineExceeded, ErrGuestAgentTimeout) {
		t.Fatal("a bare deadline matches ErrGuestAgentTimeout")
	}
}
