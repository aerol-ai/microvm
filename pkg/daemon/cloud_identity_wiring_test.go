package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
)

type fakeIdentityBootstrapper struct {
	failures int
	calls    int
	err      error
}

func (f *fakeIdentityBootstrapper) EnsureIdentityKeysReady(context.Context) error {
	f.calls++
	if f.err != nil {
		return f.err
	}
	if f.calls <= f.failures {
		return errors.New("no leader yet")
	}
	return nil
}

func TestBootstrapCloudIdentity(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	for _, tc := range []struct {
		name      string
		failures  int
		want      bool
		wantCalls int
	}{
		{"ready at once", 0, true, 1},
		{"ready after a leader election", 2, true, 3},
		{"never ready: the latch is left for the first caller", 100, false, cloudIdentityBootAttempts},
	} {
		f := &fakeIdentityBootstrapper{failures: tc.failures}
		if got := bootstrapCloudIdentity(ctx, f, logger, time.Microsecond); got != tc.want || f.calls != tc.wantCalls {
			t.Errorf("%s: ready=%v calls=%d, want %v %d", tc.name, got, f.calls, tc.want, tc.wantCalls)
		}
	}
	// A remote cell's node: the gateways keep the keys, so one call
	// settles it and nothing waits.
	remote := &fakeIdentityBootstrapper{err: fmt.Errorf("wrapped: %w", service.ErrIdentityAtGateways)}
	if !bootstrapCloudIdentity(ctx, remote, logger, time.Microsecond) || remote.calls != 1 {
		t.Fatalf("a remote cell's node kept trying: calls=%d", remote.calls)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	f := &fakeIdentityBootstrapper{failures: 100}
	if bootstrapCloudIdentity(cancelled, f, logger, time.Hour) || f.calls != 1 {
		t.Fatalf("a cancelled boot kept trying: calls=%d", f.calls)
	}
}

func TestWireCloudIdentityOffStartsNothing(t *testing.T) {
	// With no issuer URL nothing is touched, so a nil service is safe.
	wireCloudIdentity(context.Background(), config.Config{}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
}
