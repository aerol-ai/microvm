package daemon

import (
	"context"
	"reflect"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/pkg/api/ingressproxy"
)

type fakeCertSweeper struct {
	calls []string
	done  func(hostname string)
}

func (f *fakeCertSweeper) AttachCustomDomainIssuanceDone(done func(hostname string)) {
	f.calls = append(f.calls, "attach")
	f.done = done
}

func (f *fakeCertSweeper) StartCustomDomainCertSweep(context.Context) {
	f.calls = append(f.calls, "start")
}

// The sweep's boot wiring (#2623): the ask-span gauge's ready call goes in
// before the sweep starts. Main had no hook after #2547 removed the old
// one, so a domain whose order took minutes kept its span on the gauge for
// 15 minutes after it was issued.
func TestStartCustomDomainCertSweepWiresReady(t *testing.T) {
	f := &fakeCertSweeper{}
	startCustomDomainCertSweep(context.Background(), f)
	if want := []string{"attach", "start"}; !slices.Equal(f.calls, want) {
		t.Fatalf("calls %v, want %v", f.calls, want)
	}
	if f.done == nil {
		t.Fatal("no issuance-done hook attached")
	}
	if got, want := reflect.ValueOf(f.done).Pointer(), reflect.ValueOf(ingressproxy.RecordIssuanceReady).Pointer(); got != want {
		t.Fatal("the hook is not ingressproxy.RecordIssuanceReady")
	}
}
