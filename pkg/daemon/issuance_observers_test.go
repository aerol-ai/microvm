package daemon

import (
	"reflect"
	"testing"
)

type recordingIssuanceObserver struct{ started []string }

func (r *recordingIssuanceObserver) Started(hostname string) {
	r.started = append(r.started, hostname)
}

// The TLS ask's "issuance allowed" reaches every observer, in order: the
// ACME lock gauge and the custom-domain status sweep (#132).
func TestIssuanceObserversTellEach(t *testing.T) {
	gauge, sweep := &recordingIssuanceObserver{}, &recordingIssuanceObserver{}
	obs := issuanceObservers{gauge, sweep}
	obs.Started("a.acme.com")
	obs.Started("b.acme.com")
	want := []string{"a.acme.com", "b.acme.com"}
	if !reflect.DeepEqual(gauge.started, want) || !reflect.DeepEqual(sweep.started, want) {
		t.Fatalf("gauge heard %v, sweep heard %v; want %v each", gauge.started, sweep.started, want)
	}
	issuanceObservers(nil).Started("c.acme.com") // no observers: nothing to tell
}
