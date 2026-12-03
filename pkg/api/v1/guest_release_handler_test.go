package v1

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/service"
)

// The confidential release routes: a body that is not JSON is 400; on a
// deployment with no KMS key (here, no identity at all) both answer 404,
// the answer for a release this deployment does not do, so the owner node
// does not try another server.
func TestClusterInternalGuestReleaseRoutes(t *testing.T) {
	h, _ := newClusterCreateHarness(t, &apiRecordingRuntime{}, cluster.NewNoop("standalone", "", ""))
	for name, call := range map[string]func(w http.ResponseWriter, r *http.Request){
		"nonce":   h.clusterInternalGuestReleaseNonce,
		"release": h.clusterInternalGuestRelease,
	} {
		for body, want := range map[string]int{"{": http.StatusBadRequest, `{"sandbox_id":"sb-1"}`: http.StatusNotFound} {
			rr := httptest.NewRecorder()
			call(rr, httptest.NewRequest(http.MethodPost, cluster.PublicInternalGuestReleasePath, strings.NewReader(body)))
			if rr.Code != want {
				t.Errorf("%s with %s: %d, want %d (%s)", name, body, rr.Code, want, rr.Body.String())
			}
		}
	}
	// A refused attestation is 403, like a node that does not own the
	// sandbox: no other server would answer otherwise.
	if got := signStatus(fmt.Errorf("x: %w", service.ErrGuestReleaseRefused)); got != http.StatusForbidden {
		t.Errorf("refused = %d", got)
	}
	// A plain token for a confidential sandbox is refused the same way: no
	// server gives one.
	if got := signStatus(fmt.Errorf("x: %w", service.ErrSignConfidential)); got != http.StatusForbidden {
		t.Errorf("plain token for a confidential sandbox = %d", got)
	}
}
