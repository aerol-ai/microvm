package aerolapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// PostEdgeState posts the report to the cell's route with the credential,
// reads the kept report back, and reads the cell's error codes.
func TestPostEdgeState(t *testing.T) {
	var got edgedns.Report
	code := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != edgedns.ReportPath || r.Header.Get("Authorization") != "Bearer enroll-tok" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		if code != "" {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(edgedns.ErrorBody{Error: code, Reason: "this cell has no edge domain recorded"})
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(edgedns.ReportState{Report: &got})
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL, "enroll-tok")
	rep := edgedns.Report{Domain: "acme.aerol.cloud", Addresses: []string{"34.120.7.10"}, DNS: edgedns.DNSState{Status: edgedns.DNSStatusTrue}, CertNotAfterUnix: 1798761600}
	st, err := c.PostEdgeState(context.Background(), rep)
	if err != nil || st.Report == nil || st.Report.Domain != rep.Domain || got.CertNotAfterUnix != rep.CertNotAfterUnix || len(got.Addresses) != 1 {
		t.Fatalf("PostEdgeState = %+v, %v; the cell got %+v", st, err, got)
	}
	code = edgedns.ErrCodeNoRecordedDomain
	if _, err := c.PostEdgeState(context.Background(), rep); !IsCode(err, edgedns.ErrCodeNoRecordedDomain) || !IsStatus(err, http.StatusConflict) {
		t.Fatalf("a cell with no domain: %v", err)
	}
}
