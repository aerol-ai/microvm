package apiclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

// confidentialServer answers GET /v1/confidential with info (or the
// status, when not 200), POST /v1/sandboxes with create (or a 201), and
// DELETE /v1/sandboxes/{id} with deleteStatus (or a 204). It records what
// the client sent.
type confidentialServer struct {
	mu           sync.Mutex
	infoStatus   int
	info         string
	create       func(w http.ResponseWriter)
	deleteStatus int
	infoCalls    int
	creates      []models.CreateSandboxRequest
	deletes      []string
}

func (s *confidentialServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/confidential":
		s.infoCalls++
		if s.infoStatus != 0 && s.infoStatus != http.StatusOK {
			w.WriteHeader(s.infoStatus)
			_, _ = w.Write([]byte(`{"error":"no"}`))
			return
		}
		_, _ = w.Write([]byte(s.info))
	case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes":
		var req models.CreateSandboxRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.creates = append(s.creates, req)
		if s.create != nil {
			s.create(w)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"sb-1","runtime":"firecracker-nitro","confidential":{"profile":"sealed"}}`))
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/sandboxes/"):
		s.deletes = append(s.deletes, strings.TrimPrefix(r.URL.Path, "/v1/sandboxes/"))
		if s.deleteStatus != 0 {
			w.WriteHeader(s.deleteStatus)
			_, _ = w.Write([]byte(`{"error":"delete refused"}`))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func newConfidentialClient(t *testing.T, s *confidentialServer) *Client {
	t.Helper()
	server := httptest.NewServer(s)
	t.Cleanup(server.Close)
	zero := 0
	return NewClient(server.URL, ClientOptions{PATToken: "pat", HTTPClient: server.Client(), Retry: &RetryConfig{MaxRetries: &zero}})
}

const confidentialImage = "python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestConfidentialInfo(t *testing.T) {
	for _, tc := range []struct {
		reply string
		want  models.ConfidentialInfo
	}{
		{`{"available":true,"profiles":["open","sealed"]}`, models.ConfidentialInfo{Available: true, Profiles: []string{"open", "sealed"}}},
		{`{"available":false,"profiles":null}`, models.ConfidentialInfo{Profiles: []string{}}},
		{`{"available":false}`, models.ConfidentialInfo{Profiles: []string{}}},
	} {
		client := newConfidentialClient(t, &confidentialServer{info: tc.reply})
		got, err := client.ConfidentialInfo(context.Background())
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("ConfidentialInfo(%s) = %+v, %v; want %+v", tc.reply, got, err, tc.want)
		}
	}
}

// TestConfidentialCreateChecksTheServerOnce: the first confidential create
// asks GET /v1/confidential, later ones do not; a create without the field
// never asks. The runtime becomes firecracker-nitro when the caller named
// none, and the caller's options are not changed.
func TestConfidentialCreateChecksTheServerOnce(t *testing.T) {
	s := &confidentialServer{info: `{"available":true,"profiles":["sealed"]}`}
	client := newConfidentialClient(t, s)
	ctx := context.Background()

	if _, _, err := client.Create(ctx, CreateOptions{Image: "alpine"}); err != nil {
		t.Fatalf("plain create: %v", err)
	}
	opts := CreateOptions{Image: confidentialImage, Confidential: &models.ConfidentialRequest{Profile: "sealed"}}
	sb, _, err := client.Create(ctx, opts)
	if err != nil {
		t.Fatalf("confidential create: %v", err)
	}
	if sb.Confidential == nil || sb.Confidential.Profile != "sealed" {
		t.Fatalf("sandbox.Confidential = %+v, want sealed", sb.Confidential)
	}
	if opts.Runtime != "" {
		t.Fatalf("the caller's options changed: runtime %q", opts.Runtime)
	}
	if _, _, err := client.Create(ctx, CreateOptions{Image: confidentialImage, Runtime: models.RuntimeFirecrackerNitro, Confidential: &models.ConfidentialRequest{}}); err != nil {
		t.Fatalf("second confidential create: %v", err)
	}
	if s.infoCalls != 1 {
		t.Fatalf("GET /v1/confidential calls = %d, want 1", s.infoCalls)
	}
	if len(s.creates) != 3 {
		t.Fatalf("creates = %d, want 3", len(s.creates))
	}
	if s.creates[0].Runtime != "" || s.creates[0].Confidential != nil {
		t.Fatalf("plain create sent %+v", s.creates[0])
	}
	if got := s.creates[1]; got.Runtime != models.RuntimeFirecrackerNitro || got.Confidential == nil || got.Confidential.Profile != "sealed" {
		t.Fatalf("confidential create sent runtime %q confidential %+v", got.Runtime, got.Confidential)
	}
}

// TestConfidentialCreateOnAnOldServer: a server without GET
// /v1/confidential would drop the field, so the create is not sent. The
// answer is not kept: an upgraded server is asked again.
func TestConfidentialCreateOnAnOldServer(t *testing.T) {
	s := &confidentialServer{infoStatus: http.StatusNotFound}
	client := newConfidentialClient(t, s)
	opts := CreateOptions{Image: confidentialImage, Confidential: &models.ConfidentialRequest{}}
	for i := 0; i < 2; i++ {
		_, _, err := client.Create(context.Background(), opts)
		if !errors.Is(err, ErrConfidentialUnsupported) {
			t.Fatalf("create %d on an old server = %v, want ErrConfidentialUnsupported", i, err)
		}
	}
	if s.infoCalls != 2 || len(s.creates) != 0 {
		t.Fatalf("info calls %d, creates %d; want 2 and 0", s.infoCalls, len(s.creates))
	}

	// Any other answer to the check is returned as it is, and nothing is sent.
	s.infoStatus = http.StatusForbidden
	if _, _, err := client.Create(context.Background(), opts); !errors.Is(err, ErrAuth) || errors.Is(err, ErrConfidentialUnsupported) {
		t.Fatalf("a refused check = %v, want the 403", err)
	}
	if len(s.creates) != 0 {
		t.Fatalf("a create was sent after a failed check")
	}
}

// TestConfidentialUnavailableError: the 409 is matched by its code, and is
// still a conflict.
func TestConfidentialUnavailableError(t *testing.T) {
	s := &confidentialServer{info: `{"available":false,"profiles":[]}`, create: func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"confidential_unavailable: no node runs confidential sandboxes","code":"confidential_unavailable"}`))
	}}
	client := newConfidentialClient(t, s)
	_, _, err := client.Create(context.Background(), CreateOptions{Image: confidentialImage, Confidential: &models.ConfidentialRequest{}})
	if !errors.Is(err, ErrConfidentialUnavailable) || !errors.Is(err, ErrConflict) {
		t.Fatalf("err = %v, want ErrConfidentialUnavailable and ErrConflict", err)
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Message != "confidential_unavailable: no node runs confidential sandboxes" {
		t.Fatalf("APIError = %+v", apiErr)
	}
	// Another 409 is not this one, and neither is the code on another
	// status: like the other four SDKs, both must match.
	for _, other := range []*APIError{
		{StatusCode: http.StatusConflict, Code: models.ErrorCodeConfidentialRefused},
		{StatusCode: http.StatusBadRequest, Code: models.ErrorCodeConfidentialUnavailable},
		{StatusCode: http.StatusServiceUnavailable, Code: models.ErrorCodeConfidentialUnavailable},
	} {
		if errors.Is(other, ErrConfidentialUnavailable) {
			t.Fatalf("%d %s matched ErrConfidentialUnavailable", other.StatusCode, other.Code)
		}
	}
}

// TestConfidentialCreateThatComesBackOrdinary: behind a load balancer the
// check can reach an upgraded server while the create reaches an older one
// that drops the field. A sandbox that comes back without confidential, or
// with another profile than the one asked for, is deleted and the create
// fails with ErrConfidentialUnsupported. When the delete fails the error
// still comes back, names the sandbox and says the delete failed.
func TestConfidentialCreateThatComesBackOrdinary(t *testing.T) {
	reply := func(body string) func(w http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(body))
		}
	}
	for _, tc := range []struct {
		name         string
		profile      string
		body         string
		deleteStatus int
		wantErr      []string // substrings; none means the create succeeds
		wantDeleted  bool
	}{
		{name: "present", profile: "sealed", body: `{"id":"sb-ok","confidential":{"profile":"sealed"}}`},
		{name: "present any profile", body: `{"id":"sb-ok","confidential":{"profile":"open"}}`},
		{name: "present profile case", profile: " Sealed ", body: `{"id":"sb-ok","confidential":{"profile":"sealed"}}`},
		{
			name: "missing", body: `{"id":"sb-plain","runtime":"firecracker"}`,
			wantErr: []string{"sandbox sb-plain came back without confidential", "It was deleted"}, wantDeleted: true,
		},
		{
			name: "other profile", profile: "sealed", body: `{"id":"sb-open","confidential":{"profile":"open"}}`,
			wantErr: []string{`sandbox sb-open came back with profile "open", not "sealed"`, "It was deleted"}, wantDeleted: true,
		},
		{
			name: "delete fails", body: `{"id":"sb-stuck"}`, deleteStatus: http.StatusInternalServerError,
			wantErr: []string{"sandbox sb-stuck came back without confidential", "Deleting it failed", "delete it yourself"}, wantDeleted: true,
		},
		{
			name: "delete finds it gone", body: `{"id":"sb-gone"}`, deleteStatus: http.StatusNotFound,
			wantErr: []string{"sandbox sb-gone came back without confidential", "It was deleted"}, wantDeleted: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &confidentialServer{info: `{"available":true,"profiles":["sealed"]}`, create: reply(tc.body), deleteStatus: tc.deleteStatus}
			client := newConfidentialClient(t, s)
			opts := CreateOptions{Image: confidentialImage, Confidential: &models.ConfidentialRequest{Profile: tc.profile}}
			sb, _, err := client.Create(context.Background(), opts)
			if len(tc.wantErr) == 0 {
				if err != nil || sb == nil || sb.ID != "sb-ok" {
					t.Fatalf("create = %+v, %v; want sb-ok", sb, err)
				}
			} else {
				if !errors.Is(err, ErrConfidentialUnsupported) || sb != nil {
					t.Fatalf("create = %+v, %v; want ErrConfidentialUnsupported", sb, err)
				}
				for _, want := range tc.wantErr {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("err %q does not say %q", err, want)
					}
				}
			}
			if tc.deleteStatus == http.StatusInternalServerError {
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusInternalServerError {
					t.Fatalf("err = %v, want the delete's error wrapped too", err)
				}
			}
			if deleted := len(s.deletes) == 1; deleted != tc.wantDeleted {
				t.Fatalf("deletes = %v, want deleted %v", s.deletes, tc.wantDeleted)
			}
		})
	}

	// A plain create is never checked: it has nothing to match.
	s := &confidentialServer{create: reply(`{"id":"sb-plain"}`)}
	if _, _, err := newConfidentialClient(t, s).Create(context.Background(), CreateOptions{Image: "alpine"}); err != nil || len(s.deletes) != 0 {
		t.Fatalf("plain create = %v, deletes %v", err, s.deletes)
	}
}
