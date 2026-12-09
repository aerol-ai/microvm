package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/netprobe"
)

const testKey = "the-run-key"

func refuseAll(context.Context, string, string) (net.Conn, error) { return nil, refusedErr() }

func testServer(p *prober) *server {
	return newServer(serveFlags{port: 8790, keyDigest: netprobe.KeyDigest(testKey), maxLife: netprobe.DefaultMaxLife}, p, io.Discard)
}

func runBody(t *testing.T, edit func(*netprobe.Request)) []byte {
	t.Helper()
	req := netprobe.Request{
		Nonce:   bytes.Repeat([]byte{9}, netprobe.NonceSize),
		Targets: []netprobe.Target{{Addr: "10.0.0.5", Port: 8080, Proto: "tcp"}},
		Control: netprobe.Control{Host: "192.0.2.20", Port: 443},
	}
	if edit != nil {
		edit(&req)
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func post(h http.Handler, key string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/run", bytes.NewReader(body))
	if key != "" {
		r.Header.Set(netprobe.KeyHeader, key)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// Nothing but a run with the key and a request the probe takes spends the
// one run.
func TestHandleRunRefusals(t *testing.T) {
	cases := []struct {
		name   string
		key    string
		body   []byte
		status int
		says   string
	}{
		{"no key", "", nil, http.StatusForbidden, netprobe.KeyHeader},
		{"the wrong key", "another-key", nil, http.StatusForbidden, netprobe.KeyHeader},
		{"not JSON", testKey, []byte("{"), http.StatusBadRequest, "invalid JSON body"},
		{"an unknown field", testKey, []byte(`{"nonce":"","targets":[],"control":{},"extra":1}`), http.StatusBadRequest, "unknown field"},
		{"a short nonce", testKey, nil, http.StatusBadRequest, "the nonce is 4 bytes"},
		{"a name for a target", testKey, nil, http.StatusBadRequest, "must be IPv4"},
		{"a body over the bound", testKey, append([]byte(`{"nonce":"`), bytes.Repeat([]byte("A"), netprobe.MaxRequestBytes)...), http.StatusBadRequest, "invalid JSON body"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := tc.body
			switch tc.name {
			case "a short nonce":
				body = runBody(t, func(r *netprobe.Request) { r.Nonce = []byte{1, 2, 3, 4} })
			case "a name for a target":
				body = runBody(t, func(r *netprobe.Request) { r.Targets[0].Addr = "kubernetes.default" })
			case "no key", "the wrong key":
				body = runBody(t, nil)
			}
			s := testServer(testProber(refuseAll))
			w := post(s.routes(), tc.key, body)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.says) {
				t.Fatalf("POST /run = %d %s, want %d with %q", w.Code, w.Body.String(), tc.status, tc.says)
			}
			if s.running.Load() {
				t.Fatal("a refused request spent the run")
			}
			select {
			case <-s.done:
				t.Fatal("a refused request ended the probe")
			default:
			}
		})
	}
}

// The run's answer: its results, and a document on the binding of exactly
// those bytes and the request's nonce. A second run is refused.
func TestHandleRunAnswersOnceAndBinds(t *testing.T) {
	var asked []byte
	p := testProber(refuseAll)
	p.attest = func(n []byte) ([]byte, error) { asked = n; return []byte("the-document"), nil }
	s := testServer(p)
	body := runBody(t, nil)
	w := post(s.routes(), testKey, body)
	if w.Code != http.StatusOK {
		t.Fatalf("POST /run = %d %s", w.Code, w.Body.String())
	}
	var ans netprobe.Answer
	if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil {
		t.Fatal(err)
	}
	if string(ans.Document) != "the-document" || ans.NoDocument != "" {
		t.Fatalf("answer = %+v", ans)
	}
	if want := netprobe.Binding(bytes.Repeat([]byte{9}, netprobe.NonceSize), ans.Results); !bytes.Equal(asked, want) {
		t.Fatalf("the NSM was asked for %x, want the binding %x", asked, want)
	}
	var res netprobe.Results
	if err := json.Unmarshal(ans.Results, &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Tries) != 1 || res.Tries[0].Kind != netprobe.KindRefused || res.Self.Port != 8790 {
		t.Fatalf("results = %+v", res)
	}
	select {
	case <-s.done:
	default:
		t.Fatal("the answered run did not end the probe")
	}
	if again := post(s.routes(), testKey, body); again.Code != http.StatusConflict {
		t.Fatalf("a second run = %d %s, want 409", again.Code, again.Body.String())
	}
}

// A guest whose NSM gives nothing still answers, saying why; verify grades
// that "not proven".
func TestHandleRunWithNoDocument(t *testing.T) {
	cases := []struct {
		name   string
		attest func([]byte) ([]byte, error)
		says   string
	}{
		{"no NSM", func([]byte) ([]byte, error) { return nil, errNoNSM }, "no Nitro Security Module"},
		{"the NSM refuses", func([]byte) ([]byte, error) { return nil, errors.New("nsm: ioctl: operation not permitted") }, "operation not permitted"},
		{"an empty document", func([]byte) ([]byte, error) { return nil, nil }, "empty document"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := testProber(refuseAll)
			p.attest = tc.attest
			w := post(testServer(p).routes(), testKey, runBody(t, nil))
			var ans netprobe.Answer
			if err := json.Unmarshal(w.Body.Bytes(), &ans); err != nil || w.Code != http.StatusOK {
				t.Fatalf("POST /run = %d %s (%v)", w.Code, w.Body.String(), err)
			}
			if len(ans.Document) != 0 || !strings.Contains(ans.NoDocument, tc.says) || len(ans.Results) == 0 {
				t.Fatalf("answer = %+v, want no document saying %q, with results", ans, tc.says)
			}
		})
	}
}

func TestHandleHealthAndMethods(t *testing.T) {
	s := testServer(testProber(refuseAll))
	w := httptest.NewRecorder()
	s.routes().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"ready":true`) {
		t.Fatalf("GET /health = %d %s", w.Code, w.Body.String())
	}
	cases := []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/run", http.StatusMethodNotAllowed},
		{http.MethodPost, "/health", http.StatusMethodNotAllowed},
		{http.MethodGet, "/", http.StatusNotFound},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		s.routes().ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want {
			t.Errorf("%s %s = %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
}
