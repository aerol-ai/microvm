package cluster

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// SetEndpoints moves the links with no restart: a new endpoint is dialed,
// a gone one's session ends, and a kept one's session is untouched.
func TestLinkClientSetEndpoints(t *testing.T) {
	tlsByID := linkTestTLS(t, map[string]string{"orch-1": JoinRoleServer, "orch-2": JoinRoleServer, "gw-1": JoinRoleIngress})
	srv1, addr1 := startLinkServer(t, tlsByID["orch-1"], LinkServerConfig{})
	srv2, addr2 := startLinkServer(t, tlsByID["orch-2"], LinkServerConfig{})
	cli := startLinkClient(t, tlsByID["gw-1"], LinkClientConfig{Endpoints: []string{addr1}})
	// Each end registers the session after its own handshake, so the
	// server can list it before the client does; kept is the client's.
	linkWait(t, "linked to orch-1", func() bool {
		_, ok := cli.reg.get("orch-1")
		return ok && srv1.IsLinked("gw-1")
	})
	kept, _ := cli.reg.get("orch-1")

	if added, removed := cli.SetEndpoints([]string{addr1, addr2}); added != 1 || removed != 0 {
		t.Fatalf("add orch-2: added %d, removed %d", added, removed)
	}
	linkWait(t, "linked to both", func() bool { return srv2.IsLinked("gw-1") && len(cli.Linked()) == 2 })
	if cur, _ := cli.reg.get("orch-1"); cur != kept {
		t.Fatal("a kept endpoint's session was replaced")
	}

	if added, removed := cli.SetEndpoints([]string{addr2}); added != 0 || removed != 1 {
		t.Fatalf("drop orch-1: added %d, removed %d", added, removed)
	}
	linkWait(t, "orch-1 unlinked", func() bool { return !srv1.IsLinked("gw-1") && slices.Equal(cli.Linked(), []string{"orch-2"}) })
	if !slices.Equal(cli.Endpoints(), []string{addr2}) {
		t.Fatalf("endpoints = %v", cli.Endpoints())
	}
	// The dropped loop stays gone: orch-1 is never dialed again.
	time.Sleep(50 * time.Millisecond)
	if srv1.IsLinked("gw-1") {
		t.Fatal("a dropped endpoint was dialed again")
	}

	if added, removed := cli.SetEndpoints([]string{addr2}); added != 0 || removed != 0 {
		t.Fatalf("same list: added %d, removed %d", added, removed)
	}
	_ = cli.Close()
	if added, removed := cli.SetEndpoints([]string{addr1}); added != 0 || removed != 0 || srv1.IsLinked("gw-1") {
		t.Fatalf("after Close: added %d, removed %d", added, removed)
	}
}

// The watcher takes a changed good file, refuses a bad or missing one and
// keeps the last good one, and counts each bad file once.
// A newer operator's file, with a field this build does not know, is
// applied, and the skipped field is logged (BYOC M1 review, wiring P3).
func TestOrchestratorFileWatchSkipsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orchestrator.json")
	if err := os.WriteFile(path, []byte(`{"endpoints":["a.example:443"],"cell_name":"c-1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	var applied []string
	w := &orchestratorFileWatch{
		path:   path,
		apply:  func(eps []string) (int, int) { applied = eps; return len(eps), 0 },
		logger: slog.New(slog.NewTextHandler(&out, nil)),
	}
	w.check()
	if !slices.Equal(applied, []string{"a.example:443"}) {
		t.Fatalf("applied %v", applied)
	}
	if !strings.Contains(out.String(), "fields this build does not know") || !strings.Contains(out.String(), "cell_name") {
		t.Fatalf("log:\n%s", out.String())
	}
	logUnknownOrchestratorFields(nil, path, config.OrchestratorFile{Unknown: []string{"x"}}) // no logger: no panic
}

func TestOrchestratorFileWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orchestrator.json")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	good := `{"endpoints":["link.example:443"]}`
	write(good)
	var applied [][]string
	w := &orchestratorFileWatch{
		path:   path,
		good:   []byte(good),
		apply:  func(eps []string) (int, int) { applied = append(applied, eps); return len(eps), 0 },
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	w.check()
	if len(applied) != 0 {
		t.Fatalf("an unchanged file was applied: %v", applied)
	}

	reloads, rejected := linkOrchestratorFileReloads.Value(), linkOrchestratorFileRejected.Value()
	steps := []struct {
		name      string
		file      string // "" removes it
		applied   []string
		rejected  int64
		bad       int64
		wantGood  string
		wantCalls int
	}{
		{"new endpoints", `{"endpoints":["a.example:443","b.example:443"]}`, []string{"a.example:443", "b.example:443"}, 0, 0, `{"endpoints":["a.example:443","b.example:443"]}`, 1},
		{"no endpoints", `{"endpoints":[]}`, nil, 1, 1, `{"endpoints":["a.example:443","b.example:443"]}`, 1},
		{"the same bad file again", `{"endpoints":[]}`, nil, 1, 1, `{"endpoints":["a.example:443","b.example:443"]}`, 1},
		{"a typo in a field", `{"endpionts":["a.example:443"]}`, nil, 2, 1, `{"endpoints":["a.example:443","b.example:443"]}`, 1},
		{"half a file", `{"endpoints":["a.exa`, nil, 3, 1, `{"endpoints":["a.example:443","b.example:443"]}`, 1},
		{"gone", "", nil, 4, 1, `{"endpoints":["a.example:443","b.example:443"]}`, 1},
		{"back to the file in use", `{"endpoints":["a.example:443","b.example:443"]}`, nil, 4, 0, `{"endpoints":["a.example:443","b.example:443"]}`, 1},
		{"a new good file", `{"endpoints":["c.example:443"]}`, []string{"c.example:443"}, 4, 0, `{"endpoints":["c.example:443"]}`, 2},
	}
	for _, s := range steps {
		if s.file == "" {
			_ = os.Remove(path)
		} else {
			write(s.file)
		}
		w.check()
		if len(applied) != s.wantCalls {
			t.Fatalf("%s: applied %d times, want %d", s.name, len(applied), s.wantCalls)
		}
		if s.applied != nil && !slices.Equal(applied[len(applied)-1], s.applied) {
			t.Fatalf("%s: applied %v", s.name, applied[len(applied)-1])
		}
		if got := linkOrchestratorFileRejected.Value() - rejected; got != s.rejected {
			t.Fatalf("%s: rejected %d, want %d", s.name, got, s.rejected)
		}
		if got := linkOrchestratorFileBad.Value(); got != s.bad {
			t.Fatalf("%s: bad gauge %d, want %d", s.name, got, s.bad)
		}
		if string(w.good) != s.wantGood {
			t.Fatalf("%s: in use %q", s.name, w.good)
		}
	}
	if got := linkOrchestratorFileReloads.Value() - reloads; got != 2 {
		t.Fatalf("reloads = %d, want 2", got)
	}

	// run polls until its context ends.
	w.every = time.Millisecond
	write(`{"endpoints":["d.example:443"]}`)
	got := make(chan []string, 1)
	w.apply = func(eps []string) (int, int) {
		select {
		case got <- eps:
		default:
		}
		return 0, 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.run(ctx); close(done) }()
	select {
	case eps := <-got:
		if !slices.Equal(eps, []string{"d.example:443"}) {
			t.Fatalf("the loop applied %v", eps)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the loop never took the new file")
	}
	cancel()
	<-done
}
