package worker

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
	"github.com/aerol-ai/microvm/pkg/wasmmod"
)

// countingEngine counts the guest's instantiations under a real engine.
type countingEngine struct {
	wasmengine.Engine
	instantiates atomic.Int32
}

func (e *countingEngine) Instantiate(ctx context.Context, caps wasmengine.Capabilities) error {
	e.instantiates.Add(1)
	return e.Engine.Instantiate(ctx, caps)
}

// serveAuditTest serves srv on a fresh unix socket (macOS caps sun_path, so
// under the temp dir) and returns a client for it.
func serveAuditTest(t *testing.T, srv workerServer) (*Client, string) {
	t.Helper()
	socketPath := filepath.Join(os.TempDir(), fmt.Sprintf("aerol-ab-%d.sock", time.Now().UnixNano()))
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close(); _ = os.Remove(socketPath) })
	go func() { _ = serveListener(ln, srv) }()
	return NewClient(socketPath), socketPath
}

// serveOldWorker stands in for a worker from before set_audit_binding: it
// answers every message with reply.
func serveOldWorker(t *testing.T, reply func(Envelope) Envelope) *Client {
	t.Helper()
	socketPath := filepath.Join(os.TempDir(), fmt.Sprintf("aerol-ab-old-%d.sock", time.Now().UnixNano()))
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close(); _ = os.Remove(socketPath) })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				env, err := readFrame(c)
				if err != nil {
					return
				}
				_ = writeFrame(c, reply(env))
			}(conn)
		}
	}()
	return NewClient(socketPath)
}

func auditTestCapability(t *testing.T, sandboxID, incarnationID string) string {
	t.Helper()
	capability, err := auditlog.MintEgressCapability("node-key", sandboxID, incarnationID, time.Now().Add(30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return capability
}

// #2059: a running sandbox takes a new capability without its guest being
// instantiated again (set_capability would restart it).
func TestSetAuditBindingSwapsTheBindingWithoutRestartingTheGuest(t *testing.T) {
	modPath := wasmmod.WriteMinimalWasm(t, t.TempDir(), "demo.wasm")
	srv := &Server{}
	client, _ := serveAuditTest(t, srv)
	const id = "sb-ab"
	if _, err := client.LoadModule(id, modPath, 0); err != nil {
		t.Fatalf("LoadModule: %v", err)
	}
	old := auditTestCapability(t, id, "inc-1")
	if err := client.Instantiate(id, wasmengine.Capabilities{Args: []string{"t"}, AuditCapability: old, AuditIncarnation: "inc-1"}); err != nil {
		t.Fatalf("Instantiate: %v", err)
	}
	counting := &countingEngine{}
	srv.mu.Lock()
	counting.Engine = srv.eng
	srv.eng = counting
	srv.mu.Unlock()

	// Signed by a new key: what a rotation hands every running sandbox.
	newer, err := auditlog.MintEgressCapability("node-key-2", id, "inc-1", time.Now().Add(30*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetAuditBinding(context.Background(), id, newer, "inc-1"); err != nil {
		t.Fatalf("SetAuditBinding: %v", err)
	}
	if b, ok := srv.auditBinding(id); !ok || b.capability != newer || b.incarnationID != "inc-1" {
		t.Fatalf("binding = %+v ok=%v, want the new capability", b, ok)
	}
	if n := counting.instantiates.Load(); n != 0 {
		t.Fatalf("set_audit_binding instantiated the guest %d times, want 0", n)
	}
	// The counter does see an instantiation: set_capability makes one.
	if err := client.SetCapability(id, wasmengine.Capabilities{MemoryMB: 32}); err != nil {
		t.Fatalf("SetCapability: %v", err)
	}
	if n := counting.instantiates.Load(); n != 1 {
		t.Fatalf("set_capability instantiations = %d, want 1 (the counter is blind)", n)
	}
	if takes, err := client.SupportsAuditBinding(context.Background()); err != nil || !takes {
		t.Fatalf("SupportsAuditBinding = %v, %v; want true", takes, err)
	}
}

// A refused push leaves the sandbox the capability it has, never an empty
// one, on a per-sandbox worker and on a resident host alike.
func TestSetAuditBindingRefusalKeepsTheBinding(t *testing.T) {
	const id = "sb-keep"
	kept := auditTestCapability(t, id, "inc-1")
	servers := map[string]func() (workerServer, func(string) (egressAuditBinding, bool)){
		"per-sandbox": func() (workerServer, func(string) (egressAuditBinding, bool)) {
			s := &Server{}
			s.setAuditBinding(id, wasmengine.Capabilities{AuditCapability: kept, AuditIncarnation: "inc-1"})
			return s, s.auditBinding
		},
		"resident": func() (workerServer, func(string) (egressAuditBinding, bool)) {
			s := &ResidentServer{}
			s.setAuditBinding(id, wasmengine.Capabilities{AuditCapability: kept, AuditIncarnation: "inc-1"})
			return s, s.auditBinding
		},
	}
	cases := []struct {
		name, sandboxID, capability, incarnation string
		stale                                    bool
	}{
		{"empty capability", id, "", "inc-1", false},
		{"malformed capability", id, "not|a|capability", "inc-1", false},
		{"another sandbox's capability", id, auditTestCapability(t, "sb-other", "inc-1"), "inc-1", false},
		{"another incarnation", id, auditTestCapability(t, id, "inc-2"), "inc-1", false},
		{"incarnation not the capability's", id, auditTestCapability(t, id, "inc-1"), "inc-2", false},
		{"no sandbox named", "", auditTestCapability(t, id, "inc-1"), "inc-1", false},
		{"a sandbox not running here", "sb-absent", auditTestCapability(t, "sb-absent", "inc-1"), "inc-1", false},
		// P3-1: a push minted for the lifetime before a restore, landing
		// after it bound inc-1, must not put the old lifetime back.
		{"a push for the incarnation before", id, auditTestCapability(t, id, "inc-0"), "inc-0", true},
	}
	for kind, mk := range servers {
		for _, tc := range cases {
			t.Run(kind+"/"+tc.name, func(t *testing.T) {
				srv, binding := mk()
				client, _ := serveAuditTest(t, srv)
				err := client.SetAuditBinding(context.Background(), tc.sandboxID, tc.capability, tc.incarnation)
				switch {
				case tc.stale:
					if !errors.Is(err, ErrAuditBindingStale) {
						t.Fatalf("SetAuditBinding = %v, want ErrAuditBindingStale", err)
					}
				case err == nil || !strings.HasPrefix(err.Error(), auditBindingRefusal) || errors.Is(err, ErrAuditBindingUnsupported) || errors.Is(err, ErrAuditBindingStale):
					t.Fatalf("SetAuditBinding = %v, want a set_audit_binding refusal", err)
				}
				if b, ok := binding(id); !ok || b.capability != kept || b.incarnationID != "inc-1" {
					t.Fatalf("binding after a refusal = %+v ok=%v, want the one it had", b, ok)
				}
				if _, ok := binding("sb-absent"); ok {
					t.Fatal("a refused push added a binding")
				}
			})
		}
	}
	// A resident host swaps one sandbox's binding and no other's.
	res := &ResidentServer{}
	res.setAuditBinding("sb-a", wasmengine.Capabilities{AuditCapability: auditTestCapability(t, "sb-a", "inc-a"), AuditIncarnation: "inc-a"})
	res.setAuditBinding("sb-b", wasmengine.Capabilities{AuditCapability: auditTestCapability(t, "sb-b", "inc-b"), AuditIncarnation: "inc-b"})
	before, _ := res.auditBinding("sb-b")
	client, _ := serveAuditTest(t, res)
	next, err := auditlog.MintEgressCapability("node-key-2", "sb-a", "inc-a", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := client.SetAuditBinding(context.Background(), "sb-a", next, "inc-a"); err != nil {
		t.Fatalf("resident SetAuditBinding: %v", err)
	}
	if a, _ := res.auditBinding("sb-a"); a.capability != next {
		t.Fatalf("sb-a binding = %+v, want the new capability", a)
	}
	if b, _ := res.auditBinding("sb-b"); b != before {
		t.Fatalf("sb-b binding changed: %+v, was %+v", b, before)
	}
	if takes, err := client.SupportsAuditBinding(context.Background()); err != nil || !takes {
		t.Fatalf("resident SupportsAuditBinding = %v, %v; want true", takes, err)
	}
}

// A worker from before set_audit_binding answers it as any message it does
// not know: a per-sandbox worker with invoke_result, a resident host with
// its "not supported in resident-host mode" error. The client reads both
// as ErrAuditBindingUnsupported, and a lost connection as neither.
func TestSetAuditBindingOnAnOlderWorker(t *testing.T) {
	// What today's servers answer a message they do not know is what the
	// older ones answer set_audit_binding.
	unknown := MessageType("no_such_message")
	plain, _ := serveAuditTest(t, &Server{})
	if reply, err := plain.roundTrip(Envelope{Type: unknown, SandboxID: "sb"}); err != nil || reply.Type != MsgInvokeResult {
		t.Fatalf("per-sandbox worker's answer to an unknown message = %+v, %v; want invoke_result", reply, err)
	}
	resident, _ := serveAuditTest(t, &ResidentServer{})
	reply, err := resident.roundTrip(Envelope{Type: unknown, SandboxID: "sb"})
	if err != nil || reply.Type != MsgError {
		t.Fatalf("resident host's answer to an unknown message = %+v, %v; want error", reply, err)
	}
	var p errorPayload
	if err := decodePayload(reply.Payload, &p); err != nil || !strings.Contains(p.Message, residentUnsupportedReply) {
		t.Fatalf("resident host's refusal = %q, %v; want it to say %q", p.Message, err, residentUnsupportedReply)
	}

	olds := map[string]func(Envelope) Envelope{
		"per-sandbox": func(env Envelope) Envelope { return Envelope{Type: MsgInvokeResult, SandboxID: env.SandboxID} },
		"resident": func(env Envelope) Envelope {
			body, _ := encodePayload(errorPayload{Message: string(env.Type) + " " + residentUnsupportedReply + " (route to per-sandbox worker)"})
			return Envelope{Type: MsgError, SandboxID: env.SandboxID, Payload: body}
		},
	}
	for name, reply := range olds {
		t.Run(name, func(t *testing.T) {
			client := serveOldWorker(t, reply)
			err := client.SetAuditBinding(context.Background(), "sb", auditTestCapability(t, "sb", "inc"), "inc")
			if !errors.Is(err, ErrAuditBindingUnsupported) {
				t.Fatalf("SetAuditBinding on an older worker = %v, want ErrAuditBindingUnsupported", err)
			}
			if takes, err := client.SupportsAuditBinding(context.Background()); err != nil || takes {
				t.Fatalf("SupportsAuditBinding on an older worker = %v, %v; want false", takes, err)
			}
		})
	}
	t.Run("other errors", func(t *testing.T) {
		client := serveOldWorker(t, func(env Envelope) Envelope {
			body, _ := encodePayload(errorPayload{Message: "wasm worker holds another sandbox's instance"})
			return Envelope{Type: MsgError, SandboxID: env.SandboxID, Payload: body}
		})
		err := client.SetAuditBinding(context.Background(), "sb", auditTestCapability(t, "sb", "inc"), "inc")
		if err == nil || errors.Is(err, ErrAuditBindingUnsupported) {
			t.Fatalf("SetAuditBinding refused for another reason = %v, want a plain error", err)
		}
		if takes, err := client.SupportsAuditBinding(context.Background()); err == nil || takes {
			t.Fatalf("SupportsAuditBinding refused for another reason = %v, %v; want an error", takes, err)
		}
		ok := serveOldWorker(t, func(env Envelope) Envelope { return Envelope{Type: MsgOK, SandboxID: env.SandboxID} })
		if takes, err := ok.SupportsAuditBinding(context.Background()); err == nil || takes {
			t.Fatalf("SupportsAuditBinding on a worker that took an empty capability = %v, %v; want an error", takes, err)
		}
		gone := NewClient(filepath.Join(t.TempDir(), "gone.sock"))
		if err := gone.SetAuditBinding(context.Background(), "sb", "c", "i"); err == nil || errors.Is(err, ErrAuditBindingUnsupported) {
			t.Fatalf("SetAuditBinding with no worker = %v, want a dial error", err)
		}
		if takes, err := gone.SupportsAuditBinding(context.Background()); err == nil || takes {
			t.Fatalf("SupportsAuditBinding with no worker = %v, %v; want a dial error", takes, err)
		}
		bad := serveOldWorker(t, func(env Envelope) Envelope {
			return Envelope{Type: MsgError, SandboxID: env.SandboxID, Payload: []byte("{not json")}
		})
		if err := bad.SetAuditBinding(context.Background(), "sb", "c", "i"); err == nil {
			t.Fatal("SetAuditBinding with an unreadable refusal succeeded")
		}
	})
}
