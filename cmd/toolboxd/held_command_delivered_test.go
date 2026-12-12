package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
)

// The command start_command carries for a guest that booted without one is
// checked to the boot word's rules.
func TestDecodeStartCommandData(t *testing.T) {
	for _, tc := range []struct {
		name    string
		raw     string
		want    []string
		wantErr string
	}{
		{name: "no data", raw: ``},
		{name: "null", raw: `null`},
		{name: "an argv", raw: `{"argv":["python3","-m","http.server"]}`, want: []string{"python3", "-m", "http.server"}},
		{name: "awkward bytes kept", raw: mustJSON(t, startCommandData{Argv: heldArgv}), want: heldArgv},
		{name: "not the shape", raw: `["sh"]`, wantErr: `not {"argv":[...]}`},
		{name: "no argv", raw: `{}`, wantErr: "no program"},
		{name: "empty program", raw: `{"argv":["","x"]}`, wantErr: "no program"},
		{name: "NUL byte", raw: `{"argv":["sh","a\u0000"]}`, wantErr: "NUL byte"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeStartCommandData(json.RawMessage(tc.raw))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("argv = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// A guest that booted without a command (a snapshot clone, a warm VM) takes
// the one start_command carries, once, and only the same one after that.
func TestStartHeldCommandDelivered(t *testing.T) {
	old := startHeldCommandFn
	t.Cleanup(func() { startHeldCommandFn = old })
	var mu sync.Mutex
	var starts [][]string
	startHeldCommandFn = func(_ *slog.Logger, argv []string) {
		mu.Lock()
		starts = append(starts, argv)
		mu.Unlock()
	}
	other := []string{"sleep", "9"}
	type call struct {
		argv        []string
		wantStarted bool
		wantErr     string
	}
	for _, tc := range []struct {
		name         string
		srv          *server
		confidential bool
		calls        []call
		wantStarts   [][]string
	}{
		{
			name:       "no command held: it takes the argv and starts it once",
			srv:        &server{authToken: "t"},
			calls:      []call{{argv: heldArgv, wantStarted: true}, {argv: heldArgv}, {argv: nil}},
			wantStarts: [][]string{heldArgv},
		},
		{
			name:       "another argv after it started is refused",
			srv:        &server{authToken: "t"},
			calls:      []call{{argv: heldArgv, wantStarted: true}, {argv: other, wantErr: "holds another command"}},
			wantStarts: [][]string{heldArgv},
		},
		{
			// A fresh boot of kept disks: the boot line and the op both
			// carry it (internal/runtime/firecracker kept_boot.go), and the
			// host re-sends the op after a lost ack.
			name:       "booted with the same command: started once",
			srv:        &server{authToken: "t", heldCmd: heldArgv},
			calls:      []call{{argv: heldArgv, wantStarted: true}, {argv: heldArgv}, {argv: nil}},
			wantStarts: [][]string{heldArgv},
		},
		{
			name:  "booted with another command: refused, nothing starts",
			srv:   &server{authToken: "t", heldCmd: heldArgv},
			calls: []call{{argv: other, wantErr: "holds another command"}},
		},
		{
			// The same program with other arguments is another command.
			name:       "same program, other arguments, after it started: refused",
			srv:        &server{authToken: "t"},
			calls:      []call{{argv: []string{"sh", "-c", "A"}, wantStarted: true}, {argv: []string{"sh", "-c", "B"}, wantErr: "holds another command"}},
			wantStarts: [][]string{{"sh", "-c", "A"}},
		},
		{
			name:  "booted with the same program, other arguments: refused",
			srv:   &server{authToken: "t", heldCmd: []string{"sh", "-c", "A"}},
			calls: []call{{argv: []string{"sh", "-c", "B"}, wantErr: "holds another command"}},
		},
		{
			name:  "before adoption: refused",
			srv:   &server{},
			calls: []call{{argv: heldArgv, wantErr: "no identity yet"}},
		},
		{
			name:         "a confidential guest: refused",
			srv:          &server{authToken: "t"},
			confidential: true,
			// The refused argv is never stored: a later start with none
			// finds no command, as before the refusal.
			calls: []call{{argv: heldArgv, wantErr: "only the program its init measured"}, {argv: nil, wantErr: "no command was passed"}},
		},
		{
			name:  "the boot word was bad: refused",
			srv:   &server{authToken: "t", heldErr: errNoHeldCommand},
			calls: []call{{argv: heldArgv, wantErr: "no command was passed"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.confidential {
				withProfile(t, profileOpen)
			}
			mu.Lock()
			starts = nil
			mu.Unlock()
			tc.srv.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
			for i, c := range tc.calls {
				started, err := tc.srv.startHeldCommand(c.argv)
				if c.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), c.wantErr) {
						t.Fatalf("call %d: err = %v, want %q", i+1, err, c.wantErr)
					}
					continue
				}
				if err != nil || started != c.wantStarted {
					t.Fatalf("call %d: started=%v err=%v; want %v", i+1, started, err, c.wantStarted)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if len(starts) != len(tc.wantStarts) {
				t.Fatalf("starts = %q, want %q", starts, tc.wantStarts)
			}
			for i := range starts {
				if !slices.Equal(starts[i], tc.wantStarts[i]) {
					t.Fatalf("start %d = %q, want %q", i, starts[i], tc.wantStarts[i])
				}
			}
		})
	}
}

// The op over the wire with data: the agent's handler decodes the argv and
// starts it; bad data is refused before anything starts.
func TestVsockStartCommandWithArgv(t *testing.T) {
	old := startHeldCommandFn
	t.Cleanup(func() { startHeldCommandFn = old })
	var got [][]string
	startHeldCommandFn = func(_ *slog.Logger, argv []string) { got = append(got, argv) }
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := newQuiesceHandler(logger, nil, nil)
	h.command = &server{authToken: "t", logger: logger}
	for _, tc := range []struct {
		name    string
		data    any
		wantErr string
	}{
		{name: "bad data", data: map[string]any{"argv": []string{""}}, wantErr: "no program"},
		{name: "starts", data: startCommandData{Argv: []string{"sleep", "1"}}},
		{name: "repeat is acked", data: startCommandData{Argv: []string{"sleep", "1"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host, guest := newPipePair()
			done := runHandlerInBackground(t, guest, h)
			resp := sendVsock(t, host, json.NewDecoder(host), OpStartCommand, tc.data)
			closePipeWriter(host)
			<-done
			if tc.wantErr == "" && !resp.Ok {
				t.Fatalf("ack = %+v", resp)
			}
			if tc.wantErr != "" && (resp.Ok || !strings.Contains(resp.Error, tc.wantErr)) {
				t.Fatalf("ack = %+v, want %q", resp, tc.wantErr)
			}
		})
	}
	if len(got) != 1 || !slices.Equal(got[0], []string{"sleep", "1"}) {
		t.Fatalf("started %q, want [sleep 1] once", got)
	}
}
