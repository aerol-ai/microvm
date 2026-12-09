package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/netprobe"
)

func TestRunDispatch(t *testing.T) {
	cases := []struct {
		args   []string
		code   int
		stdout string
		stderr string
	}{
		{nil, exitUsage, "", "usage"},
		{[]string{"version"}, exitOK, "dev", ""},
		{[]string{"--version"}, exitOK, "dev", ""},
		{[]string{"scan"}, exitUsage, "", `unknown command "scan"`},
	}
	for _, tc := range cases {
		var out, errOut bytes.Buffer
		if code := run(tc.args, &out, &errOut, deps{}); code != tc.code || !strings.Contains(out.String(), tc.stdout) || !strings.Contains(errOut.String(), tc.stderr) {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q", tc.args, code, out.String(), errOut.String())
		}
	}
}

// What netprobe.Command writes is what serve reads: the two halves of the
// measured command cannot drift.
func TestParseServeTakesCommand(t *testing.T) {
	d := netprobe.KeyDigest(testKey)
	argv := netprobe.Command(9001, d, 2*time.Minute)
	if argv[0] != netprobe.ProgramPath || argv[1] != "serve" {
		t.Fatalf("Command = %q", argv)
	}
	f, err := parseServe(argv[2:], io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if f.port != 9001 || f.keyDigest != d || f.maxLife != 2*time.Minute {
		t.Fatalf("parseServe = %+v", f)
	}
}

func TestParseServeRefusals(t *testing.T) {
	d := netprobe.KeyDigest(testKey)
	cases := []struct {
		name string
		args []string
		says string
	}{
		{"no key digest", []string{"-port", "8790"}, "-key-sha256"},
		{"a short key digest", []string{"-key-sha256", d[:10]}, "64 lower-case hex"},
		{"port zero", []string{"-key-sha256", d, "-port", "0"}, "-port 0"},
		{"port too big", []string{"-key-sha256", d, "-port", "70000"}, "-port 70000"},
		{"max-life zero", []string{"-key-sha256", d, "-max-life", "0s"}, "-max-life"},
		{"max-life over a day", []string{"-key-sha256", d, "-max-life", "25h"}, "-max-life"},
		{"an extra argument", []string{"-key-sha256", d, "now"}, `unexpected argument "now"`},
		{"an unknown flag", []string{"-listen", ":1"}, "flag provided but not defined"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var errOut bytes.Buffer
			_, err := parseServe(tc.args, &errOut)
			if err == nil || !strings.Contains(err.Error()+errOut.String(), tc.says) {
				t.Fatalf("parseServe = %v (stderr %q), want %q", err, errOut.String(), tc.says)
			}
			if code := serve(tc.args, io.Discard, deps{}); code != exitUsage {
				t.Fatalf("serve = %d, want %d", code, exitUsage)
			}
		})
	}
}

// serve answers its one run on 0.0.0.0, then exits 0; with no run before
// -max-life it exits 3; a port it cannot listen on exits 1.
func TestServeLifecycle(t *testing.T) {
	d := netprobe.KeyDigest(testKey)
	args := []string{"-port", "8790", "-key-sha256", d}

	t.Run("one run, then exit", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		var asked string
		dd := deps{
			listen: func(network, addr string) (net.Listener, error) { asked = network + " " + addr; return ln, nil },
			probe:  testProber(refuseAll),
			wait:   func(time.Duration) <-chan time.Time { return nil },
		}
		code := make(chan int, 1)
		go func() { code <- serve(args, io.Discard, dd) }()
		req, _ := http.NewRequest(http.MethodPost, "http://"+ln.Addr().String()+"/run", bytes.NewReader(runBody(t, nil)))
		req.Header.Set(netprobe.KeyHeader, testKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"results"`) {
			t.Fatalf("POST /run = %d %s", resp.StatusCode, body)
		}
		select {
		case c := <-code:
			if c != exitOK {
				t.Fatalf("serve = %d, want 0", c)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("serve did not exit after its run")
		}
		if asked != "tcp 0.0.0.0:8790" {
			t.Fatalf("listened on %q, want every address at the port", asked)
		}
	})

	t.Run("no run before max-life", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		fire := make(chan time.Time, 1)
		var waited time.Duration
		dd := deps{
			listen: func(string, string) (net.Listener, error) { return ln, nil },
			probe:  testProber(refuseAll),
			wait:   func(d time.Duration) <-chan time.Time { waited = d; fire <- time.Now(); return fire },
		}
		if c := serve(append(args, "-max-life", "90s"), io.Discard, dd); c != exitNoRun {
			t.Fatalf("serve = %d, want %d", c, exitNoRun)
		}
		if waited != 90*time.Second {
			t.Fatalf("waited %s, want -max-life", waited)
		}
	})

	t.Run("cannot listen", func(t *testing.T) {
		var errOut bytes.Buffer
		dd := deps{listen: func(string, string) (net.Listener, error) { return nil, errors.New("address already in use") }}
		if c := serve(args, &errOut, dd); c != exitError || !strings.Contains(errOut.String(), "address already in use") {
			t.Fatalf("serve = %d %q", c, errOut.String())
		}
	})
}

func TestRealDeps(t *testing.T) {
	d := realDeps()
	if d.listen == nil || d.probe == nil || d.wait == nil {
		t.Fatal("a dependency is unset")
	}
	if d.probe.connectTimeout != netprobe.ConnectTimeout {
		t.Fatalf("the real prober has connect timeout %s", d.probe.connectTimeout)
	}
}
