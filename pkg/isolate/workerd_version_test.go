package isolate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWorkerdVersion(t *testing.T) {
	prev := runWorkerdVersion
	t.Cleanup(func() { runWorkerdVersion = prev })
	for _, tc := range []struct {
		name    string
		out     string
		err     error
		want    string
		wantErr string
	}{
		{"v1.20260717.1", "workerd 2026-07-17\n", nil, "2026-07-17", ""},
		{"with V8's line", "workerd 2026-12-23\nv8 16.1.169.4\n", nil, "2026-12-23", ""},
		{"no newline", "workerd 2026-10-25", nil, "2026-10-25", ""},
		{"not workerd", "something 1.2.3\n", nil, "", "not \"workerd <date>\""},
		{"another program's date", "node 2026-12-23\n", nil, "", "not \"workerd <date>\""},
		{"no date", "workerd\n", nil, "", "not \"workerd <date>\""},
		{"empty", "", nil, "", "not \"workerd <date>\""},
		{"exec fails", "", errors.New("exec: no such file"), "", "no such file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runWorkerdVersion = func(context.Context, string) ([]byte, error) { return []byte(tc.out), tc.err }
			got, err := WorkerdVersion(context.Background(), "/w")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("WorkerdVersion = %q, %v; want an error with %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("WorkerdVersion = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// TestWorkerdVersionRunsTheBinary runs a stand-in binary through the real
// exec path.
func TestWorkerdVersionRunsTheBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in")
	}
	bin := filepath.Join(t.TempDir(), "workerd")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n[ \"$1\" = --version ] && echo 'workerd 2026-12-23' && echo 'v8 16.1.169.4'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := WorkerdVersion(context.Background(), bin)
	if err != nil || got != "2026-12-23" {
		t.Fatalf("WorkerdVersion = %q, %v", got, err)
	}
	if _, err := WorkerdVersion(context.Background(), filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("WorkerdVersion of a missing binary: no error")
	}
}

func TestWorkerdRunsJitless(t *testing.T) {
	for date, want := range map[string]bool{
		"2026-07-17": false, // v1.20260717.1, the pin before #2358
		"2026-10-24": false,
		"2026-10-25": true, // JitlessMinWorkerd
		"2026-12-23": true,
		"2027-01-01": true,
	} {
		if got := WorkerdRunsJitless(date); got != want {
			t.Errorf("WorkerdRunsJitless(%s) = %v, want %v", date, got, want)
		}
	}
	if !strings.Contains(JitlessMinWorkerd, strings.ReplaceAll(jitlessMinWorkerdDate, "-", "")) {
		t.Fatalf("JitlessMinWorkerd %s and its date %s disagree", JitlessMinWorkerd, jitlessMinWorkerdDate)
	}
}
