//go:build !linux

package firecracker

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// Off Linux the helper never runs: the setting on still leaves the work in
// process, and says so once.
func TestSnapshotIOCgroupOffLinux(t *testing.T) {
	var logs bytes.Buffer
	c := newSnapshotIOCgroup(slog.New(slog.NewTextHandler(&logs, nil)), "/sys/fs/cgroup", 0)
	for range 2 {
		if _, on := c.fd(); on {
			t.Fatal("on off Linux")
		}
	}
	c.disable(nil)
	if c.path() != "" {
		t.Fatalf("path %q", c.path())
	}
	if n := strings.Count(logs.String(), "cgroups need Linux"); n != 1 {
		t.Fatalf("said why %d times, want once: %s", n, logs.String())
	}
	if _, ok, err := (&snapshotIO{cgroup: c}).do(fileOp{Op: opHash, Src: "x"}); ok || err != nil {
		t.Fatalf("do: ok=%v err=%v", ok, err)
	}
}

// Off Linux the helper starts with no cgroup attributes.
func TestSnapshotIOProcAttrOffLinux(t *testing.T) {
	if a := snapshotIOProcAttr(3); a != nil {
		t.Fatalf("proc attr %+v, want none", a)
	}
}
