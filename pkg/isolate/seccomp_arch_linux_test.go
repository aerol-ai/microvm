//go:build linux

package isolate

import (
	"fmt"
	"runtime"
	"sort"
	"testing"

	"github.com/aerol-ai/microvm/pkg/hostproc"
)

// TestSeccompAllowlistResolvesOnThisArch (#2493): every name the jail
// allows is one this architecture's syscall table knows, except, on arm64,
// the x86-64 legacy names that arm64 does not have. A name the table lacks
// is skipped when the filter is built, so the call stays refused: a legacy
// name added to the profile but not to the amd64 table would still kill
// workerd on x86-64. CI's Go tests run on x86-64.
func TestSeccompAllowlistResolvesOnThisArch(t *testing.T) {
	want, ok := map[string][]string{
		"amd64": nil,
		"arm64": {"access", "arch_prctl", "dup2", "epoll_create", "epoll_wait", "eventfd", "getdents", "getpgrp", "lstat", "mkdir",
			"open", "pause", "pipe", "poll", "readlink", "rename", "rmdir", "select", "signalfd", "stat", "unlink"},
	}[runtime.GOARCH]
	if !ok {
		t.Skipf("no syscall table for %s", runtime.GOARCH)
	}
	table := hostproc.SyscallTable()
	var unknown []string
	for _, name := range SeccompAllowlist(false) {
		if _, ok := table[name]; !ok {
			unknown = append(unknown, name)
		}
	}
	sort.Strings(unknown)
	if fmt.Sprint(unknown) != fmt.Sprint(want) {
		t.Fatalf("names the %s table lacks: %v, want %v", runtime.GOARCH, unknown, want)
	}
}
