package cni

import (
	"context"
	"strings"
	"testing"

	"github.com/coreos/go-iptables/iptables"
)

// NewExecRunner fills an empty IfName, so the default inside runPlugin is
// only reached when a runner is built by hand.
func TestRunPluginDefaultsIfName(t *testing.T) {
	dir := t.TempDir()
	writeFakeCNIPlugin(t, dir, "bridge", `{"ips":[{"version":"4","address":"10.88.0.9/24"}]}`, 0)
	r := &ExecRunner{cfg: Config{PluginDir: dir, ConfPath: writeConflist(t, dir)}}
	res, err := r.Add(context.Background(), "/run/netns/sb-1", "sb-1")
	if err != nil || res.IP4 != "10.88.0.9" {
		t.Fatalf("Add = %+v, %v", res, err)
	}
}

// ProcessGroup is how the root helper runs a plugin. Off Linux the group
// is just the plugin process; the branch still has to be taken.
func TestRunPluginProcessGroup(t *testing.T) {
	dir := t.TempDir()
	writeFakeCNIPlugin(t, dir, "bridge", `{"ips":[{"version":"4","address":"10.88.0.4/24"}]}`, 0)
	r := &ExecRunner{cfg: Config{PluginDir: dir, ConfPath: writeConflist(t, dir), IfName: "eth0", ProcessGroup: true}}
	res, err := r.Add(context.Background(), "/run/netns/sb-1", "sb-1")
	if err != nil || res.IP4 != "10.88.0.4" {
		t.Fatalf("Add = %+v, %v", res, err)
	}
}

// resolve returns the conflist parser's error rather than invoking a plugin.
func TestResolveBadConflist(t *testing.T) {
	dir := t.TempDir()
	conf := writeConf(t, `{"cniVersion":"1.0.0","plugins":[]}`)
	r := &ExecRunner{cfg: Config{PluginDir: dir, ConfPath: conf, IfName: "eth0"}}
	if _, err := r.Add(context.Background(), "/run/netns/sb-1", "sb-1"); err == nil || !strings.Contains(err.Error(), "no plugins") {
		t.Fatalf("Add = %v", err)
	}
}

// go-iptables' typed error is the not-exist check the string match does
// not see. A zero error is not a missing rule; constructing one is enough
// to take the typed branch (its message field is not settable here).
func TestNatNotExistTypedError(t *testing.T) {
	if natNotExist(&iptables.Error{}) {
		t.Fatal("zero iptables error must not count as a missing rule")
	}
}

// The production constructor runs iptables --version. On a machine without
// the binary that fails at once; either result covers the call.
func TestDefaultNATTableConstructor(t *testing.T) {
	ipt, err := newNATTable()
	if err == nil && ipt == nil {
		t.Fatal("iptables.New returned neither a handle nor an error")
	}
}
