package clusterlist

import (
	"strings"
	"sync"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
)

// warnLog records what a list's Warn hook was given.
type warnLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *warnLog) warn(msg, peer string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, msg+" peer="+peer+" err="+err.Error())
}

func (l *warnLog) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

// The owners a list page needed and could not ask (dead, no internal URL,
// a role that cannot own sandboxes) are no longer in any header, because
// tenants never see node names. The log names them: one line per gap, the
// next one counting the lines held back.
func TestWarnMissingOwnersLogsOncePerGap(t *testing.T) {
	ResetLogLimits()
	t.Cleanup(ResetLogLimits)
	var log warnLog
	WarnMissingOwners(nil, []string{"w-1"})
	WarnMissingOwners(log.warn, nil)
	if got := log.all(); got != "" {
		t.Fatalf("nil hook or empty list logged %q", got)
	}
	for range 3 {
		WarnMissingOwners(log.warn, []string{"w-dead", "w-nourl"})
	}
	if len(log.lines) != 1 || !strings.Contains(log.lines[0], "peer=w-dead,w-nourl") {
		t.Fatalf("lines = %q, want one naming both owners", log.lines)
	}
	ResetLogLimits() // the gap has passed
	WarnMissingOwners(log.warn, []string{"w-dead"})
	if len(log.lines) != 2 || !strings.Contains(log.lines[1], "2 similar lines held back, naming w-dead,w-nourl") {
		t.Fatalf("line after the gap = %q, want the held-back count and owners", log.lines)
	}
}

// FacadeListPage (the Daytona and E2B lists) logs a page's owners it could
// not ask through its Warn hook, and still marks the page partial.
func TestFacadeListPageLogsOwnersItCouldNotAsk(t *testing.T) {
	ResetLogLimits()
	t.Cleanup(ResetLogLimits)
	type item struct{ ID string }
	c := &stubListCluster{
		Noop: cluster.NewNoop("self", "http://self", ""),
		members: []cluster.Member{
			{NodeID: "self", Alive: true, Role: config.NodeRoleWorker},
			{NodeID: "w-dead", InternalURL: "https://w-dead.internal", Alive: false, Role: config.NodeRoleWorker},
			{NodeID: "w-nourl", Alive: true, Role: config.NodeRoleWorker},
		},
		placements: []cluster.Placement{
			{SandboxID: "sb-1", OwnerNodeID: "w-dead", OwnerRef: "tenant-1"},
			{SandboxID: "sb-2", OwnerNodeID: "w-nourl", OwnerRef: "tenant-1"},
		},
		authoritative: true,
	}
	var log warnLog
	_, cov, _, ok := FacadeListPage(forwardedReq(t, false), c, []item{}, func(it item) string { return it.ID }, FacadeListOptions{Path: "/x", Warn: log.warn})
	if !ok || !cov.Partial || len(cov.Missing) != 2 {
		t.Fatalf("coverage = %+v ok %v, want partial with two missing owners", cov, ok)
	}
	got := log.all()
	if !strings.Contains(got, "owners this page needs could not be asked") || !strings.Contains(got, "w-dead") || !strings.Contains(got, "w-nourl") {
		t.Fatalf("log = %q, want one line naming w-dead and w-nourl", got)
	}
	if !strings.Contains(got, ErrOwnersNotAsked.Error()) {
		t.Fatalf("log = %q, want the not-asked reason", got)
	}
}
