package service

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
)

// The read seams below take the send time from the caller, so a test can
// step the clock or back-date a read. They are in a _test.go file so no
// production file can call them: a send time taken before the action
// lock counts the wait behind another read as the read's age, and a read
// that waited behind a slow one then answers the creates it carries with
// an age they refuse (review of #2361, P3-A). Production reads go through
// readOwnershipNow and readOwnershipFor, which take it once the lock is
// held.

// confirmOwnership is one authoritative read, sent at sent. On success the
// lease runs from sent, and every fenced sandbox whose placement proves
// this node still owns it is thawed.
func (s *Service) confirmOwnership(ctx context.Context, sent time.Time) error {
	_, err := s.readOwnership(ctx, sent)
	return err
}

// readOwnership is confirmOwnership that also returns what the leader
// answered for the sandboxes it read and for extra.
func (s *Service) readOwnership(ctx context.Context, sent time.Time, extra ...string) (map[string]cluster.Placement, error) {
	placements, _, err := s.readOwnershipSent(ctx, sent, extra...)
	return placements, err
}

// readOwnershipSent is readOwnership that also reports whether a read went
// out (readOwnershipLocked).
func (s *Service) readOwnershipSent(ctx context.Context, sent time.Time, extra ...string) (map[string]cluster.Placement, bool, error) {
	if !s.ownershipLeaseApplies() {
		return nil, false, nil
	}
	s.ownership.actionMu.Lock()
	defer s.ownership.actionMu.Unlock()
	return s.readOwnershipLocked(ctx, sent, extra...)
}

// reviewedOwnershipReadSenders lists every production function that sends
// an ownership read (calls readOwnershipLocked), keyed like diffUses. Each
// takes the send time once actionMu is held.
var reviewedOwnershipReadSenders = map[string]scopeUse{
	"internal/service/ownership_lease.go Service.readOwnershipNow": {1, "the loop's and the default timer's read: sent after the lock"},
	"internal/service/ownership_lease.go Service.readOwnershipFor": {1, "a create's own read: sent after the lock, then the age guard"},
}

// TestOwnershipReadsAreSentUnderTheLock is the review of #2361's P3-A
// guard. A send time taken before actionMu counts the wait behind a slow
// read as the read's age, so the creates that read carries refuse its
// answer and each sends its own. The seams above can only be called from
// tests; this fails a new production sender (or one of them moved back
// out of this file) until a reviewer has checked where it takes sent.
func TestOwnershipReadsAreSentUnderTheLock(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		rel := filepath.ToSlash(filepath.Join("internal", "service", name))
		for _, decl := range file.Decls {
			key := rel + " (package level)"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				key = rel + " " + fn.Name.Name
				if fn.Recv != nil && len(fn.Recv.List) == 1 {
					key = rel + " " + receiverName(fn.Recv.List[0].Type) + "." + fn.Name.Name
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "readOwnershipLocked" {
					got[key]++
				}
				return true
			})
		}
	}
	diffUses(t, "readOwnershipLocked", got, reviewedOwnershipReadSenders,
		"take sent with time.Now() once actionMu is held (readOwnershipNow), never from the caller")
}
