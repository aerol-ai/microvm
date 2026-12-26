package cluster

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// holderTake hands h an answer as the leader's, on its own session.
func holderTake(h *cutoffHolder, a *LinkCutoffAnswer) {
	h.take("orch-1", linkSessionAnswer{LinkInfo: LinkInfo{NodeID: "orch-1", LeaderID: "orch-1"}, Cutoff: a})
}

// TestCutoffHolderRefsNameTheGeneration: a return or an ack acts on the
// held share only when it names the share's generation, or none (a leader
// of an older build). After a restore the same share_seq can name a share
// from before it and one from after it (10.1), so a ref meant for one
// must never return or drop the other.
func TestCutoffHolderRefsNameTheGeneration(t *testing.T) {
	a, b := genID('a'), genID('b')
	for _, tc := range []struct {
		name string
		gen  string
		acts bool
	}{
		{"the share's generation", b, true},
		{"no generation, from an older leader", "", true},
		{"another generation, same share_seq", a, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHolder(t, b)
			holderTake(h, &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GrantID: 2, ShareSeq: 7},
				Generation: b, LifeSeconds: 600}})
			if st := h.state(); st.Share == nil || st.Share.Generation != b {
				t.Fatalf("no share to start: %+v", st)
			}
			ref := &CutoffShareRef{HolderID: h.id, ShareSeq: 7, Generation: tc.gen}
			holderTake(h, &LinkCutoffAnswer{Return: ref})
			if got := h.state().Returned; got != tc.acts {
				t.Fatalf("after the return: returned %v, want %v", got, tc.acts)
			}
			if !tc.acts {
				// Returned by a ref in its own generation, so the ack is
				// the only thing left to test.
				holderTake(h, &LinkCutoffAnswer{Return: &CutoffShareRef{HolderID: h.id, ShareSeq: 7, Generation: b}})
				if !h.state().Returned {
					t.Fatal("the share's own return did not land")
				}
			}
			holderTake(h, &LinkCutoffAnswer{Acked: ref})
			if forgot := h.state().Share == nil; forgot != tc.acts {
				t.Fatalf("after the ack: forgot the share %v, want %v: %+v", forgot, tc.acts, h.state())
			}
		})
	}
}

// TestCutoffRecordsWaitForOldGenerationAccounting pins main's 2b-2
// decision (Option A): no create is written to a held share until the
// cell can account for one held from before a restore (10.1, 14.2). This
// build's leader never acks such a share once it has creates, and never
// counts it. The gateway part (PR D) writes the first create, so it must
// build that accounting first. This test fails if the switch is turned
// on, or if any code other than addRecordLocked writes a create.
func TestCutoffRecordsWaitForOldGenerationAccounting(t *testing.T) {
	if cutoffOldGenerationAccounting {
		t.Fatal("cutoffOldGenerationAccounting is on. Turn it on only with the old-generation accounting " +
			"(cut-off note 10.1 and 14.2): the FSM keeps a share from before a restore by generation, holder " +
			"and share_seq, counts its amount in unknown, and settles its records through the restore flow, " +
			"and the leader's oldShareLocked acks it with an op. Then replace this test with tests of that.")
	}
	b := genID('b')
	dir := t.TempDir()
	h, err := openCutoffHolder(dir, false, func() string { return b }, nil)
	if err != nil {
		t.Fatal(err)
	}
	holderTake(h, &LinkCutoffAnswer{Share: &LinkCutoffShare{CutoffShare: CutoffShare{HolderID: h.id, GrantID: 2, ShareSeq: 7},
		Generation: b, LifeSeconds: 600}})
	h.mu.Lock()
	err = h.addRecordLocked(CutoffShareRecord{SandboxID: "sb-1", IncarnationID: "inc-1", WorkerID: "w1", Amount: csAmount(1, 1000, 1024)})
	h.mu.Unlock()
	if !errors.Is(err, errCutoffRecordsNeedAccounting) {
		t.Fatalf("addRecordLocked = %v, want %v", err, errCutoffRecordsNeedAccounting)
	}
	if st := h.state(); len(st.Records) != 0 || st.Share == nil {
		t.Fatalf("the refused create changed the share: %+v", st)
	}
	again, err := openCutoffHolder(dir, false, func() string { return b }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if st := again.state(); len(st.Records) != 0 {
		t.Fatalf("the refused create reached the disk: %+v", st)
	}

	// The only writers of any Records field in this package. A create on
	// a held share goes through addRecordLocked; report copies the
	// records onto the wire, and ackLocked into the ack op.
	want := []string{"cutoff_holder.go:addRecordLocked", "cutoff_holder.go:report", "cutoff_link_leader.go:ackLocked"}
	if got := cutoffRecordsWriters(t); !slices.Equal(got, want) {
		t.Fatalf("the functions that write a Records field are %v, want %v. A create written to a held share must go "+
			"through addRecordLocked, which waits for the old-generation accounting. A function that writes another "+
			"struct's Records belongs in this list.", got, want)
	}
}

// cutoffRecordsWriters lists, as file:func, the functions in this
// package's non-test files that assign to a Records field, or set one in
// a composite literal.
func cutoffRecordsWriters(t *testing.T) []string {
	t.Helper()
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	seen := map[string]bool{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			where := name + ":" + fd.Name.Name
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					for _, lhs := range n.Lhs {
						if writesRecordsField(lhs) {
							seen[where] = true
						}
					}
				case *ast.IncDecStmt:
					if writesRecordsField(n.X) {
						seen[where] = true
					}
				case *ast.KeyValueExpr:
					if id, ok := n.Key.(*ast.Ident); ok && id.Name == "Records" {
						seen[where] = true
					}
				}
				return true
			})
		}
	}
	out := make([]string, 0, len(seen))
	for w := range seen {
		out = append(out, w)
	}
	slices.Sort(out)
	return out
}

// writesRecordsField reports whether an assignment to e writes into a
// Records field: x.Records, x.Records[i], x.Records[i].f and the like.
func writesRecordsField(e ast.Expr) bool {
	for {
		switch x := e.(type) {
		case *ast.SelectorExpr:
			if x.Sel.Name == "Records" {
				return true
			}
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		default:
			return false
		}
	}
}
