package main

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/netprobe"
)

// nsmImportPath is the NSM client the agent may reach the device through.
const nsmImportPath = "github.com/aerol-ai/microvm/pkg/nsm"

// Every document this agent asks the NSM for carries a public key. That
// is what tells the agent's documents from a sealed probe's
// (internal/netprobe CheckDocumentFields): the agent signs any nonce the
// host sends, so a document of it with no key would let the host forge
// the probe's answer to `aerolvm k8s verify --sealed-probe`. Two checks:
// the one route that asks today puts its key in, and the source has no
// other way to the NSM, so a new route that asks for a document must be
// listed here, by someone who has read this.
func TestAgentDocumentsCarryAKey(t *testing.T) {
	withProfile(t, profileSealed)
	f := withFakeNSM(t)
	h := authedRoutes(newDaytonaTestServer(t))
	attest(t, h, f, "a nonce of the host's choosing")
	if len(f.pub) == 0 {
		t.Fatal("POST " + attestPath + " asked the NSM for a document with no public key: the host could pass it off as a sealed probe's")
	}
	if err := netprobe.CheckDocumentFields(f.pub, nil); !errors.Is(err, netprobe.ErrDocumentPublicKey) {
		t.Fatalf("the agent's document passes the probe's rule: %v", err)
	}

	// The source: each use of the NSM's attestation, and where it is. Only
	// these may ask: the variable the tests swap, and handleAttest, which
	// passes the key it made (spki).
	want := []string{"nsm.Attest in var nsmAttest", "nsmAttest(nonce, spki) in handleAttest"}
	var got []string
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		// pkg/nsm by its import path, whatever name this file gives it: an
		// alias must not hide a call. A dot import would hide its calls
		// entirely, so it fails.
		nsmName := ""
		for _, imp := range file.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p != nsmImportPath {
				continue
			}
			nsmName = "nsm"
			if imp.Name != nil {
				nsmName = imp.Name.Name
			}
			if nsmName == "." {
				t.Fatalf("%s imports %s with a dot: its calls cannot be told apart", name, nsmImportPath)
			}
		}
		// Each function, and each value spec of a var or const block, with
		// where it is.
		type part struct {
			node  ast.Node
			where string
		}
		var parts []part
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				parts = append(parts, part{d, "in " + d.Name.Name})
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					where := "in " + d.Tok.String()
					if vs, ok := spec.(*ast.ValueSpec); ok {
						for _, n := range vs.Names {
							where += " " + n.Name
						}
					}
					parts = append(parts, part{spec, where})
				}
			}
		}
		for _, p := range parts {
			where := p.where
			ast.Inspect(p.node, func(n ast.Node) bool {
				switch e := n.(type) {
				case *ast.SelectorExpr:
					if x, ok := e.X.(*ast.Ident); ok && nsmName != "" && nsmName != "_" && x.Name == nsmName && strings.HasPrefix(e.Sel.Name, "Attest") {
						got = append(got, "nsm."+e.Sel.Name+" "+where)
					}
				case *ast.CallExpr:
					if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "nsmAttest" {
						got = append(got, string(src[fset.Position(e.Pos()).Offset:fset.Position(e.End()).Offset])+" "+where)
					}
				}
				return true
			})
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("the agent reaches the NSM's attestation at %q, want only %q: a new route that asks for a document must put the agent's key in it (see this test)", got, want)
	}
}
