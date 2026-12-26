package prometheus_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoLinkToARenamedRunbookAnchor: renaming a runbook heading changes
// its anchor, and a link to the old one opens the top of the page. The
// tests above check each rule's runbook_url; this one catches every other
// link (between runbooks, from the docs, in code comments) to an anchor
// that was renamed.
func TestNoLinkToARenamedRunbookAnchor(t *testing.T) {
	renamed := []string{
		// #2056: the section covers both privilege modes now. Split here
		// so this file does not match itself.
		"egress-records-lost-in" + "-split-mode-sandboxdauditegressrecordslost",
	}
	skip := map[string]bool{".git": true, "node_modules": true, ".claude": true, "temp-benchmark": true, "dist": true, ".astro": true}
	exts := map[string]bool{".md": true, ".mdx": true, ".yml": true, ".yaml": true, ".tpl": true, ".txt": true, ".go": true, ".ts": true, ".json": true, ".sh": true}
	root := repoRoot(t)
	files := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !exts[filepath.Ext(path)] {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		for _, anchor := range renamed {
			if strings.Contains(string(raw), anchor) {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s links to the renamed anchor #%s", rel, anchor)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 100 {
		t.Fatalf("looked at %d files under %s: not the repository", files, root)
	}
}
