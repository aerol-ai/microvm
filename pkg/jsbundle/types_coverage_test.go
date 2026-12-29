package jsbundle

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestBundleValidateEmptyModuleName(t *testing.T) {
	b := Bundle{
		MainModule:        "m.js",
		Modules:           map[string]string{"m.js": "x", "": "y"},
		CompatibilityDate: "2026-01-01",
	}
	if err := b.Validate(); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("err = %v, want ErrInvalidBundle", err)
	}
}

func TestPutValidateAndPersistErrors(t *testing.T) {
	s, err := NewStore(StoreConfig{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Put("t", "", &Bundle{}); !errors.Is(err, ErrInvalidBundle) {
		t.Fatalf("invalid put err = %v", err)
	}

	// A folder at the staged blob's name → WriteFile of the staged blob
	// fails, for every user. A 0500 blobs/ would not: root writes into it
	// (#2383).
	s2, err := NewStore(StoreConfig{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	bWrite, _ := BuildFromSource("main.js", "export default{};//blob-write-fail", "")
	dWrite, err := bWrite.ComputeDigest()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(s2.blobPath(dWrite)+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Put("t", "", bWrite); err == nil || !strings.Contains(err.Error(), "write blob") {
		t.Fatalf("want write blob error, got %v", err)
	}

	// Store dir non-writable after blob exists → persistIndexLocked fails.
	s3, err := NewStore(StoreConfig{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := BuildFromSource("main.js", "export default{};//persist-fail", "")
	// Pre-create the blob so Put skips the write and only hits persist.
	d, err := b.ComputeDigest()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s3.blobPath(d), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// A folder at the index's temporary name fails the persist for every
	// user. A 0500 store dir would not: root writes into it (#2383).
	if err := os.Mkdir(s3.indexPath()+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s3.Put("t", "n", b); err == nil {
		t.Fatal("want persist error on read-only store dir")
	}
}
