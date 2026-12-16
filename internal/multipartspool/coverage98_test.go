package multipartspool

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// ParseForm is what normally creates PostForm. A caller that set Form
// itself leaves PostForm nil, and ReadForm still has to record the parts.
func TestReadFormFillsNilPostForm(t *testing.T) {
	body, ct := buildForm(t, formPart{name: "k", content: "v"})
	req := httptest.NewRequest(http.MethodPost, "/upload?q=1", body)
	req.Header.Set("Content-Type", ct)
	req.Form = url.Values{"q": {"1"}}
	req.PostForm = nil
	form, err := New(t.TempDir()).ReadForm(req, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = form.RemoveAll() })
	if req.PostForm.Get("k") != "v" || req.Form.Get("q") != "1" {
		t.Fatalf("Form=%v PostForm=%v", req.Form, req.PostForm)
	}
}

type boomReader struct{}

func (boomReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

// A file part whose body errors is not a short part: CopyN's error is
// returned, and nothing is left on disk.
func TestReadFormFilePartReadError(t *testing.T) {
	content := strings.Repeat("x", 4096)
	body, ct := buildForm(t, formPart{name: "f", filename: "a.bin", content: content})
	raw := body.Bytes()
	idx := bytes.Index(raw, []byte(content[:32]))
	if idx < 0 {
		t.Fatal("file bytes not in the form")
	}
	req := httptest.NewRequest(http.MethodPost, "/", io.MultiReader(bytes.NewReader(raw[:idx+16]), boomReader{}))
	req.Header.Set("Content-Type", ct)
	if _, err := New(t.TempDir()).ReadForm(req, 1<<20); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("ReadForm = %v", err)
	}
}

// sweep is best effort. A spool path that is not a folder cannot be listed.
func TestSweepOnAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-folder")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	(&Spool{dir: path}).sweep()
}

// An immutable spool folder cannot be tightened to dirPerm. The failure
// is not latched, so a later spill can try again.
func TestEnsureChmodImmutable(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("chflags", "uchg", dir).Run(); err != nil {
		t.Skip("chflags uchg is not available")
	}
	t.Cleanup(func() { _ = exec.Command("chflags", "nouchg", dir).Run() })
	if _, err := (&Spool{dir: dir}).ensure(); err == nil {
		t.Fatal("chmod of an immutable spool folder must fail")
	}
}
