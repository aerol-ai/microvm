package agenttoolstest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/pkg/models"
)

func TestExtractUpload(t *testing.T) {
	s := New(t)
	docker := s.AddSandbox(models.Sandbox{Name: "box", Runtime: models.RuntimeDocker})
	base := "/v1/sandboxes/" + docker.ID + "/toolbox"

	raw := tarBytes(t, false, map[string]string{"a.txt": "alpha"}, []string{"dir"})
	code, body := upload(t, s, base+"/files/upload?extract=true", "/work", raw)
	if code != http.StatusCreated || !strings.Contains(body, `"entries":2`) {
		t.Fatalf("extract = %d %s", code, body)
	}
	if string(docker.Files["/work/a.txt"]) != "alpha" {
		t.Fatalf("file = %q", docker.Files["/work/a.txt"])
	}
	if _, ok := docker.Files["/work/dir/"]; !ok {
		t.Fatal("extracted directory was not recorded")
	}

	code, body = upload(t, s, base+"/files/upload?extract=true", "/gz", tarBytes(t, true, map[string]string{"b.txt": "beta"}, nil))
	if code != http.StatusCreated || !strings.Contains(body, `"entries":1`) {
		t.Fatalf("gzip extract = %d %s", code, body)
	}
	code, _ = upload(t, s, base+"/files/upload?extract=true", "/empty", tarBytes(t, false, nil, nil))
	if code != http.StatusCreated {
		t.Fatalf("empty tar = %d", code)
	}
	code, body = upload(t, s, base+"/files/upload?extract=true", "/badgz", []byte{0x1f, 0x8b, 0x00})
	if code != http.StatusBadRequest || !strings.Contains(body, "bad gzip") {
		t.Fatalf("bad gzip = %d %s", code, body)
	}
	code, body = upload(t, s, base+"/files/upload?extract=true", "/bad", []byte("not a tar"))
	if code != http.StatusBadRequest || !strings.Contains(body, "bad tar") {
		t.Fatalf("bad tar = %d %s", code, body)
	}
}

func TestToolboxVersion(t *testing.T) {
	s := New(t)
	docker := s.AddSandbox(models.Sandbox{Name: "box", Runtime: models.RuntimeDocker})
	base := "/v1/sandboxes/" + docker.ID + "/toolbox"
	code, body := do(t, s, http.MethodGet, base+"/version", nil, Token)
	if code != http.StatusOK || !strings.Contains(body, "files.extract") {
		t.Fatalf("version = %d %s", code, body)
	}
	s.ToolboxFeatures = []string{"custom"}
	code, body = do(t, s, http.MethodGet, base+"/version", nil, Token)
	if code != http.StatusOK || !strings.Contains(body, "custom") {
		t.Fatalf("version features = %d %s", code, body)
	}
}

func TestBufferedExecStderr(t *testing.T) {
	s := New(t)
	docker := s.AddSandbox(models.Sandbox{Name: "box", Runtime: models.RuntimeDocker})
	s.ExecFunc = func(_ string, _ io.Reader, out func(byte, []byte), _ <-chan struct{}) (int, string) {
		out(2, []byte("err"))
		return 0, ""
	}
	code, body := doJSON(t, s, http.MethodPost, "/v1/sandboxes/"+docker.ID+"/toolbox/process/execute", models.ExecRequest{Command: "echo"})
	if code != http.StatusOK || !strings.Contains(body, "err") {
		t.Fatalf("stderr = %d %s", code, body)
	}
}

func TestEnvKeyWrongCurve(t *testing.T) {
	key := NewEnvKey(t)
	box := seal(t, key, EnvKeyARN, "team:a", map[string]string{"TOKEN": "x"})
	other, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key.private = other
	if _, _, err := key.Open(box); err == nil {
		t.Fatal("opening with a P-384 key succeeded")
	}
}

func upload(t *testing.T, s *Server, path, target string, data []byte) (int, string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	pw, err := w.CreateFormField("path")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = pw.Write([]byte(target))
	fw, err := w.CreateFormFile("file", "a.tar")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(data)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, s.URL+path, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+Token)
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func tarBytes(t *testing.T, gz bool, files map[string]string, dirs []string) []byte {
	t.Helper()
	var buf bytes.Buffer
	var dst io.Writer = &buf
	var z *gzip.Writer
	if gz {
		z = gzip.NewWriter(&buf)
		dst = z
	}
	tw := tar.NewWriter(dst)
	for _, dir := range dirs {
		if err := tw.WriteHeader(&tar.Header{Name: dir, Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if z != nil {
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}
