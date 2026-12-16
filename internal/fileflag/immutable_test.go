package fileflag

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := Set(path, true)
	if runtime.GOOS != "darwin" {
		if err == nil {
			t.Fatal("Set succeeded where the flag does not exist")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := Set(path, false); err != nil {
		t.Fatal(err)
	}
}
