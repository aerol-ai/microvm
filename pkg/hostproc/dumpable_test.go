package hostproc

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// fs.suid_dumpable 1 leaves a dropped worker open to the others of its uid
// for a moment, so the drop is refused; 0 and 2 keep it shut; a value that
// cannot be read is refused too.
func TestCheckDropSafe(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name, value string
		ok          bool
		suid        bool
		want        string
	}{
		{"0", "0\n", true, false, ""},
		{"2", "2\n", true, false, ""},
		{"no newline", "0", true, false, ""},
		{"1", "1\n", false, true, "sysctl -w fs.suid_dumpable=0"},
		{"empty", "", false, false, "not 0, 1 or 2"},
		{"junk", "yes\n", false, false, "not 0, 1 or 2"},
		{"3", "3\n", false, false, "not 0, 1 or 2"},
	} {
		path := filepath.Join(dir, tc.name)
		if err := os.WriteFile(path, []byte(tc.value), 0o600); err != nil {
			t.Fatal(err)
		}
		err := checkDropSafeAt(path)
		if (err == nil) != tc.ok || errors.Is(err, ErrSuidDumpable) != tc.suid || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if err := checkDropSafeAt(filepath.Join(dir, "missing")); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Errorf("missing: %v", err)
	}
}

// On Linux CheckDropSafe reads the sysctl; elsewhere there is no drop,
// so it has nothing to check.
func TestCheckDropSafeReadsTheSysctl(t *testing.T) {
	if dropChecked != (runtime.GOOS == "linux") {
		t.Fatalf("dropChecked %v on %s: only Linux drops, so only Linux checks", dropChecked, runtime.GOOS)
	}
	if dropChecked {
		// The real one holds 0, 1 or 2.
		if err := CheckDropSafe(); err != nil && !errors.Is(err, ErrSuidDumpable) {
			t.Fatal(err)
		}
	}
	old := suidDumpablePath
	t.Cleanup(func() { suidDumpablePath = old })
	suidDumpablePath = filepath.Join(t.TempDir(), "suid_dumpable")
	if err := os.WriteFile(suidDumpablePath, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckDropSafe(); errors.Is(err, ErrSuidDumpable) != dropChecked {
		t.Fatalf("with 1 (Linux %v): %v", dropChecked, err)
	}
}
