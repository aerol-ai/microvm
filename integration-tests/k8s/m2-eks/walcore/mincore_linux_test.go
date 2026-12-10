//go:build linux

package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const nobodyEnv = "WALCORE_AS_NOBODY"

// Linux's mincore says every page is cached to a caller that does not own
// the file, may not write to it, and has no CAP_FOWNER. walcore prints
// res=unknown for such a file (and exits 1), never that false count; a file
// the caller owns, or may write to, it counts as before. Run as root, the
// test runs itself again as nobody (65534) for this; run as another user,
// it uses /etc/passwd, which root owns.
func TestResidentRefusesWhatMincoreHides(t *testing.T) {
	if dir := os.Getenv(nobodyEnv); dir != "" {
		asNobody(t, dir)
		return
	}
	if os.Geteuid() != 0 {
		var st syscall.Stat_t
		if syscall.Stat("/etc/passwd", &st) != nil || st.Uid == uint32(os.Geteuid()) || syscall.Access("/etc/passwd", 2) == nil || hasCapFowner() {
			t.Skip("no file here this user neither owns nor may write to")
		}
		refused(t, "/etc/passwd")
		return
	}
	dir, err := os.MkdirTemp("", "walcore-nobody-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "walcore.test")
	copyFile(t, os.Args[0], bin, 0o755)
	b := bytes.Repeat([]byte("w"), 2*os.Getpagesize()+7)
	for name, mode := range map[string]os.FileMode{"theirs": 0o444, "open": 0o666} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // past the umask
			t.Fatal(err)
		}
	}
	cmd := exec.Command(bin, "-test.run=^TestResidentRefusesWhatMincoreHides$", "-test.v")
	cmd.Env = append(os.Environ(), nobodyEnv+"="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS: TestResidentRefusesWhatMincoreHides") {
		t.Fatalf("as nobody: %v\n%s", err, out)
	}
}

// CAP_FOWNER alone is enough for mincore to tell the truth to a caller that
// neither owns nor may write the file: capFownerIn reads bit 3 of the
// effective set (CapEff), and only that bit, from a /proc/<pid>/status.
func TestCapFownerIn(t *testing.T) {
	for _, tc := range []struct {
		name, prm, eff string
		want           bool
	}{
		{"CAP_FOWNER only", "0000000000000008", "0000000000000008", true},
		{"every capability (root)", "000001ffffffffff", "000001ffffffffff", true},
		{"none", "0000000000000000", "0000000000000000", false},
		{"every capability but CAP_FOWNER", "000001fffffffff7", "000001fffffffff7", false},
		{"CAP_FSETID (bit 4) only", "0000000000000010", "0000000000000010", false},
		{"CAP_DAC_OVERRIDE (bit 1) only", "0000000000000002", "0000000000000002", false},
		{"permitted but not effective", "0000000000000008", "0000000000000000", false},
		{"a CapEff that does not parse", "0000000000000008", "zz", false},
	} {
		status := "Name:\twalcore.test\nUid:\t65534\t65534\t65534\t65534\nCapInh:\t0000000000000000\nCapPrm:\t" + tc.prm +
			"\nCapEff:\t" + tc.eff + "\nCapBnd:\t000001ffffffffff\n"
		if got := capFownerIn(strings.NewReader(status)); got != tc.want {
			t.Errorf("%s (CapEff %s): %v, want %v", tc.name, tc.eff, got, tc.want)
		}
	}
	if capFownerIn(strings.NewReader("Name:\twalcore.test\nCapPrm:\t0000000000000008\n")) {
		t.Error("a status with no CapEff line: CAP_FOWNER, want none")
	}
}

// asNobody is the test run again as nobody, on root's files in dir.
func asNobody(t *testing.T, dir string) {
	if os.Geteuid() == 0 || hasCapFowner() {
		t.Fatalf("not dropped to nobody: euid %d, CAP_FOWNER %v", os.Geteuid(), hasCapFowner())
	}
	refused(t, filepath.Join(dir, "theirs"))
	// Root's, but anyone may write to it.
	if _, _, err := resident(filepath.Join(dir, "open")); err != nil {
		t.Errorf("a file anyone may write to: %v", err)
	}
	// Its own, read-only.
	f, err := os.CreateTemp("", "walcore-own-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.WriteString("own"); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if err := os.Chmod(f.Name(), 0o444); err != nil {
		t.Fatal(err)
	}
	if res, size, err := resident(f.Name()); err != nil || size != 3 || res != 3 {
		t.Errorf("its own file just written: res %d size %d err %v, want 3 of 3", res, size, err)
	}
}

// refused checks that walcore will not count p: an error that says why,
// and from run, res=unknown with the file's size and exit 1.
func refused(t *testing.T, p string) {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, size, err := resident(p); err == nil || !strings.Contains(err.Error(), "mincore would say every page is cached") || size != fi.Size() {
		t.Errorf("%s, not this user's: size %d, err %v", p, size, err)
	}
	var out bytes.Buffer
	if rc := run([]string{p}, &out); rc != 1 || !strings.HasPrefix(out.String(), p+" res=unknown size=") {
		t.Errorf("%s: exit %d: %q", p, rc, out.String())
	}
}

func copyFile(t *testing.T, from, to string, mode os.FileMode) {
	t.Helper()
	src, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	dst, err := os.OpenFile(to, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
}
