package firecracker

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/firecracker"
)

// sandboxd keeps one descriptor to a VM's output file (vmm.out) from the
// VM's start, or its adoption, until the VM exits, and reads and cuts the
// file only through it. Whatever else has the name in the run dir (a link,
// a FIFO, a folder) is never written, cut, followed or waited on.

// outputPlant is something other than the VM's own file at vmm.out.
type outputPlant struct {
	name  string
	plant func(t *testing.T, path string)
}

// outputPlants gives a link to a regular file elsewhere (the target, larger
// than the cut size, with body), a FIFO and a folder. fifo is the FIFO's
// path once planted, for atOnce.
func outputPlants(t *testing.T) (plants []outputPlant, target string, body []byte, fifo *string) {
	t.Helper()
	target = filepath.Join(t.TempDir(), "elsewhere")
	body = bytes.Repeat([]byte("t"), stderrTailCap+100)
	if err := os.WriteFile(target, body, 0o600); err != nil {
		t.Fatal(err)
	}
	fifo = new(string)
	return []outputPlant{
		{"a link", func(t *testing.T, path string) {
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"a FIFO", func(t *testing.T, path string) {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
			*fifo = path
		}},
		{"a folder", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
	}, target, body, fifo
}

func assertUntouched(t *testing.T, target string, body []byte) {
	t.Helper()
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, body) {
		t.Fatalf("the link's target changed: %d bytes, %v", len(got), err)
	}
}

// At a VM's start, whatever has the name is removed and a new file made.
func TestCreateVMMOutputMakesANewFile(t *testing.T) {
	plants, target, body, fifo := outputPlants(t)
	for _, p := range plants {
		t.Run(p.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, vmmOutputName)
			p.plant(t, path)
			var out *vmmOutput
			if err := atOnce(t, *fifo, func() error {
				var err error
				out, err = createVMMOutput(dir)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(out.close)
			if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
				t.Fatalf("vmm.out after the start: %v, %v", info, err)
			}
			if _, err := out.file.WriteString("boot\n"); err != nil {
				t.Fatal(err)
			}
			if got := out.String(); got != "boot\n" {
				t.Fatalf("String = %q", got)
			}
			assertUntouched(t, target, body)
		})
	}
	t.Run("a folder with a file in it", func(t *testing.T) {
		dir := t.TempDir()
		kept := filepath.Join(dir, vmmOutputName, "kept")
		if err := os.MkdirAll(filepath.Dir(kept), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kept, []byte("kept"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := createVMMOutput(dir); err == nil || !strings.Contains(err.Error(), "vmm: output file") {
			t.Fatalf("createVMMOutput over a folder with a file in it: %v", err)
		}
		if got, _ := os.ReadFile(kept); string(got) != "kept" {
			t.Fatal("the folder's file changed")
		}
	})
}

// Something put at the name between the remove and the open is not
// opened: the start's open makes a new file (O_EXCL), or fails.
func TestCreateVMMOutputOpensOnlyANewFile(t *testing.T) {
	plants, target, body, _ := outputPlants(t)
	plants = append(plants, outputPlant{"a hard link", func(t *testing.T, path string) {
		if err := os.Link(target, path); err != nil {
			t.Fatal(err)
		}
	}})
	orig := removeVMMOutputFn
	t.Cleanup(func() { removeVMMOutputFn = orig })
	for _, p := range plants {
		t.Run(p.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, vmmOutputName)
			removeVMMOutputFn = func(name string) error {
				err := os.Remove(name)
				p.plant(t, name)
				return err
			}
			var out *vmmOutput
			// path: were the open to wait on the FIFO, atOnce frees it.
			err := atOnce(t, path, func() error {
				var err error
				out, err = createVMMOutput(dir)
				return err
			})
			if err == nil {
				out.close()
				t.Fatal("the start opened a file it did not make")
			}
			if !errors.Is(err, os.ErrExist) {
				t.Fatalf("createVMMOutput = %v, want a refusal for an existing name", err)
			}
			assertUntouched(t, target, body)
		})
	}
}

// While the VM runs, its name in the run dir may change: the head and the
// cut still go to the VM's own file, through the one descriptor.
func TestVMMOutputKeepsToItsOwnFile(t *testing.T) {
	plants, target, body, fifo := outputPlants(t)
	for _, p := range plants {
		t.Run(p.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, vmmOutputName)
			out, err := createVMMOutput(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := out.file.WriteString("boot error\n" + strings.Repeat("z", stderrTailCap+100)); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			p.plant(t, path)
			done, finished := make(chan struct{}), make(chan struct{})
			go func() { out.bound(done, int64(stderrTailCap+10), 5*time.Millisecond); close(finished) }()
			deadline := time.Now().Add(5 * time.Second)
			for {
				info, err := out.file.Stat()
				if err == nil && info.Size() == int64(stderrTailCap) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("the VM's own file was not cut: %v, %v", info, err)
				}
				time.Sleep(5 * time.Millisecond)
			}
			var got string
			if err := atOnce(t, *fifo, func() error { got = out.String(); return nil }); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(got, "boot error\n") {
				t.Fatalf("String = %.20q...", got)
			}
			assertUntouched(t, target, body)
			close(done)
			<-finished
			if out.file != nil {
				t.Fatal("the output file is still open after the VM exited")
			}
		})
	}
}

// A VM's start makes its output file afresh, over a link a run dir held,
// and the file is closed, its head kept, when the VM exits. A start that
// fails closes it too.
func TestVMMStartMakesItsOutputAfresh(t *testing.T) {
	plants, target, body, _ := outputPlants(t)
	dir := t.TempDir()
	fcBin := writeFakeFirecracker(t, dir, fakeOpts{
		printStderr:     "bad kernel image: signature mismatch",
		skipTouch:       true,
		exitImmediately: true,
		exitCode:        1,
	})
	var logs bytes.Buffer
	v, err := newVMM(Config{FirecrackerBinary: fcBin, RunDir: dir}, "sandbox-out", slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(v.runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	plants[0].plant(t, filepath.Join(v.runDir, vmmOutputName))
	if err := v.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	select {
	case <-v.waitCh:
	case <-time.After(20 * time.Second):
		t.Fatal("the stand-in VMM did not exit")
	}
	if got := v.StderrTail(); !strings.Contains(got, "signature mismatch") {
		t.Fatalf("StderrTail = %q", got)
	}
	// The exit is logged with the head, as before.
	if !strings.Contains(logs.String(), "firecracker vmm process exited") || !strings.Contains(logs.String(), "signature mismatch") {
		t.Fatalf("exit log: %s", logs.String())
	}
	if v.stderr.file != nil {
		t.Fatal("the output file is still open after the VM exited")
	}
	assertUntouched(t, target, body)

	bad, err := newVMM(Config{FirecrackerBinary: filepath.Join(dir, "no-such-binary"), RunDir: dir}, "sandbox-nobin", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.Start(context.Background()); err == nil {
		t.Fatal("a start with no binary worked")
	}
	if bad.stderr == nil || bad.stderr.file != nil {
		t.Fatal("a failed start left its output file open")
	}
}

// adoptWithOutput adopts one running VM with plant at vmm.out in its run
// dir. It gives the VM's handle, its stand-in process, the file's path and
// the driver's logs.
func adoptWithOutput(t *testing.T, plant func(t *testing.T, path string)) (*adoptedVMM, *fakeProcess, string, *bytes.Buffer) {
	t.Helper()
	host := stubVMMHost(t)
	d, _, logs := adoptDriver(t)
	const id, pid = "sb-out", 301
	runDir := filepath.Join(d.cfg.RunDir, id)
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(runDir, vmmOutputName)
	plant(t, path)
	proc := newFakeProcess(syscall.SIGKILL)
	host.procs[pid] = proc
	writeRecord(t, d, vmmRecord{SandboxID: id, PID: pid, StartTicks: pid * 10, BootID: "boot-1",
		APISocket: "/sock/" + id, RunDir: runDir, VsockCID: 7, OwnsRunDir: true})
	var n int
	if err := atOnce(t, path, func() error {
		n = d.AdoptRunningVMs(context.Background(), func(context.Context, string) (bool, error) { return true, nil })
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	h, ok := d.vmms[id].(*adoptedVMM)
	if n != 1 || !ok {
		t.Fatalf("adopted %d VMs (%T): %s", n, d.vmms[id], logs)
	}
	return h, proc, path, logs
}

// An adopted VM's output file is opened once, without following a link
// and only when it is a regular file, to read and cut it. A VM whose file
// cannot be opened so is still adopted, with no head and no cut, and
// sandboxd says so.
func TestAdoptOpensTheOutputFileOnce(t *testing.T) {
	plants, target, body, _ := outputPlants(t)
	// The regular file is larger than the head, so the cut has work to do.
	head := "fc said hi\n" + strings.Repeat("q", stderrTailCap-len("fc said hi\n"))
	cases := []struct {
		name    string
		plant   func(t *testing.T, path string)
		head    string
		refused bool
	}{
		{name: "a regular file", head: head, plant: func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(head+strings.Repeat("q", 100)), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "no file (a release before the file)", plant: func(*testing.T, string) {}},
	}
	for _, p := range plants {
		cases = append(cases, struct {
			name    string
			plant   func(t *testing.T, path string)
			head    string
			refused bool
		}{name: p.name, plant: p.plant, refused: true})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _, path, logs := adoptWithOutput(t, tc.plant)
			if h.out != nil {
				h.out.cut(int64(stderrTailCap))
				if info, err := os.Stat(path); err != nil || info.Size() != int64(stderrTailCap) {
					t.Fatalf("the adopted VM's file was not cut: %v, %v", info, err)
				}
			}
			if got := h.StderrTail(); got != tc.head {
				t.Fatalf("StderrTail = %.60q, want %q", got, tc.head)
			}
			if warned := strings.Contains(logs.String(), "VM output file not opened"); warned != tc.refused {
				t.Fatalf("warned %v, want %v: %s", warned, tc.refused, logs)
			}
			assertUntouched(t, target, body)
			out := h.out
			if err := h.Kill(); err != nil {
				t.Fatal(err)
			}
			if out != nil && (out.file != nil || h.StderrTail() != tc.head) {
				t.Fatalf("after the exit: file %v, StderrTail = %.60q", out.file, h.StderrTail())
			}
		})
	}
	// No Wait, Kill or Shutdown: the exit alone closes the file, as it does
	// for a VM this sandboxd started.
	t.Run("a VM that exits on its own has its file closed and its head kept", func(t *testing.T) {
		h, proc, _, _ := adoptWithOutput(t, func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("fc said bye"), 0o600); err != nil {
				t.Fatal(err)
			}
		})
		if h.out == nil {
			t.Fatal("the output file was not opened")
		}
		proc.exit()
		deadline := time.Now().Add(5 * time.Second)
		for {
			h.out.mu.Lock()
			open := h.out.file != nil
			h.out.mu.Unlock()
			if !open {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the VM exited, and its output file is still open")
			}
			time.Sleep(5 * time.Millisecond)
		}
		if got := h.StderrTail(); got != "fc said bye" {
			t.Fatalf("StderrTail = %q", got)
		}
	})
	t.Run("an ended Nitro VM's head is read and the file closed", func(t *testing.T) {
		d, _, _ := adoptDriver(t)
		runDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(runDir, vmmOutputName), []byte("nitro said bye"), 0o600); err != nil {
			t.Fatal(err)
		}
		ended := firecracker.MachineConfig{VcpuCount: 1, MemSizeMib: 512}
		d.adoptEndedNitroVM(vmmRecord{SandboxID: "sb-ended", RunDir: runDir, NitroEnded: &ended})
		h := d.vmms["sb-ended"].(*adoptedVMM)
		if h.out == nil || h.out.file != nil || h.StderrTail() != "nitro said bye" {
			t.Fatalf("out %+v, StderrTail = %q", h.out, h.StderrTail())
		}
	})
	t.Run("split mode: the output is the root helper's", func(t *testing.T) {
		d, _, _ := adoptDriver(t)
		d.split = newFakeSplit(t)
		runDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(runDir, vmmOutputName), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if out := d.adoptedOutput(vmmRecord{SandboxID: "sb-split", RunDir: runDir}); out != nil {
			t.Fatal("split mode opened the output file")
		}
	})
}
