package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/privmode"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
)

// workerSpillSink is cov96aManualSink with the WASM workers' spill folder.
func workerSpillSink(t *testing.T) (*fileAuditSink, string) {
	t.Helper()
	s := cov96aManualSink(t)
	dir := filepath.Join(filepath.Dir(s.path), auditlog.WorkerSpillDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	s.workerSpillPath = filepath.Join(dir, auditlog.SpillFileName)
	// A worker takes its lock before it writes a record, which makes it.
	cov96aWrite(t, workerSpillLock(s), nil)
	return s, dir
}

func workerSpillLock(s *fileAuditSink) string {
	return filepath.Join(filepath.Dir(s.workerSpillPath), auditlog.LockFileName)
}

func gapLine(t *testing.T, id string) []byte {
	t.Helper()
	line, err := json.Marshal(auditlog.SpillRecord{Event: SecretAuditEvent{EventID: id, Kind: secretAuditKindGap, Result: secretAuditResultGap, Dropped: 1}})
	if err != nil {
		t.Fatal(err)
	}
	return append(line, '\n')
}

// The workers spill into a folder of their own; the daemon drains it after
// its own spill, and takes only a plain file with one name from it.
func TestDrainWorkerSpill(t *testing.T) {
	t.Run("drained after the daemon's own", func(t *testing.T) {
		s, _ := workerSpillSink(t)
		cov96aWrite(t, s.spillPath, gapLine(t, "daemon-gap"))
		cov96aWrite(t, s.workerSpillPath, gapLine(t, "worker-gap"))
		for s.drainSpill() {
		}
		out, err := os.ReadFile(s.path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(out), "\n") < 2 {
			t.Fatalf("audit log = %q, want both spills", out)
		}
		for _, p := range []string{s.spillPath, s.workerSpillPath} {
			if _, err := os.Stat(p); !os.IsNotExist(err) {
				t.Fatalf("%s left behind: %v", p, err)
			}
		}
	})
	outside := filepath.Join(t.TempDir(), "host-secret")
	cov96aWrite(t, outside, gapLine(t, "host"))
	for name, plant := range map[string]func(s *fileAuditSink) error{
		"symlink":     func(s *fileAuditSink) error { return os.Symlink(outside, s.workerSpillPath) },
		"hard link":   func(s *fileAuditSink) error { return os.Link(outside, s.workerSpillPath) },
		"folder":      func(s *fileAuditSink) error { return os.Mkdir(s.workerSpillPath, 0o700) },
		"empty":       func(s *fileAuditSink) error { return os.WriteFile(s.workerSpillPath, nil, 0o600) },
		"nothing yet": func(*fileAuditSink) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := workerSpillSink(t)
			if err := plant(s); err != nil {
				t.Fatal(err)
			}
			if s.drainSpill() {
				t.Fatal("drained what a worker may not hand the daemon")
			}
			if _, err := os.Lstat(s.spillWorkingPath); !os.IsNotExist(err) {
				t.Fatalf("working segment = %v", err)
			}
			if raw, err := os.ReadFile(outside); err != nil || !strings.Contains(string(raw), "host") {
				t.Fatal("the file a link named was touched")
			}
		})
	}
	t.Run("spill without a lock", func(t *testing.T) {
		s, _ := workerSpillSink(t)
		if err := os.Remove(workerSpillLock(s)); err != nil {
			t.Fatal(err)
		}
		cov96aWrite(t, s.workerSpillPath, gapLine(t, "no-lock"))
		if s.drainSpill() {
			t.Fatal("drained without the workers' lock")
		}
		if _, err := os.Lstat(workerSpillLock(s)); !os.IsNotExist(err) {
			t.Fatalf("the daemon made the workers' lock: %v", err)
		}
	})
	t.Run("lock is a link", func(t *testing.T) {
		s, _ := workerSpillSink(t)
		if err := os.Remove(workerSpillLock(s)); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "nologin")
		if err := os.Symlink(target, workerSpillLock(s)); err != nil {
			t.Fatal(err)
		}
		cov96aWrite(t, s.workerSpillPath, gapLine(t, "link-lock"))
		if s.drainSpill() {
			t.Fatal("drained through a linked lock")
		}
		if _, err := os.Lstat(target); !os.IsNotExist(err) {
			t.Fatalf("the daemon made a file through the workers' link: %v", err)
		}
	})
	t.Run("no worker folder", func(t *testing.T) {
		s := cov96aManualSink(t)
		s.workerSpillPath = filepath.Join(t.TempDir(), "absent", auditlog.SpillFileName)
		if s.drainSpill() {
			t.Fatal("drained a folder that is not there")
		}
		if claimed, err := (&fileAuditSink{}).claimWorkerSpill("w"); claimed || err != nil {
			t.Fatalf("sink without a worker spill claimed %v, %v", claimed, err)
		}
	})
}

func TestPrepareWorkerSpillDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit", auditlog.WorkerSpillDirName)
	s := &Service{cfg: config.Config{WasmWorkerDropPrivs: true, WasmWorkerUID: 61000, WasmWorkerGID: 61000}}
	if err := s.prepareWorkerSpillDir(dir); err != nil {
		t.Fatal(err)
	}
	// It stays sandboxd's: each worker gets a folder of its own inside it.
	st, err := os.Stat(dir)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("spill folder = %v, %v", st, err)
	}
	if uid := int(st.Sys().(*syscall.Stat_t).Uid); uid != os.Geteuid() {
		t.Fatalf("spill folder owner = %d, want sandboxd's %d", uid, os.Geteuid())
	}
	file := filepath.Join(t.TempDir(), "f")
	cov96aWrite(t, file, nil)
	if err := s.prepareWorkerSpillDir(filepath.Join(file, "x")); err == nil {
		t.Fatal("spill folder made under a file")
	}
}

// R3: each worker spills into a folder of its own, and a folder named for
// a sandbox carries only that sandbox's records: a capability for another
// sandbox is refused there.
func TestDrainWorkerSpillFolders(t *testing.T) {
	s, root := workerSpillSink(t)
	s.spillVerify = func(capability string, _ time.Time) (string, string, error) {
		return capability, "inc-" + capability, nil
	}
	mine := filepath.Join(root, "sb-alpha")
	other := filepath.Join(root, "w-0123456789abcdef")
	for _, d := range []string{mine, other} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		cov96aWrite(t, filepath.Join(d, auditlog.LockFileName), nil)
	}
	egress := func(capability, dest string) []byte {
		line, err := json.Marshal(auditlog.SpillRecord{Event: SecretAuditEvent{EventID: dest, Kind: secretAuditKindEgress, Destination: dest, SandboxID: "claimed"}, Capability: capability})
		if err != nil {
			t.Fatal(err)
		}
		return append(line, '\n')
	}
	cov96aWrite(t, filepath.Join(mine, auditlog.SpillFileName), append(egress("alpha", "own.example:443"), egress("beta", "forged.example:443")...))
	cov96aWrite(t, filepath.Join(other, auditlog.SpillFileName), egress("gamma", "host.example:443"))
	// The folders are listed at most once an hour here: everything one
	// listing finds is still drained.
	s.workerScanEvery = time.Hour
	for s.drainSpill() {
	}
	out, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	log := string(out)
	if !strings.Contains(log, "own.example:443") || !strings.Contains(log, "host.example:443") {
		t.Fatalf("records missing from the audit log: %s", log)
	}
	if strings.Contains(log, "forged.example:443") {
		t.Fatal("a record for another sandbox was taken from a sandbox's own folder")
	}
	for _, d := range []string{mine, other} {
		if _, err := os.Stat(filepath.Join(d, auditlog.SpillFileName)); !os.IsNotExist(err) {
			t.Fatalf("%s not drained: %v", d, err)
		}
	}
	if _, err := os.Stat(s.spillWorkingPath + spillFromSuffix); !os.IsNotExist(err) {
		t.Fatalf("folder note left behind: %v", err)
	}
	if spillSandbox(filepath.Join(t.TempDir(), "none")) != "" {
		t.Fatal("a segment without a folder note named a sandbox")
	}

	// A segment that shows up after the listing waits for the next one,
	// so a drain before every audit event does not stat every folder.
	cov96aWrite(t, filepath.Join(other, auditlog.SpillFileName), egress("gamma", "later.example:443"))
	if s.drainSpill() {
		t.Fatal("the folders were listed again within the interval")
	}
	s.workerScanAt = time.Now().Add(-2 * time.Hour)
	for s.drainSpill() {
	}
	if out, _ := os.ReadFile(s.path); !strings.Contains(string(out), "later.example:443") {
		t.Fatal("the next listing did not drain the new segment")
	}
	// A spill folder that is a link, or a plain file, is never listed.
	if err := os.Symlink(other, filepath.Join(root, "sb-link")); err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, filepath.Join(root, "stray"), nil)
	cov96aWrite(t, filepath.Join(other, auditlog.SpillFileName), egress("gamma", "x.example:443"))
	if got := listWorkerSpills(root); len(got) != 1 || got[0] != filepath.Base(other) {
		t.Fatalf("listWorkerSpills = %v", got)
	}
	if listWorkerSpills(filepath.Join(root, "missing")) != nil {
		t.Fatal("a missing root listed folders")
	}

	// A folder whose worker is gone (retired) is drained under the same
	// rule, then removed; an empty retired one is removed too.
	retired := filepath.Join(root, auditlog.WorkerSpillRetiredPrefix+"sb-alpha")
	empty := filepath.Join(root, auditlog.WorkerSpillRetiredPrefix+"w-00")
	for _, d := range []string{retired, empty} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		cov96aWrite(t, filepath.Join(d, auditlog.LockFileName), nil)
	}
	cov96aWrite(t, filepath.Join(retired, auditlog.SpillFileName), append(egress("alpha", "last.example:443"), egress("beta", "forged2.example:443")...))
	s.workerScanAt = time.Time{}
	for s.drainSpill() {
	}
	s.workerScanAt = time.Time{}
	for s.drainSpill() {
	}
	out, _ = os.ReadFile(s.path)
	if !strings.Contains(string(out), "last.example:443") || strings.Contains(string(out), "forged2.example:443") {
		t.Fatalf("retired folder drained wrongly: %s", out)
	}
	for _, d := range []string{retired, empty} {
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Fatalf("retired folder %s kept: %v", d, err)
		}
	}
}

// Only a WASM sandbox's mounts are started for its worker's uid.
func TestMountCtxFor(t *testing.T) {
	s := &Service{cfg: config.Config{WasmWorkerDropPrivs: true, WasmWorkerUID: 61000, WasmWorkerGID: 61000}}
	ctx := context.Background()
	if got := s.mountCtxFor(ctx, &models.Sandbox{Runtime: models.RuntimeDocker}); got != ctx {
		t.Fatal("a container's mounts got a consumer")
	}
	wasmCtx := s.mountCtxFor(ctx, &models.Sandbox{Runtime: models.RuntimeWasm})
	if dropped := worker.ConfinementFor(true, 1, 1).Enabled(); (wasmCtx != ctx) != dropped {
		t.Fatalf("WASM mount ctx changed=%v, want %v", wasmCtx != ctx, dropped)
	}
	s.cfg.WasmWorkerDropPrivs = false
	if s.wasmMountCtx(ctx) != ctx {
		t.Fatal("a consumer with the drop off")
	}
	// Split mode: sandboxd is not root, but the helper drops every worker,
	// so a WASM sandbox's mounts name that consumer, and the helper-backed
	// mount manager first checks the helper lends mount points to WASM
	// hosts (M1 PR 15): one that does not is refused before mounting
	// anything.
	s.cfg.PrivilegeMode, s.cfg.WasmWorkerDropPrivs = privmode.Split, true
	m, err := mounts.NewRemote(slog.New(slog.DiscardHandler), refusingRemote{t}, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.MountAll(s.mountCtxFor(ctx, &models.Sandbox{Runtime: models.RuntimeWasm}), "sb-1",
		[]models.MountSpec{{Type: models.MountTypeNFS, Source: "127.0.0.1:/e", Target: "/mnt"}})
	if !errors.Is(err, mounts.ErrMountsUnavailable) {
		t.Fatalf("a WASM sandbox's mounts on a helper that lends none: %v, want a 501", err)
	}
}

// refusingRemote is a helper that lends no mount points to WASM hosts, and
// fails the test if a mount reaches it.
type refusingRemote struct{ t *testing.T }

func (r refusingRemote) Mount(context.Context, string, mounts.RemoteMode, []models.MountSpec) (mounts.RemoteResult, error) {
	r.t.Fatal("a WASM sandbox's mount reached the root helper")
	return mounts.RemoteResult{}, nil
}

func (refusingRemote) Unmount(context.Context, string, bool) (bool, error) { return false, nil }
func (refusingRemote) Sweep(context.Context, []string) error               { return nil }
func (refusingRemote) Ready() error                                        { return nil }
func (refusingRemote) WasmReady(context.Context) error {
	return fmt.Errorf("%w: the helper lends no mount points to WASM hosts", mounts.ErrMountsUnavailable)
}

// A worker holding its spill lock never stalls the drain: the drain runs on
// the audit writer holding spillMu and the audit lock, so it skips that
// folder for this round (counted) and takes it once the lock is free.
func TestDrainSkipsWorkerHeldSpillLock(t *testing.T) {
	s, root := workerSpillSink(t)
	s.workerScanEvery = 0
	wdir := filepath.Join(root, "sb-held")
	if err := os.Mkdir(wdir, 0o700); err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, filepath.Join(wdir, auditlog.SpillFileName), gapLine(t, "held"))
	lock := filepath.Join(wdir, auditlog.LockFileName)
	cov96aWrite(t, lock, nil)
	f, err := os.OpenFile(lock, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	busy := auditWorkerSpillBusyTotal.Value()
	done := make(chan bool, 1)
	go func() { done <- s.drainSpill() }()
	select {
	case drained := <-done:
		if drained {
			t.Fatal("drained a folder whose lock a worker holds")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the drain waited for a worker's lock")
	}
	if auditWorkerSpillBusyTotal.Value() != busy+1 {
		t.Fatalf("busy count %d -> %d", busy, auditWorkerSpillBusyTotal.Value())
	}
	// The daemon's own spill still goes in meanwhile.
	app := make(chan error, 1)
	go func() { app <- s.appendSpillRecords(auditlog.SpillRecord{Event: SecretAuditEvent{EventID: "daemon"}}) }()
	select {
	case err := <-app:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the daemon's spill waited for a worker's lock")
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	for s.drainSpill() {
	}
	if _, err := os.Stat(filepath.Join(wdir, auditlog.SpillFileName)); !os.IsNotExist(err) {
		t.Fatalf("the folder was not drained once its lock was free: %v", err)
	}
	if out, _ := os.ReadFile(s.path); !strings.Contains(string(out), "ae-") && !strings.Contains(string(out), "held") {
		t.Fatalf("audit log = %s", out)
	}
}

// A folder note left by a crash between claimSpillFrom's note and its
// rename never names the next segment's sandbox: the daemon's own spill is
// drained as the daemon's.
func TestDrainIgnoresStaleFolderNote(t *testing.T) {
	s, _ := workerSpillSink(t)
	s.spillVerify = func(capability string, _ time.Time) (string, string, error) {
		return capability, "inc-" + capability, nil
	}
	cov96aWrite(t, s.spillWorkingPath+spillFromSuffix, []byte("sb-victim"))
	line, err := json.Marshal(auditlog.SpillRecord{Event: SecretAuditEvent{EventID: "e1", Kind: secretAuditKindEgress, Destination: "daemon.example:443"}, Capability: "alpha"})
	if err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, s.spillPath, append(line, '\n'))
	for s.drainSpill() {
	}
	out, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "daemon.example:443") {
		t.Fatalf("the daemon's record was bound to the stale note's sandbox: %s", out)
	}
	if _, err := os.Stat(s.spillWorkingPath + spillFromSuffix); !os.IsNotExist(err) {
		t.Fatalf("stale note kept: %v", err)
	}
}

// TestSplitWorkerSpillSurvivesARestartOnANewPort (#2056): in privilege mode
// split a WASM worker the root helper started outlives a sandboxd restart,
// and with SB_AUDIT_INGEST_PORT=0 the new sandboxd's ingest listens on a
// new port. The worker still posts to the old one, which no one answers,
// so it spills (pkg/wasm/worker TestWorkerEgressSkipsAnIngestThatDoesNotAnswer)
// into the folder sandboxd made for it, readable by sandboxd's group. The
// new sandboxd's drain adds those records to the chain under the folder's
// sandbox, with the key the old one signed their capabilities with.
func TestSplitWorkerSpillSurvivesARestartOnANewPort(t *testing.T) {
	t.Setenv("SB_AUDIT_INGEST_PORT", "")
	t.Setenv("SB_AUDIT_SPILL_DIR", "")
	dbPath := filepath.Join(t.TempDir(), "state.db")
	cfg := config.Config{EgressAttributionEnabled: true, DBPath: dbPath, PrivilegeMode: privmode.Split}
	first := &Service{cfg: cfg}
	if err := first.StartAuditIngestServer(context.Background()); err != nil {
		t.Fatal(err)
	}
	root := os.Getenv("SB_AUDIT_SPILL_DIR")
	if root != filepath.Join(filepath.Dir(dbPath), "audit", auditlog.WorkerSpillDirName) {
		t.Fatalf("spill root %q", root)
	}
	// The split launcher makes the worker's folder; the helper hands it over.
	gid := os.Getgid()
	if gid == 0 {
		// Root's own group is one no worker drops to, so the folder is
		// refused for it. Root reads a folder of any other group (#2383).
		gid = 1
	}
	if err := worker.SharedSpillFolder("sb-alpha", gid); err != nil {
		t.Fatal(err)
	}
	key, err := first.auditIngestSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	mint := func(sandboxID string) string {
		c, err := auditlog.MintEgressCapability(key, sandboxID, "inc-"+sandboxID, time.Now().Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// The folder "sb-alpha" is sandbox "alpha"'s (internal/runtime/wasm
	// sandboxSpillLabel).
	alpha, beta := mint("alpha"), mint("beta")
	first.StopAuditIngestServer()

	second := &Service{cfg: cfg}
	if err := second.StartAuditIngestServer(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(second.StopAuditIngestServer)
	if os.Getenv("SB_AUDIT_SPILL_DIR") != root {
		t.Fatalf("the restart moved the spill root to %q", os.Getenv("SB_AUDIT_SPILL_DIR"))
	}

	// What the worker writes, as the worker writes it in split mode.
	spill := auditlog.SpillFileIn(filepath.Join(root, "sb-alpha"))
	spill.Mode = 0o640
	rec := func(dest, capability string) auditlog.SpillRecord {
		return auditlog.SpillRecord{Event: SecretAuditEvent{EventID: dest, Kind: secretAuditKindEgress, Destination: dest, Network: "tcp"}, Capability: capability}
	}
	if err := spill.AppendRecords([]auditlog.SpillRecord{rec("kept.example:443", alpha), rec("forged.example:443", beta)}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(spill.Path); err != nil || st.Mode().Perm()&0o040 == 0 {
		t.Fatalf("spill file %v, %v: sandboxd's group cannot read it", st, err)
	}

	sink, err := newFileAuditSinkFrom(filepath.Join(filepath.Dir(dbPath), "audit"), fileAuditSinkOptions{
		spillVerify: func(capability string, now time.Time) (string, string, error) {
			k, err := second.auditIngestSigningKey()
			if err != nil {
				return "", "", err
			}
			return auditlog.ParseAndVerifyEgressCapability(k, capability, now)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sink.Close)
	deadline := time.Now().Add(10 * time.Second)
	for {
		for sink.drainSpill() {
		}
		if _, err := os.Stat(spill.Path); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the worker's segment was not drained")
		}
		sink.workerScanAt = time.Time{}
		time.Sleep(10 * time.Millisecond)
	}
	if err := sink.Sync(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(sink.path)
	if err != nil {
		t.Fatal(err)
	}
	var kept, marked bool
	for _, line := range nonEmptyLines(string(raw)) {
		var ev SecretAuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		switch {
		case ev.Kind == secretAuditKindEgress && ev.Destination == "kept.example:443":
			kept = ev.SandboxID == "alpha" && ev.IncarnationID == "inc-alpha"
		case ev.Kind == secretAuditKindEgressUnverified && ev.SandboxID == "alpha":
			marked = true
		case strings.Contains(line, "forged.example"):
			t.Fatalf("another sandbox's record was taken from sb-alpha's folder: %s", line)
		}
	}
	if !kept || !marked {
		t.Fatalf("chain kept=%v marked=%v:\n%s", kept, marked, raw)
	}
	if _, err := scanSecretAuditChain(sink.path); err != nil {
		t.Fatalf("the chain does not verify: %v", err)
	}
}

// spillPadding is whitespace lines: the drain skips them, so a segment can
// be grown to an exact size around the records that matter.
func spillPadding(n int) []byte {
	pad := make([]byte, n)
	for i := range pad {
		pad[i] = ' '
		if i%1024 == 1023 || i == n-1 {
			pad[i] = '\n'
		}
	}
	return pad
}

// #2276: a worker segment over the cap is not read. One spill_too_large gap
// stands in for it, and it is removed. At the cap it is read as before, and
// the daemon's own spill has no cap.
func TestDrainWorkerSpillOverTheCap(t *testing.T) {
	egress := func(t *testing.T, dest string) []byte {
		t.Helper()
		line, err := json.Marshal(auditlog.SpillRecord{Event: SecretAuditEvent{EventID: dest, Kind: secretAuditKindEgress, Destination: dest}, Capability: "alpha"})
		if err != nil {
			t.Fatal(err)
		}
		return append(line, '\n')
	}
	sized := func(head []byte, size int) []byte {
		return append(head, spillPadding(size-len(head))...)
	}
	accept := func(capability string, _ time.Time) (string, string, error) {
		return capability, "inc-" + capability, nil
	}
	drained := func(t *testing.T, s *fileAuditSink) string {
		t.Helper()
		s.workerScanAt = time.Time{}
		for s.drainSpill() {
		}
		out, err := os.ReadFile(s.path)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return string(out)
	}
	tooLarge := `"reason":"` + secretAuditReasonSpillTooLarge + `"`

	for _, tc := range []struct {
		name   string
		folder string // "" is the root folder (a worker kept root)
		size   int
		cut    bool
	}{
		{"root folder, one byte over", "", auditlog.WorkerSpillMaxBytes + 1, true},
		{"own folder, far over", "sb-alpha", 2 * auditlog.WorkerSpillMaxBytes, true},
		{"own folder, at the cap", "sb-alpha", auditlog.WorkerSpillMaxBytes, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, root := workerSpillSink(t)
			s.spillVerify = accept
			dir := root
			if tc.folder != "" {
				dir = filepath.Join(root, tc.folder)
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				cov96aWrite(t, filepath.Join(dir, auditlog.LockFileName), nil)
			}
			cov96aWrite(t, filepath.Join(dir, auditlog.SpillFileName), sized(egress(t, "kept.example:443"), tc.size))
			segments, bytes := auditSpillTooLargeTotal.Value(), auditSpillTooLargeBytesTotal.Value()
			log := drained(t, s)
			if got := strings.Count(log, tooLarge); got != map[bool]int{true: 1, false: 0}[tc.cut] {
				t.Fatalf("spill_too_large gaps = %d in %s", got, log)
			}
			if strings.Contains(log, "kept.example:443") == tc.cut {
				t.Fatalf("records of the segment read = %v, want %v", !tc.cut, !tc.cut)
			}
			wantSegments, wantBytes := int64(0), int64(0)
			if tc.cut {
				wantSegments, wantBytes = 1, int64(tc.size)
			}
			if auditSpillTooLargeTotal.Value()-segments != wantSegments || auditSpillTooLargeBytesTotal.Value()-bytes != wantBytes {
				t.Fatalf("counted %d segments, %d bytes; want %d, %d", auditSpillTooLargeTotal.Value()-segments, auditSpillTooLargeBytesTotal.Value()-bytes, wantSegments, wantBytes)
			}
			for _, p := range []string{filepath.Join(dir, auditlog.SpillFileName), s.spillWorkingPath, s.spillWorkingPath + ".off", s.spillWorkingPath + spillFromSuffix, s.spillWorkingPath + spillSizeSuffix} {
				if _, err := os.Lstat(p); !os.IsNotExist(err) {
					t.Fatalf("%s left behind: %v", p, err)
				}
			}
		})
	}

	t.Run("the daemon's own spill has no cap", func(t *testing.T) {
		s, _ := workerSpillSink(t)
		cov96aWrite(t, s.spillPath, sized(gapLine(t, "daemon-gap"), auditlog.WorkerSpillMaxBytes+1))
		log := drained(t, s)
		if !strings.Contains(log, "daemon-gap") || strings.Contains(log, tooLarge) {
			t.Fatalf("daemon spill over the worker cap: %s", log)
		}
	})

	// A drain that stopped after the gap and its offset does not chain a
	// second; one that stopped before the offset chains it again (a floor
	// can repeat, never vanish).
	for _, tc := range []struct {
		name   string
		offset bool
		want   int
	}{
		{"stopped after the offset", true, 0},
		{"stopped before the offset", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := workerSpillSink(t)
			size := auditlog.WorkerSpillMaxBytes + 10
			cov96aWrite(t, s.spillWorkingPath, sized(egress(t, "resumed.example:443"), size))
			cov96aWrite(t, s.spillWorkingPath+spillFromSuffix, []byte("sb-alpha"))
			if err := keepSpillClaim(s.spillWorkingPath, int64(size)); err != nil {
				t.Fatal(err)
			}
			if tc.offset {
				if err := persistSpillOffset(s.spillWorkingPath+".off", int64(size)); err != nil {
					t.Fatal(err)
				}
			}
			log := drained(t, s)
			if got := strings.Count(log, tooLarge); got != tc.want || strings.Contains(log, "resumed.example:443") {
				t.Fatalf("resumed drain chained %d gaps (want %d): %s", got, tc.want, log)
			}
			if _, err := os.Lstat(s.spillWorkingPath); !os.IsNotExist(err) {
				t.Fatalf("working segment left: %v", err)
			}
		})
	}

	t.Run("the offset cannot be kept", func(t *testing.T) {
		s, _ := workerSpillSink(t)
		size := auditlog.WorkerSpillMaxBytes + 1
		cov96aWrite(t, s.spillWorkingPath, spillPadding(size))
		cov96aWrite(t, s.spillWorkingPath+spillFromSuffix, nil)
		if err := keepSpillClaim(s.spillWorkingPath, int64(size)); err != nil {
			t.Fatal(err)
		}
		if err := s.chainSpillTooLarge(s.spillWorkingPath, "", int64(size)); err == nil {
			t.Fatal("a gap with no offset to keep reported success")
		}
	})
}

// A retired folder goes once its records are taken, with whatever else its
// worker left in it. The worker wrote it, so a link in it is removed as a
// link: what it points at, outside the folder, is untouched.
func TestDrainRemovesRetiredSpillFolders(t *testing.T) {
	s, root := workerSpillSink(t)
	outside := t.TempDir()
	target := filepath.Join(outside, "host-file")
	cov96aWrite(t, target, []byte("keep"))
	targetDir := filepath.Join(outside, "host-dir")
	if err := os.Mkdir(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, filepath.Join(targetDir, "inside"), []byte("keep"))

	left := filepath.Join(root, auditlog.WorkerSpillRetiredPrefix+"w-0000000000000001")
	if err := os.MkdirAll(filepath.Join(left, "sub", "deeper"), 0o700); err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, filepath.Join(left, auditlog.LockFileName), nil)
	cov96aWrite(t, filepath.Join(left, "junk"), []byte("x"))
	cov96aWrite(t, filepath.Join(left, "sub", "deeper", "junk"), []byte("x"))
	for name, to := range map[string]string{"to-file": target, "to-dir": targetDir} {
		if err := os.Symlink(to, filepath.Join(left, name)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, filepath.Join(left, "sub", name)); err != nil {
			t.Fatal(err)
		}
	}
	// A segment with no lock: no worker wrote it. It goes, unread.
	nolock := filepath.Join(root, auditlog.WorkerSpillRetiredPrefix+"w-0000000000000002")
	if err := os.Mkdir(nolock, 0o700); err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, filepath.Join(nolock, auditlog.SpillFileName), gapLine(t, "no-lock-gap"))
	// A live folder with no segment is not the drain's to remove.
	live := filepath.Join(root, "sb-live")
	if err := os.Mkdir(live, 0o700); err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, filepath.Join(live, "junk"), nil)

	malformed := auditSpillMalformedTotal.Value()
	s.workerScanAt = time.Time{}
	for s.drainSpill() {
	}
	for _, d := range []string{left, nolock} {
		if _, err := os.Lstat(d); !os.IsNotExist(err) {
			t.Fatalf("retired folder %s kept: %v", d, err)
		}
	}
	if _, err := os.Stat(live); err != nil {
		t.Fatalf("a live folder was removed: %v", err)
	}
	if got := auditSpillMalformedTotal.Value() - malformed; got != 1 {
		t.Fatalf("lock-less segment counted %d times, want 1", got)
	}
	if out, _ := os.ReadFile(s.path); strings.Contains(string(out), "no-lock-gap") {
		t.Fatal("a segment no worker wrote was chained")
	}
	for _, p := range []string{target, filepath.Join(targetDir, "inside")} {
		if raw, err := os.ReadFile(p); err != nil || string(raw) != "keep" {
			t.Fatalf("%s behind a link was touched: %q, %v", p, raw, err)
		}
	}
	if len(s.workerStuck) != 0 {
		t.Fatalf("stuck = %v", s.workerStuck)
	}
}

// A retired folder the drain cannot empty (in privilege mode split, a
// folder inside it the worker shut) is warned about and counted once, and
// removed on a later scan once it can be.
func TestDrainRetiredSpillFolderThatWillNotGo(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root empties a shut folder")
	}
	s, root := workerSpillSink(t)
	name := auditlog.WorkerSpillRetiredPrefix + "w-0000000000000003"
	shut := filepath.Join(root, name, "shut")
	if err := os.MkdirAll(shut, 0o700); err != nil {
		t.Fatal(err)
	}
	cov96aWrite(t, filepath.Join(shut, "junk"), nil)
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(shut, 0o700) })

	stuck := auditWorkerSpillStuckTotal.Value()
	for range 3 {
		s.workerScanAt = time.Time{}
		for s.drainSpill() {
		}
	}
	if got := auditWorkerSpillStuckTotal.Value() - stuck; got != 1 {
		t.Fatalf("stuck folder counted %d times over three scans, want 1", got)
	}
	if _, ok := s.workerStuck[name]; !ok {
		t.Fatalf("stuck = %v", s.workerStuck)
	}
	if err := os.Chmod(shut, 0o700); err != nil {
		t.Fatal(err)
	}
	s.workerScanAt = time.Time{}
	for s.drainSpill() {
	}
	if _, err := os.Lstat(filepath.Join(root, name)); !os.IsNotExist(err) {
		t.Fatalf("folder kept once it could go: %v", err)
	}
	if len(s.workerStuck) != 0 {
		t.Fatalf("stuck after removal = %v", s.workerStuck)
	}
}

// A retired folder whose lock a worker still holds keeps its segment. The
// driver retires the folder after Supervisor.Stop whatever Stop returned
// (internal/runtime/wasm lifecycle.go), so a worker that did not stop may
// still be spilling into it. The drain skips the busy lock and removes
// nothing; once the lock is free it takes the segment, then the folder.
func TestDrainKeepsARetiredFolderWhoseLockIsBusy(t *testing.T) {
	s, root := workerSpillSink(t)
	s.workerScanEvery = 0
	dir := filepath.Join(root, auditlog.WorkerSpillRetiredPrefix+"w-0000000000000003")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	seg := filepath.Join(dir, auditlog.SpillFileName)
	line := gapLine(t, "live-worker-gap")
	cov96aWrite(t, seg, line)
	lock := filepath.Join(dir, auditlog.LockFileName)
	cov96aWrite(t, lock, nil)
	f, err := os.OpenFile(lock, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	malformed := auditSpillMalformedTotal.Value()
	for range 3 {
		s.workerScanAt = time.Time{}
		if s.drainSpill() {
			t.Fatal("drained a retired folder whose lock a worker holds")
		}
	}
	if raw, err := os.ReadFile(seg); err != nil || string(raw) != string(line) {
		t.Fatalf("the busy folder's segment was touched: %q, %v", raw, err)
	}
	if _, err := os.Lstat(lock); err != nil {
		t.Fatalf("the busy folder's lock was removed: %v", err)
	}
	if d := auditSpillMalformedTotal.Value() - malformed; d != 0 {
		t.Fatalf("a worker's segment counted malformed %d times", d)
	}
	if out, _ := os.ReadFile(s.path); strings.Contains(string(out), "live-worker-gap") {
		t.Fatal("a segment under a held lock was chained")
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	s.workerScanAt = time.Time{}
	for s.drainSpill() {
	}
	if out, _ := os.ReadFile(s.path); !strings.Contains(string(out), "live-worker-gap") {
		t.Fatalf("the segment was not taken once its lock was free: %s", out)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("the folder was kept after its segment was taken: %v", err)
	}
}
