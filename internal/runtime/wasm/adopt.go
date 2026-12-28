package wasm

import (
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	wasmpool "github.com/aerol-ai/microvm/internal/pool/wasm"
	"github.com/aerol-ai/microvm/pkg/hostproc"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	"github.com/aerol-ai/microvm/pkg/wasm/worker"
	"github.com/aerol-ai/microvm/pkg/wasmmod"
)

// A WASM sandbox outlives the sandboxd that started it, as a container
// outlives dockerd. Every node upgrade restarts sandboxd, so this is what
// keeps WASM sandboxes running through one. Four parts:
//
//   - Workers start in the workers' cgroup (SetWorkerCgroup), outside
//     sandboxd's unit, so systemd's stop of the unit does not reach them.
//   - Each running instance keeps a record in the driver's records dir
//     (recordsDirName): which worker holds it and on which socket. It names
//     no secrets; the sandbox row has the rest. Releases before this kept
//     it in the sandbox's work dir, the guest's /work; such a record is
//     read once, checked, and moved (readInstanceRecord, AdoptSandbox).
//   - At boot AdoptWorkers takes over the workers left in the cgroup: the
//     resident hosts at once (they are shared), the per-sandbox workers
//     only once a sandbox claims them.
//   - The service then calls AdoptSandbox for each started WASM row: an
//     instance its worker still holds, and says it holds for that sandbox,
//     is registered as if this sandboxd had made it. RestoreSandbox brings
//     back one whose worker did not survive (an upgrade from a release
//     before this, a crash), with its /work files, and FinishAdoption stops
//     every worker nobody claimed.
//
// The run dir is on tmpfs (/run), so a reboot, which ends every worker,
// also ends every record and every /work dir.

// legacyInstanceRecordName is the record a running instance kept in its
// work dir before records moved to recordsDirName.
const legacyInstanceRecordName = "instance.json"

// maxRecordBytes caps a record read. A record is a few hundred bytes; the
// cap is for the one read from a guest's /work.
const maxRecordBytes = 64 << 10

// instanceRecord is what a running instance leaves for the next sandboxd.
type instanceRecord struct {
	SandboxID    string `json:"sandbox_id"`
	Socket       string `json:"socket"`
	WorkerKey    string `json:"worker_key"`
	Resident     bool   `json:"resident,omitempty"`
	WarmPool     bool   `json:"warm_pool,omitempty"`
	ModuleRef    string `json:"module_ref,omitempty"`
	ModulePath   string `json:"module_path,omitempty"`
	ModuleDigest string `json:"module_digest,omitempty"`
	ModuleSize   int64  `json:"module_size,omitempty"`
	EntryExport  string `json:"entry_export,omitempty"`
	MemoryMB     int    `json:"memory_mb,omitempty"`
	// ListenPort is the host port a serving guest listens on (expose_port):
	// its primary listener, the only one an older worker has.
	ListenPort int `json:"listen_port,omitempty"`
	// ListenPorts maps each exposed port to its listener's host port, from
	// a worker that routes per port. A record with ListenPort and without
	// ListenPorts is a worker with one listener for every port.
	ListenPorts map[int]int `json:"listen_ports,omitempty"`
	// ListenEngine is the engine the worker serves HTTP on, when it said.
	ListenEngine string `json:"listen_engine,omitempty"`
}

// ErrNotAdopted: no running instance of the sandbox survived to adopt.
var ErrNotAdopted = errors.New("wasm: no running instance to adopt")

// Host seams, replaced in tests.
var (
	findWorkers = worker.FindWorkers
	// stopProcess reports whether it had to kill (#2382).
	stopProcess = func(p hostproc.Process) bool { return hostproc.StopKilled(p, 3*time.Second) }
)

// workerAdopter is the supervisor half of adoption (worker.Supervisor).
type workerAdopter interface {
	// Adopt's ctx carries the spec the worker was started with
	// (worker.Supervisor.Adopt).
	Adopt(ctx context.Context, key, socketPath string, proc hostproc.Process) bool
}

// workerSurvivor reports whether a supervisor's workers outlive sandboxd
// (worker.Supervisor).
type workerSurvivor interface {
	Survives() bool
}

// SetWorkerCgroup names the cgroup the workers run in, which AdoptWorkers
// lists at boot. The supervisors start their workers there themselves.
func (d *Driver) SetWorkerCgroup(cg *hostproc.Cgroup) {
	d.workerCgroup = cg
}

// instanceRecordPath is a sandbox's record in the driver's records dir. ""
// without a run dir or for an id that is not a sandbox id.
func (d *Driver) instanceRecordPath(sandboxID string) string {
	if d.cfg.RunDir == "" || models.ValidateSandboxID(sandboxID) != nil {
		return ""
	}
	return filepath.Join(d.cfg.RunDir, recordsDirName, sandboxID+".json")
}

// legacyInstanceRecordPath is where releases before recordsDirName kept a
// sandbox's record: in its work dir ("" as for instanceRecordPath).
func (d *Driver) legacyInstanceRecordPath(sandboxID string) string {
	if d.cfg.RunDir == "" || models.ValidateSandboxID(sandboxID) != nil {
		return ""
	}
	return filepath.Join(d.sandboxDir(sandboxID), legacyInstanceRecordName)
}

// recordInstance writes inst's record, whole or not at all. Best-effort: a
// sandbox without a record is restored fresh after a restart instead of
// taken over, and says so in the log. The run dir is on tmpfs, so this is
// one small in-memory write.
func (d *Driver) recordInstance(inst *sandboxInstance) {
	if inst == nil || d.cfg.RunDir == "" {
		return
	}
	path := d.instanceRecordPath(inst.sandboxID)
	err := d.ensureHostDirs()
	if err == nil && path == "" {
		err = fmt.Errorf("not a sandbox id")
	}
	if err != nil {
		if d.logger != nil {
			d.logger.Warn("wasm: running instance not recorded; a sandboxd restart will restart it fresh",
				"sandbox_id", inst.sandboxID, "error", err)
		}
		return
	}
	listen := inst.guestListen()
	d.mu.Lock()
	rec := instanceRecord{
		SandboxID: inst.sandboxID, Socket: inst.socketPath, WorkerKey: inst.workerKey,
		Resident: inst.fromResidentHost, WarmPool: inst.fromWarmPool,
		ModuleRef: inst.moduleRef, ModulePath: inst.modulePath, ModuleDigest: inst.moduleDigest,
		ModuleSize: inst.moduleSize, EntryExport: inst.entryExport, MemoryMB: inst.memoryMB,
		ListenPort: listen.primary, ListenPorts: listen.ports, ListenEngine: listen.engine,
	}
	d.mu.Unlock()
	if err := writeFileAtomic(path, rec); err != nil && d.logger != nil {
		d.logger.Warn("wasm: running instance not recorded; a sandboxd restart will restart it fresh",
			"sandbox_id", inst.sandboxID, "error", err)
	}
}

// readInstanceRecord reads a sandbox's record. ok is false when it has
// none, or none that names a worker this driver gives the sandbox
// (recordRoutesValid). legacy marks a record read from the sandbox's work
// dir, where releases before this kept it: the guest could have written
// that file, so only its routing fields are kept (which worker, on which
// socket), and AdoptSandbox takes the rest from the sandbox row and the
// worker.
func (d *Driver) readInstanceRecord(sandboxID string) (rec instanceRecord, legacy, ok bool) {
	path := d.instanceRecordPath(sandboxID)
	if path == "" {
		return instanceRecord{}, false, false
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return d.readLegacyInstanceRecord(sandboxID)
	}
	if err == nil && json.Unmarshal(raw, &rec) == nil && rec.SandboxID == sandboxID {
		if d.startedBySingle(rec) {
			d.refuseModeChanged(path, rec)
			return instanceRecord{}, false, false
		}
		if d.recordRoutesValid(sandboxID, rec, false) {
			return rec, false, true
		}
	}
	if d.logger != nil {
		d.logger.Warn("wasm adopt: unusable instance record; the sandbox is restored instead",
			"sandbox_id", sandboxID, "path", path, "error", err)
	}
	return instanceRecord{}, false, false
}

// adoptModeChangedTotal counts the sandboxes a sandboxd in privilege mode
// split did not take over because privilege mode single started their
// worker (startedBySingle): each one is started again in split.
var adoptModeChangedTotal = expvar.NewInt("aerolvm_wasm_adopt_mode_changed_total")

// startedBySingle reports whether rec, read by a sandboxd in privilege
// mode split, names a worker privilege mode single started (#2341). Single
// serves every worker, resident host and warm slot on a socket in the run
// dir; split's are the helper's, in its own folder (rootpolicy
// WasmHostSocket). So the socket alone tells them apart, and a record split
// wrote, by any release, with or without anything else in it, is never
// taken for one. Such a worker runs as a user this sandboxd cannot signal,
// with the file modes single gave it: aerolvm-rootd agent-folders stops it
// before this sandboxd starts, and the sandbox is started again in split.
func (d *Driver) startedBySingle(rec instanceRecord) bool {
	if !d.split() || rec.Socket == "" || d.cfg.RunDir == "" {
		return false
	}
	sock := filepath.Clean(rec.Socket)
	sep := string(filepath.Separator)
	return !strings.HasPrefix(sock, filepath.Clean(d.cfg.HelperSockets)+sep) && strings.HasPrefix(sock, filepath.Clean(d.cfg.RunDir)+sep)
}

// refuseModeChanged drops the record at path of a worker privilege mode
// single started, and says so: the caller restores the sandbox in split,
// over its /work. The record goes, so a later restart does not count it
// again.
func (d *Driver) refuseModeChanged(path string, rec instanceRecord) {
	adoptModeChangedTotal.Add(1)
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) && d.logger != nil {
		d.logger.Warn("wasm adopt: the record of a worker privilege mode single started was not removed",
			"sandbox_id", rec.SandboxID, "path", path, "error", err)
	}
	if d.logger != nil {
		d.logger.Warn("wasm adopt refused: the privilege mode changed; privilege mode single started this sandbox's worker, and it is started again in split, with its /work files and without its memory",
			"sandbox_id", rec.SandboxID, "socket", rec.Socket, "resident", rec.Resident, "warm_pool", rec.WarmPool)
	}
}

func (d *Driver) readLegacyInstanceRecord(sandboxID string) (instanceRecord, bool, bool) {
	raw, err := readGuestFile(d.legacyInstanceRecordPath(sandboxID), maxRecordBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return instanceRecord{}, false, false
	}
	var rec instanceRecord
	if err != nil || json.Unmarshal(raw, &rec) != nil || rec.SandboxID != sandboxID || !d.recordRoutesValid(sandboxID, rec, true) {
		if d.logger != nil {
			d.logger.Warn("wasm adopt: the record in the sandbox's work dir names no worker this driver gives it; the sandbox is restored instead",
				"sandbox_id", sandboxID, "error", err)
		}
		return instanceRecord{}, false, false
	}
	return instanceRecord{SandboxID: rec.SandboxID, Socket: rec.Socket, WorkerKey: rec.WorkerKey,
		Resident: rec.Resident, WarmPool: rec.WarmPool}, true, true
}

// readGuestFile reads a small file from a dir the guest can write: not
// through a symlink at its name, which could lead anywhere on the host,
// without blocking on a FIFO, and only a regular file of at most limit
// bytes.
func readGuestFile(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s is over %d bytes", path, limit)
	}
	return raw, nil
}

// recordRoutesValid reports whether a record names, consistently, a worker
// this driver would give the sandbox:
//   - its own worker: its own socket, under its id as the worker key. A
//     legacy record can name only the socket in the sandbox's dir, where
//     releases before this put it; a record of the driver's may name either
//     (an adopted worker keeps the socket it was started on).
//   - a warm-pool slot's worker: a slot socket of the pool over this run
//     dir, under the slot's id. Slot ids are random and in no path a guest
//     sees.
//   - a resident host: one of this run dir's resident sockets, under the
//     host's key. A resident host answers per sandbox whether it holds an
//     instance (HasInstance), and did before any sandboxd adopted one, so
//     naming one gets a record nothing the host does not confirm.
//
// So no record, wherever it was read, names another sandbox's own worker.
func (d *Driver) recordRoutesValid(sandboxID string, rec instanceRecord, legacy bool) bool {
	if rec.Socket == "" {
		return false
	}
	switch {
	case rec.Resident:
		bucketID, index, ok := d.parseResidentSocket(rec.Socket)
		return ok && !rec.WarmPool && rec.WorkerKey == d.residentHostKey(bucketID, index)
	case rec.WarmPool:
		slotID, ok := d.slotFromSocket(rec.Socket)
		return ok && rec.WorkerKey == slotID
	case rec.WorkerKey != sandboxID:
		return false
	case rec.Socket == d.legacyWorkerSocketPath(sandboxID):
		return true
	default:
		return !legacy && rec.Socket == d.workerSocketPath(sandboxID)
	}
}

// writeFileAtomic writes v as JSON at path through a temp file and a
// rename, so a reader never sees half a record.
func writeFileAtomic(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".record-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(raw)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), path)
	}
	if werr != nil {
		_ = os.Remove(tmp.Name())
	}
	return werr
}

// AdoptReport counts what AdoptWorkers found.
type AdoptReport struct {
	ResidentHosts int // resident hosts taken over
	Workers       int // per-sandbox workers held for a sandbox to claim
	Stopped       int // processes stopped: not a worker, unhealthy, or unusable
}

// AdoptWorkers takes over the workers a previous sandboxd left running in
// the workers' cgroup. Call it once at boot, after the supervisors are
// wired and before anything creates, prewarms or reconciles: the prewarm
// would start a second resident host on a socket an adopted one serves.
//
// A resident host is adopted at once when it still answers with its module
// loaded; its instances are claimed by AdoptSandbox. A per-sandbox worker
// is held until a sandbox's record names its socket (FinishAdoption stops
// the rest). Anything else in the cgroup is stopped: nothing would ever
// manage it.
func (d *Driver) AdoptWorkers(ctx context.Context) AdoptReport {
	var report AdoptReport
	find := func() ([]worker.FoundWorker, error) { return findWorkers(d.workerCgroup, d.dialableWorkerSocket) }
	switch {
	case d.workerLister != nil:
		find = func() ([]worker.FoundWorker, error) { return d.workerLister(ctx) }
	case d.workerCgroup == nil:
		return report
	}
	found, err := find()
	if err != nil {
		if d.logger != nil {
			d.logger.Warn("wasm adopt: workers' cgroup unreadable; running workers are not taken over", "error", err)
		}
		return report
	}
	stop := func(f worker.FoundWorker, why string) {
		if d.logger != nil {
			d.logger.Info("wasm adopt: stopping a leftover worker", "pid", f.PID, "socket", f.Socket, "reason", why)
		}
		killed := stopProcess(f.Proc)
		report.Stopped++
		// A worker with no socket, or one outside the driver's dirs, ran no
		// sandbox of this node's: no mark. A resident host this driver will
		// not take back did, and so may a process that names a socket it
		// does not listen on.
		switch {
		case f.Resident:
			d.refusedResidentHostStopped(f.Socket, killed)
		case f.Claimed != "":
			d.unprovenWorkerStopped(f.Claimed, killed)
		}
	}
	for _, f := range found {
		switch {
		case f.Claimed != "":
			// Never taken back on the socket it names: that socket's real
			// worker, found too, is (worker.FoundWorker.Claimed).
			stop(f, "it is not shown to listen on the socket its command line names")
		case f.Socket == "":
			stop(f, "not a worker")
		case f.Resident:
			if why := d.adoptResidentHost(ctx, f); why != "" {
				stop(f, why)
				continue
			}
			// May predate set_audit_binding (audit_refresh.go).
			d.noteAdoptedWorker(f.Socket)
			report.ResidentHosts++
		default:
			if !strings.HasPrefix(f.Socket, filepath.Clean(d.socketsHome())+string(filepath.Separator)) {
				stop(f, "socket outside the run dir")
				continue
			}
			d.residentMu.Lock()
			if d.pendingWorkers == nil {
				d.pendingWorkers = make(map[string]worker.FoundWorker)
			}
			d.pendingWorkers[f.Socket] = f
			d.residentMu.Unlock()
			d.noteAdoptedWorker(f.Socket)
			report.Workers++
		}
	}
	if d.logger != nil && (report.ResidentHosts+report.Workers+report.Stopped) > 0 {
		d.logger.Info("wasm adopt: workers from the previous sandboxd", "resident_hosts", report.ResidentHosts,
			"workers", report.Workers, "stopped", report.Stopped)
	}
	return report
}

// dialableWorkerSocket says whether boot adoption may connect to socket to
// learn who listens on it (worker.FindWorkers). The name comes from a
// process's command line, which the process can rewrite to any path on the
// host, and the connect is made as root, so the answer is yes only for a
// socket this driver names a worker's in privilege mode single:
//
//   - a sandbox's worker: .sockets/<sandbox id>.sock (workerSocketPath);
//   - a resident host: resident/<bucket>[-<n>].sock (residentSocketPath);
//   - a warm slot: pool/<digest prefix>/<slot id>/worker.sock (the pool's
//     WarmOne).
//
// These are folders the driver makes under the run dir, which only root
// writes. And no link may be on the way to it below the run dir, with the
// last name a socket, checked with lstat. The run dir itself is the
// operator's setting and is taken as given.
//
// Anything else is never connected to. That includes the socket a worker
// from a release before .sockets listened on, in its sandbox's dir: the
// guest's /work, where the guest can swap it for a link to any socket on
// the host (legacyWorkerSocketName). Such a worker is only Claimed, so it
// is stopped here.
func (d *Driver) dialableWorkerSocket(socket string) bool {
	runDir := filepath.Clean(d.cfg.RunDir)
	if d.cfg.RunDir == "" || filepath.Clean(socket) != socket {
		return false
	}
	var ok bool
	switch dir, name := filepath.Split(socket); filepath.Clean(dir) {
	case filepath.Join(runDir, socketsDirName):
		id, isSocket := strings.CutSuffix(name, ".sock")
		ok = isSocket && models.ValidateSandboxID(id) == nil
	case filepath.Join(runDir, "resident"):
		_, _, ok = parseResidentSocket(runDir, socket)
	default:
		_, ok = wasmpool.SlotFromSocket(runDir, socket)
	}
	return ok && socketWithNoLinkBelow(runDir, socket)
}

// socketWithNoLinkBelow reports whether socket is a socket file under base
// with no link at any name below base: each folder on the way is a real
// folder and the last name is a socket, all seen with lstat. The folders
// are the driver's own and only root writes them, so nothing can swap a
// name for a link between this check and the connect.
func socketWithNoLinkBelow(base, socket string) bool {
	rel, err := filepath.Rel(base, socket)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	names := strings.Split(rel, string(filepath.Separator))
	path := base
	for i, name := range names {
		path = filepath.Join(path, name)
		st, err := os.Lstat(path)
		if err != nil {
			return false
		}
		if i == len(names)-1 {
			return st.Mode().Type() == fs.ModeSocket
		}
		if !st.IsDir() {
			return false
		}
	}
	return false
}

// adoptResidentHost registers a running resident host in its bucket. It
// returns why it could not, or "".
func (d *Driver) adoptResidentHost(ctx context.Context, f worker.FoundWorker) string {
	if !d.residentHostEnabled() {
		return "resident hosts are off"
	}
	bucketID, index, ok := d.parseResidentSocket(f.Socket)
	if !ok {
		return "not a resident host socket"
	}
	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	loaded, err := d.newWorkerClient(f.Socket).InstanceLoaded(checkCtx, "")
	cancel()
	if err != nil || !loaded {
		return fmt.Sprintf("does not answer with its module loaded (loaded=%v, err=%v)", loaded, err)
	}
	adopter, ok := d.residentSupervisor.(workerAdopter)
	if !ok || !adopter.Adopt(worker.WithCompileCacheOnStart(ctx, func() string { return d.compileCacheNamed(residentCacheName(bucketID)) }), d.residentHostKey(bucketID, index), f.Socket, f.Proc) {
		return "resident supervisor cannot adopt it"
	}
	now := time.Now()
	d.residentMu.Lock()
	if d.residentBuckets == nil {
		d.residentBuckets = make(map[string]*residentBucket)
	}
	b := d.residentBuckets[bucketID]
	if b == nil {
		b = &residentBucket{id: bucketID}
		d.residentBuckets[bucketID] = b
	}
	d.residentMu.Unlock()
	b.mu.Lock()
	b.hosts = append(b.hosts, &residentHost{socket: f.Socket, index: index, ready: true, lastCheck: now, idleSince: now})
	if index >= b.nextIndex {
		// A spill host started later must not reuse a surviving host's
		// socket.
		b.nextIndex = index + 1
	}
	b.mu.Unlock()
	return ""
}

// residentSocketName is <bucket>.sock or <bucket>-<n>.sock (n >= 2), with a
// bucket id from residentBucketID.
var residentSocketName = regexp.MustCompile(`^((?:o[0-9a-f]{16}-)?[0-9a-f]{16}-[0-9]+mb)(?:-([0-9]+))?\.sock$`)

// parseResidentSocket reads the bucket id and host index back off a
// resident host's socket path (residentSocketPath).
func parseResidentSocket(runDir, socket string) (string, int, bool) {
	if filepath.Dir(socket) != filepath.Join(runDir, "resident") {
		return "", 0, false
	}
	m := residentSocketName.FindStringSubmatch(filepath.Base(socket))
	if m == nil {
		return "", 0, false
	}
	if m[2] == "" {
		return m[1], 0, true
	}
	n, err := strconv.Atoi(m[2])
	if err != nil || n < 2 {
		return "", 0, false
	}
	return m[1], n - 1, true
}

// AdoptSandbox takes over the running instance of a started sandbox, found
// through its record: on its resident host, or on its own worker. The
// instance must still answer; anything else is ErrNotAdopted, and the
// caller restores the sandbox instead. hostMounts are the sandbox's mount
// binds, as for StartSandbox.
func (d *Driver) AdoptSandbox(ctx context.Context, sb *models.Sandbox, hostMounts []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	if sb == nil {
		return nil, ErrNotAdopted
	}
	d.mu.Lock()
	if inst := d.byID[sb.ID]; inst != nil {
		state := d.runtimeState(inst)
		d.mu.Unlock()
		return state, nil
	}
	d.mu.Unlock()
	rec, legacy, ok := d.readInstanceRecord(sb.ID)
	if !ok {
		return nil, ErrNotAdopted
	}
	if d.workerInWorkDir(sb.ID, rec) {
		d.retireWorkDirWorker(sb.ID, rec, legacy)
		return nil, ErrNotAdopted
	}
	modulePath, moduleSize, moduleDigest := rec.ModulePath, rec.ModuleSize, firstNonEmpty(rec.ModuleDigest, sb.ModuleDigest)
	if legacy {
		// It passed the checks, so it is one an older sandboxd wrote. It
		// does not stay where the guest can write it: an adoption below
		// records the instance in the driver's dir, and so does a restore.
		_ = os.Remove(d.legacyInstanceRecordPath(sb.ID))
		// The module comes from the row, as for a restore, never from a
		// path the guest could have written. Before the worker is claimed:
		// a failure leaves the worker to FinishAdoption and the sandbox to
		// a restore, which resolves the same way.
		resolved, err := d.moduleFromRow(ctx, sb)
		if err != nil {
			if d.logger != nil {
				d.logger.Warn("wasm adopt: module of a pre-upgrade sandbox not resolved; it is restored instead",
					"sandbox_id", sb.ID, "error", err)
			}
			return nil, ErrNotAdopted
		}
		modulePath, moduleSize = resolved.Path, resolved.SizeBytes
		moduleDigest = firstNonEmpty(sb.ModuleDigest, resolved.Digest)
	}
	legacyRoot := d.legacyRoot(sb.ID, hostMounts)
	var host *residentHost
	var bucket *residentBucket
	if rec.Resident {
		if bucket, host = d.residentHostBySocket(rec.Socket); host == nil {
			return nil, ErrNotAdopted
		}
		st, err := d.instanceStatus(ctx, rec.Socket, sb.ID)
		if err != nil || !st.Loaded || st.Foreign(sb.ID) {
			return nil, ErrNotAdopted
		}
	} else if !d.adoptOwnWorker(ctx, d.adoptedStartCtx(ctx, sb, rec, legacyRoot), sb.ID, rec) {
		return nil, ErrNotAdopted
	}
	listen := guestListenState{primary: rec.ListenPort, ports: rec.ListenPorts, engine: rec.ListenEngine}
	if legacy && !rec.Resident {
		// The worker's own answer, not a number the guest could have
		// written. A record from /work is from a release whose workers have
		// one listener for every port.
		listen = guestListenState{primary: d.workerListenPort(rec.Socket, sb.ID)}
	}
	// A listener and no per-port map: a worker from an older release. It
	// is never sent a port number (guestHTTPProxy) nor asked for per-port
	// listeners.
	listen.legacy = listen.primary > 0 && len(listen.ports) == 0

	workDir := d.sandboxDir(sb.ID)
	inst := &sandboxInstance{
		sandboxID:          sb.ID,
		ownerRef:           sb.OwnerRef,
		legacyRoot:         legacyRoot,
		moduleRef:          firstNonEmpty(rec.ModuleRef, sb.ModuleRef, sb.Image),
		modulePath:         modulePath,
		moduleSize:         moduleSize,
		moduleDigest:       moduleDigest,
		socketPath:         rec.Socket,
		workDir:            workDir,
		workerKey:          rec.WorkerKey,
		fromWarmPool:       rec.WarmPool,
		fromResidentHost:   rec.Resident,
		status:             models.SandboxStatusStarted,
		entryExport:        firstNonEmpty(rec.EntryExport, "_start"),
		baseEnv:            copyStringMap(sb.Env),
		baseArgs:           wasmArgsFromSandbox(sb),
		preopens:           preopensFromBinds(workDir, hostMounts),
		cpu:                sb.CPU,
		memoryMB:           rec.MemoryMB,
		diskGB:             sb.DiskGB,
		durability:         sb.Durability,
		resolvedListenPort: listen.primary,
		listenPorts:        listen.ports,
		legacyListen:       listen.legacy,
		listenEngine:       listen.engine,
	}
	if inst.memoryMB <= 0 {
		inst.memoryMB = sb.MemoryMB
	}
	if inst.memoryMB <= 0 {
		inst.memoryMB = d.cfg.DefaultMemoryMB
	}
	// The worker still enforces the network state it had; the driver's own
	// copy, which every later instantiation carries, comes from the row.
	blockIn, blockOut := sandboxNetworkBlocks(sb)
	d.seedNetworkBlocks(sb.ID, blockIn, blockOut)
	d.seedNetworkPolicy(sb.ID, sb.NetworkAllowOut, sb.NetworkDenyOut, sb.NetworkEgressMode == models.NetworkEgressModeLearn)
	if host != nil {
		bucket.mu.Lock()
		host.live++
		host.idleSince = time.Time{}
		bucket.mu.Unlock()
		inst.residentSlotHeld = true
	} else {
		d.noteWorkerSpawnCount(inst)
	}
	d.mu.Lock()
	d.byID[sb.ID] = inst
	d.mu.Unlock()
	// Its capability is of unknown age, maybe of the ingest key before a
	// rotation: the boot pass hands it a new one (audit_refresh.go).
	d.noteAdoptedWorker(inst.socketPath)
	if legacy {
		d.recordInstance(inst)
	}
	if d.logger != nil {
		d.logger.Info("wasm adopt: running sandbox taken over", "sandbox_id", sb.ID, "resident", rec.Resident,
			"socket", rec.Socket, "record_moved", legacy)
	}
	return d.runtimeState(inst), nil
}

// moduleFromRow resolves the module a stored sandbox runs, pinned to the
// digest it was created with, as StartSandbox does.
func (d *Driver) moduleFromRow(ctx context.Context, sb *models.Sandbox) (*wasmmod.ResolvedModule, error) {
	if d.resolver == nil {
		return nil, fmt.Errorf("module resolver not configured")
	}
	ref := firstNonEmpty(strings.TrimSpace(sb.ModuleRef), strings.TrimSpace(sb.Image))
	if ref == "" {
		return nil, fmt.Errorf("module_ref is required")
	}
	return d.resolvePinned(wasmmod.WithCatalogueOwner(ctx, sb.OwnerRef), ref, sb.ModuleDigest, moduleAuthFromSandbox(sb))
}

// instanceStatusReader is the status question that also says whose
// instance a worker holds (workerClientAdapter). A client without it
// answers as a worker from before that would.
type instanceStatusReader interface {
	InstanceStatus(ctx context.Context, sandboxID string) (worker.InstanceStatus, error)
}

// instanceStatus asks the worker on socket about sandboxID's instance.
func (d *Driver) instanceStatus(ctx context.Context, socket, sandboxID string) (worker.InstanceStatus, error) {
	checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	client := d.newWorkerClient(socket)
	if r, ok := client.(instanceStatusReader); ok {
		return r.InstanceStatus(checkCtx, sandboxID)
	}
	loaded, err := client.InstanceLoaded(checkCtx, sandboxID)
	return worker.InstanceStatus{Loaded: loaded}, err
}

// workerInWorkDir reports whether rec names the sandbox's own worker on
// the socket releases before socketsDirName used: in the sandbox's dir,
// which is its guest's /work.
func (d *Driver) workerInWorkDir(sandboxID string, rec instanceRecord) bool {
	return !rec.Resident && !rec.WarmPool && rec.Socket != "" && rec.Socket == d.legacyWorkerSocketPath(sandboxID)
}

// retireWorkDirWorker stops the pre-upgrade worker rec names without ever
// connecting to it, and the caller restores the sandbox fresh over its
// kept /work, on a socket in the driver's own dir.
//
// Why not ask it, as adoptOwnWorker asks a worker: its socket is in the
// guest's /work, so the guest can replace it with a (relative) link to
// another sandbox's pre-upgrade socket. A worker of those releases answers
// for any sandbox id and has no holder check, so whatever answers on that
// path proves nothing, and adopting through it would route this sandbox to
// another sandbox's guest. Checking the peer's pid on each connection
// (SO_PEERCRED, LOCAL_PEERPID) would have to follow the worker through
// every respawn, which would listen in /work again, and every dial path
// (requests, streams, kills, the proxy); not dialing there at all closes
// it for good. Boot adoption does not connect there either
// (dialableWorkerSocket): such a worker is found only as Claimed, and
// AdoptWorkers has stopped it already, its end the node's gap. So what is
// held here is a worker a worker lister reported on that socket, never one
// found through the path. The cost is one fresh start, on the upgrade, for
// sandboxes still on such a worker: their files stay, their memory does
// not.
func (d *Driver) retireWorkDirWorker(sandboxID string, rec instanceRecord, legacy bool) {
	d.residentMu.Lock()
	f, found := d.pendingWorkers[rec.Socket]
	if found {
		delete(d.pendingWorkers, rec.Socket)
	}
	d.residentMu.Unlock()
	if found {
		d.adoptedWorkerStopped(rec.Socket, sandboxID, stopProcess(f.Proc))
	}
	if legacy {
		// It is ours (it passed the checks); it does not stay in /work.
		_ = os.Remove(d.legacyInstanceRecordPath(sandboxID))
	}
	// The worker's socket goes too, so nothing finds it again. Anything
	// else at that name (a link, a file) is the guest's, and stays.
	if st, err := os.Lstat(rec.Socket); err == nil && st.Mode()&fs.ModeSocket != 0 {
		_ = os.Remove(rec.Socket)
	}
	if d.logger != nil {
		d.logger.Warn("wasm adopt: the sandbox's worker is from a release that kept its socket in the guest's /work; "+
			"it is stopped without being contacted and the sandbox is restored over its files (memory is lost)",
			"sandbox_id", sandboxID, "socket", rec.Socket, "worker_found", found)
	}
}

// adoptOwnWorker takes over the per-sandbox (or warm-slot) worker rec
// names, once that worker answers for sandboxID. start is the spec it was
// started with (adoptedStartCtx).
func (d *Driver) adoptOwnWorker(ctx, start context.Context, sandboxID string, rec instanceRecord) bool {
	if !d.hasPendingWorker(rec.Socket) {
		return false
	}
	// Asked before the claim: a worker that holds another sandbox's
	// instance stays pending for that sandbox's own adoption, unclaimed and
	// running.
	st, err := d.instanceStatus(ctx, rec.Socket, sandboxID)
	if err == nil && st.Foreign(sandboxID) {
		if d.logger != nil {
			d.logger.Warn("wasm adopt: the worker a record names holds another sandbox; not taken over",
				"sandbox_id", sandboxID, "socket", rec.Socket)
		}
		return false
	}
	if !d.claimWorker(start, sandboxID, rec) {
		return false
	}
	if err != nil || !st.Loaded {
		_ = d.supervisor.Stop(rec.WorkerKey)
		return false
	}
	// A worker from before identity answers (!st.Checked) cannot say whose
	// instance it holds. It is taken on the record's word, and that word
	// can only name this sandbox's own socket in the driver's dir or a warm
	// slot's (recordRoutesValid): none of them is in a guest's /work
	// (workerInWorkDir).
	return true
}

// hasPendingWorker reports whether AdoptWorkers holds a worker on socket
// that no sandbox has claimed yet.
func (d *Driver) hasPendingWorker(socket string) bool {
	d.residentMu.Lock()
	defer d.residentMu.Unlock()
	_, ok := d.pendingWorkers[socket]
	return ok
}

// workerListenPort asks a worker which host port its guest listens on; 0
// for none or no answer (the next port sync then starts the listener
// again).
func (d *Driver) workerListenPort(socket, sandboxID string) int {
	port, err := d.newWorkerClient(socket).ResolvedListenPort(sandboxID)
	if err != nil || port < 0 {
		return 0
	}
	return port
}

// residentHostBySocket finds an adopted (or live) resident host.
func (d *Driver) residentHostBySocket(socket string) (*residentBucket, *residentHost) {
	d.residentMu.Lock()
	buckets := make([]*residentBucket, 0, len(d.residentBuckets))
	for _, b := range d.residentBuckets {
		buckets = append(buckets, b)
	}
	d.residentMu.Unlock()
	for _, b := range buckets {
		b.mu.Lock()
		for _, h := range b.hosts {
			if h.socket == socket && h.ready {
				b.mu.Unlock()
				return b, h
			}
		}
		b.mu.Unlock()
	}
	return nil, nil
}

// adoptedStartCtx is the spec a sandbox's adopted worker was started with
// (#2382), handed to the supervisor with it, so the supervisor's Stop
// reads the worker's stop file where it wrote it, and a crash respawns it
// as it was started. A sandbox's own worker started with workerStartCtx:
// its spill folder, its owner's compile cache, and root only for a
// legacy-root sandbox. The cache is made only if the supervisor starts it
// again (WithCompileCacheOnStart): boot adoption does no cache work.
// legacyRoot comes from the sandbox's own mounts (Driver.legacyRoot), never
// from the worker: a worker cannot ask to be respawned as root. A warm slot
// a sandbox took was started by the pool, confined, with the spill folder
// named for its socket and its slot's own compile cache: it keeps all
// three (#2422). The cache is keyed by the slot's folder, which in
// privilege mode split is not its socket's, so it is found again from the
// record (warmSlotDir), as the pool found it (wasmpool slotDirFrom).
func (d *Driver) adoptedStartCtx(ctx context.Context, sb *models.Sandbox, rec instanceRecord, legacyRoot bool) context.Context {
	if rec.WarmPool {
		if dir := d.warmSlotDir(rec.Socket, rec.ModuleDigest); dir != "" {
			ctx = worker.WithCompileCacheOnStart(ctx, func() string { return d.SlotCompileCache(dir) })
		}
		return ctx
	}
	ownerRef := sb.OwnerRef
	ctx = worker.WithCompileCacheOnStart(ctx, func() string { return d.compileCacheFor(ownerRef) })
	return sandboxWorkerSpec(ctx, sb.ID, legacyRoot)
}

// claimWorker hands the per-sandbox worker a record names to the
// supervisor, under the record's key, with start, the spec it was started
// with (adoptedStartCtx). One the supervisor cannot take is stopped here,
// and its end marked under sandboxID (#2382).
func (d *Driver) claimWorker(start context.Context, sandboxID string, rec instanceRecord) bool {
	d.residentMu.Lock()
	f, ok := d.pendingWorkers[rec.Socket]
	if ok {
		delete(d.pendingWorkers, rec.Socket)
	}
	d.residentMu.Unlock()
	if !ok {
		return false
	}
	adopter, isAdopter := d.supervisor.(workerAdopter)
	if !isAdopter || rec.WorkerKey == "" || !adopter.Adopt(start, rec.WorkerKey, rec.Socket, f.Proc) {
		d.adoptedWorkerStopped(rec.Socket, sandboxID, stopProcess(f.Proc))
		return false
	}
	return true
}

// FinishAdoption stops the per-sandbox workers no sandbox claimed: a
// stopped or destroyed sandbox's, or a warm-pool slot's (the pool starts
// empty at boot). It returns how many it stopped.
func (d *Driver) FinishAdoption() int {
	d.residentMu.Lock()
	left := d.pendingWorkers
	d.pendingWorkers = nil
	d.residentMu.Unlock()
	for _, f := range left {
		id := d.leftoverWorkerSandbox(f.Socket)
		if d.logger != nil {
			d.logger.Info("wasm adopt: stopping a worker no running sandbox claims", "pid", f.PID, "socket", f.Socket, "sandbox_id", id)
		}
		d.adoptedWorkerStopped(f.Socket, id, stopProcess(f.Proc))
	}
	return len(left)
}

// leftoverStatusWait bounds the question FinishAdoption asks a leftover
// worker that is not on a sandbox's own socket (a warm slot): which
// sandbox it holds. It runs at boot, once per such worker, before a stop
// that may take 3 s anyway.
const leftoverStatusWait = 500 * time.Millisecond

// leftoverWorkerSandbox names the sandbox a worker no running sandbox
// claimed was serving, or "" for none it can prove (#2382). A worker on a
// sandbox's own socket served that sandbox: the socket is named for it,
// by sandboxd. Any other (a warm slot that a sandbox took) is asked which
// sandbox it holds, and its answer counts only when that sandbox's record
// names this socket: a worker that lied would otherwise mark another
// tenant's sandbox.
func (d *Driver) leftoverWorkerSandbox(socket string) string {
	if _, slot := d.slotFromSocket(socket); !slot {
		name := strings.TrimSuffix(filepath.Base(socket), ".sock")
		for _, id := range []string{name, strings.TrimPrefix(name, "w-")} {
			if models.ValidateSandboxID(id) == nil && d.workerSocketPath(id) == socket {
				return id
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), leftoverStatusWait)
	defer cancel()
	st, err := d.instanceStatus(ctx, socket, "")
	if err != nil || !st.Checked || st.SandboxID == "" {
		return ""
	}
	if rec, legacy, ok := d.readInstanceRecord(st.SandboxID); ok && !legacy && rec.Socket == socket {
		return st.SandboxID
	}
	return ""
}

// adoptedWorkerStopped marks the end of a worker a previous sandboxd
// started, which this driver stopped itself (#2382): no supervisor ran it,
// so no end observer hears of it. killed says the stop had to send
// SIGKILL. Its spill folder is its sandbox's own, or the one named for its
// socket (a warm slot's). sandboxID is "" when it served none known: the
// end is still counted and logged, under no sandbox.
func (d *Driver) adoptedWorkerStopped(socket, sandboxID string, killed bool) {
	own := worker.SpillLabel(context.Background(), socket)
	labels := []string{own}
	var served []string
	if sandboxID != "" {
		labels = append([]string{sandboxSpillLabel(sandboxID)}, labels...)
		served = []string{sandboxID}
	}
	if end := worker.AdoptedWorkerEnd(killed, labels...); end != "" {
		d.markWorkerEnd(socket, served, end)
	}
	retireAdoptedSpill(own)
}

// retireAdoptedSpill retires the spill folder named for the socket of a
// worker boot adoption stopped itself, after its stop file was read, as
// Supervisor.Stop retires the folder of a worker it stops (#2422). No
// worker this sandboxd starts writes there: a sandbox's own worker writes
// in its sandbox's folder, which stays (the sandbox may start again), and
// a warm slot gets a new id. A refused resident host's index can be given
// to a new host, but AdoptWorkers stops it before any restore or prewarm
// starts one. Records still in the folder are kept for the drain.
func retireAdoptedSpill(label string) {
	worker.RemoveSpillFolder(label)
}

// HasWorkDir reports whether the sandbox's work dir (its /work) is still
// there: after a sandboxd restart it is, after a reboot it is not.
func (d *Driver) HasWorkDir(sandboxID string) bool {
	if d.cfg.RunDir == "" || models.ValidateSandboxID(sandboxID) != nil {
		return false
	}
	st, err := os.Stat(d.sandboxDir(sandboxID))
	return err == nil && st.IsDir()
}

// RestoreSandbox brings back a started sandbox whose instance did not
// survive a sandboxd restart: a new instance over the same work dir, so
// its /work files are kept. It goes where a create would put it: the
// resident host, unless the sandbox has public traffic or exposed ports.
// Memory of the old instance is gone; a serving guest is started again by
// the next port sync.
func (d *Driver) RestoreSandbox(ctx context.Context, sb *models.Sandbox, hostMounts []mounts.ContainerBind) (*models.SandboxRuntimeState, error) {
	if sb == nil {
		return nil, fmt.Errorf("restore: nil sandbox")
	}
	public := sb.AllowPublicTraffic != nil && *sb.AllowPublicTraffic
	if !d.residentHostEnabled() || public || len(sb.ExposedPorts) > 0 || d.resolver == nil || d.legacyRoot(sb.ID, hostMounts) {
		return d.StartSandbox(ctx, sb, hostMounts)
	}
	ref := firstNonEmpty(strings.TrimSpace(sb.ModuleRef), strings.TrimSpace(sb.Image))
	if ref == "" {
		return nil, fmt.Errorf("restore sandbox %s: module_ref is required", sb.ID)
	}
	ownerCtx := wasmmod.WithCatalogueOwner(ctx, sb.OwnerRef)
	resolved, err := d.resolvePinned(ownerCtx, ref, sb.ModuleDigest, moduleAuthFromSandbox(sb))
	if err != nil {
		return nil, err
	}
	if resolved.Digest == "" {
		return d.StartSandbox(ctx, sb, hostMounts)
	}
	memoryMB := sb.MemoryMB
	if memoryMB <= 0 {
		memoryMB = d.cfg.DefaultMemoryMB
	}
	return d.createOnResidentHost(ownerCtx, requestFromSandbox(sb), sb.ID, ref, resolved, memoryMB, hostMounts, nil)
}

// requestFromSandbox is the create request a stored sandbox was made from,
// as far as an instantiation needs it.
func requestFromSandbox(sb *models.Sandbox) models.CreateSandboxRequest {
	return models.CreateSandboxRequest{
		Runtime:            models.RuntimeWasm,
		ModuleRef:          sb.ModuleRef,
		Image:              sb.Image,
		Env:                copyStringMap(sb.Env),
		ContainerCommand:   append([]string(nil), sb.ContainerCommand...),
		CPU:                sb.CPU,
		MemoryMB:           sb.MemoryMB,
		DiskGB:             sb.DiskGB,
		Durability:         sb.Durability,
		AllowPublicTraffic: sb.AllowPublicTraffic,
		NetworkBlockAll:    sb.NetworkBlockAll,
		NetworkAllowOut:    sb.NetworkAllowOut,
		NetworkDenyOut:     sb.NetworkDenyOut,
		NetworkEgressMode:  sb.NetworkEgressMode,
	}
}

// KeepOnShutdown reports whether the shutdown drain must leave a sandbox's
// instance alone instead of checkpointing it: its worker outlives
// sandboxd, or it is on a resident host, which serves no checkpoint (its
// instance keeps no memory between execs; its state is the /work files,
// which outlive the restart either way). Checkpointing such an instance
// failed on the resident host and tore down a worker that would have
// survived (T14: passivate_failed for good).
func (d *Driver) KeepOnShutdown(sandboxID string) bool {
	d.mu.Lock()
	inst := d.byID[sandboxID]
	d.mu.Unlock()
	if inst == nil {
		return false
	}
	if inst.fromResidentHost {
		return true
	}
	s, ok := d.supervisor.(workerSurvivor)
	return ok && s.Survives()
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// refusedResidentHostStopped marks the end of a resident host that boot
// adoption would not take back and stopped (#2382), when it may have lost
// records: killed, or its stop file says so. Which sandboxes it served is
// only in their records, read later, one sandbox at a time, so the mark is
// one for the node (the recorder's sandbox ""), with no count: records of
// any sandbox on this node may be missing. It is read like any worker this
// driver adopted and stopped itself (worker.AdoptedWorkerEnd), in the spill
// folder a resident host has, the one named for its socket.
func (d *Driver) refusedResidentHostStopped(socket string, killed bool) {
	own := worker.SpillLabel(context.Background(), socket)
	d.nodeWorkerEnd(worker.AdoptedWorkerEnd(killed, own),
		"wasm adopt: a resident host not taken back ended without writing the egress records it held; records of this node's sandboxes may be missing", socket)
	retireAdoptedSpill(own)
}

// unprovenWorkerStopped marks the end of a process boot adoption stopped
// because its command line names a socket it was not shown to listen on
// (worker.FoundWorker.Claimed). That socket is another worker's, none, or
// one boot adoption does not connect to (dialableWorkerSocket), so nothing
// says which sandboxes the process served: a loss is the
// node's gap, as a refused resident host's is. Its end is read from the
// kill alone; the stop file in the folder the socket names is that
// socket's worker's, not this process's, and is left alone.
func (d *Driver) unprovenWorkerStopped(claimed string, killed bool) {
	d.nodeWorkerEnd(worker.AdoptedWorkerEnd(killed),
		"wasm adopt: a process in the workers' group not shown to listen on the socket it names was killed; records of this node's sandboxes may be missing", claimed)
}

// nodeWorkerEnd writes a worker's end as the node's gap (no sandbox), when
// it is one.
func (d *Driver) nodeWorkerEnd(end worker.WorkerEnd, msg, socket string) {
	if end == "" {
		return
	}
	d.mu.Lock()
	note := d.workerGap
	d.mu.Unlock()
	if d.logger != nil {
		d.logger.Warn(msg, "socket", socket, "cause", string(end))
	}
	if note != nil {
		note("", string(end))
	}
}
