package service

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"github.com/aerol-ai/microvm/internal/identity"
)

// A worker of a split cell keeps the newest approved identity-file version
// it used in a file on its own disk (#2224). A gateway has a floor in the
// gateways' Secret; a worker had none, so after a restart it held nothing
// and took a gateway's answer "the cell holds no approved file", which is
// not signed, and put the Helm file in force. One gateway that is not
// honest, with a changed Helm ConfigMap, could so put a file in force that
// no gateway approved. With the file:
//
//	"none"        refused while the file names a version above 0: the
//	              worker keeps waiting, as a gateway with a floor does
//	older         a version below the file's is refused (below_floor),
//	              and one at it with other bytes (floor_hash)
//	no file       floor 0: a new worker takes "none" as before
//	a bad file    one it cannot read or parse: "none" is refused (fail
//	              closed), but a signed version is taken with no floor
//	              check, and the file is written again at that version
//
// The file is raised only, never lowered, and written durably (temp file,
// fsync, rename, fsync of the folder). It sits next to SB_DB_PATH, so a
// wiped node state clears it too. A pod-mode worker on the default
// emptyDir loses it with the pod, not with a container restart.

// workerIdentityFloorName is the file's name, next to the database.
const workerIdentityFloorName = "identity-approved-floor.json"

// The reasons in aerolvm_identity_floor_file_errors_total{key}: a floor
// file the worker could not read or parse, or could not write.
const (
	workerFloorErrRead  = "read"
	workerFloorErrWrite = "write"
)

// workerFloorErrors counts the floor file's failures. A worker with a bad
// file still refuses "none", but takes any signed version with no floor
// check until it writes the file again: the count makes that visible.
var workerFloorErrors = expvar.NewMap("aerolvm_identity_floor_file_errors_total")

// workerFloorFile is the file's content.
type workerFloorFile struct {
	Version uint64 `json:"version"`
	// ContentSHA256 is the hex SHA-256 of that version's bytes.
	ContentSHA256 string `json:"content_sha256"`
}

// workerIdentityFloor is a worker's floor file, as read at start and as
// raised since.
type workerIdentityFloor struct {
	path string

	mu sync.Mutex
	fl identity.ApprovedFloor
	// read is true once the file was read, found absent, or written.
	read bool
	// err is the last read's or write's failure.
	err error
	// syncDir is the folder fsync after the file's rename; nil is the real
	// one. A test fails it (writeFileAtomicDurableSync).
	syncDir func(*os.File) error
}

// workerIdentityFloorPath is the floor file of this node, "" with no
// database path (then the worker keeps no floor).
func (s *Service) workerIdentityFloorPath() string {
	dir := secretAuditDataDir(s.cfg.DBPath)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, workerIdentityFloorName)
}

// openWorkerIdentityFloor reads the file at path once. A file it cannot
// read is no error here: the floor says so (current), and reads it again.
func openWorkerIdentityFloor(path string) *workerIdentityFloor {
	f := &workerIdentityFloor{path: path}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.loadLocked()
	return f
}

// loadLocked reads the file. Absent is floor 0; anything else that fails
// leaves read false, and floor 0 for raise.
func (f *workerIdentityFloor) loadLocked() {
	raw, err := os.ReadFile(f.path)
	if errors.Is(err, fs.ErrNotExist) {
		f.fl, f.read, f.err = identity.ApprovedFloor{}, true, nil
		return
	}
	if err == nil {
		var fl identity.ApprovedFloor
		if fl, err = parseWorkerFloor(raw); err == nil {
			f.fl, f.read, f.err = fl, true, nil
			return
		}
	}
	workerFloorErrors.Add(workerFloorErrRead, 1)
	f.fl, f.read, f.err = identity.ApprovedFloor{}, false, err
}

// parseWorkerFloor checks the file's content: a version above 0 names the
// SHA-256 of its bytes.
func parseWorkerFloor(raw []byte) (identity.ApprovedFloor, error) {
	var w workerFloorFile
	if err := json.Unmarshal(raw, &w); err != nil {
		return identity.ApprovedFloor{}, fmt.Errorf("parse: %w", err)
	}
	if w.Version == 0 {
		return identity.ApprovedFloor{}, nil
	}
	sum, err := hex.DecodeString(w.ContentSHA256)
	if err != nil || len(sum) != 32 {
		return identity.ApprovedFloor{}, fmt.Errorf("version %d names no SHA-256 of its content", w.Version)
	}
	return identity.ApprovedFloor{Version: w.Version, ContentSHA256: sum}, nil
}

// current is the floor and whether the file was read; it reads the file
// again while it could not, so a file an operator fixed counts at once.
func (f *workerIdentityFloor) current() (identity.ApprovedFloor, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.read {
		f.loadLocked()
	}
	return f.stateLocked()
}

// state is current with no read.
func (f *workerIdentityFloor) state() (identity.ApprovedFloor, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stateLocked()
}

func (f *workerIdentityFloor) stateLocked() (identity.ApprovedFloor, bool, error) {
	return identity.ApprovedFloor{Version: f.fl.Version, ContentSHA256: bytes.Clone(f.fl.ContentSHA256)}, f.read, f.err
}

// forVersions is the floor the version check holds a worker to
// (identity.NewApprovedFiles). A file it cannot read checks nothing: a
// signed version is the customer's approval, and taking one writes the
// file again; only "none" waits for it (mayUsePathFile).
func (f *workerIdentityFloor) forVersions() (identity.ApprovedFloor, bool) {
	fl, read, _ := f.current()
	if !read {
		return identity.ApprovedFloor{}, true
	}
	return fl, true
}

// raise writes version and the SHA-256 of its bytes when it is above the
// floor; a file it could not read holds floor 0, so any version is. A
// write that fails leaves the floor as it was and returns the error: the
// worker keeps the version in its process, and the next version tries
// again. A write whose rename landed but whose folder fsync failed
// (errRenamedNotSynced) moved the file: the floor follows it, since a
// floor below its own file would take "none" that the file, read at the
// next start, refuses (#2299). A raise to the floor's own version runs
// settle.
func (f *workerIdentityFloor) raise(version uint64, sum [32]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if version == f.fl.Version {
		return f.settleLocked()
	}
	if version < f.fl.Version {
		return nil
	}
	raw, err := json.Marshal(workerFloorFile{Version: version, ContentSHA256: hex.EncodeToString(sum[:])})
	if err == nil {
		err = writeFileAtomicDurableSync(f.path, append(raw, '\n'), 0o600, nil, f.syncDir)
	}
	if err != nil {
		workerFloorErrors.Add(workerFloorErrWrite, 1)
		f.err = err
		if errors.Is(err, errRenamedNotSynced) {
			f.fl, f.read = identity.ApprovedFloor{Version: version, ContentSHA256: bytes.Clone(sum[:])}, true
		}
		return err
	}
	f.fl, f.read, f.err = identity.ApprovedFloor{Version: version, ContentSHA256: bytes.Clone(sum[:])}, true, nil
	return nil
}

// settle syncs the folder again after a write that moved the file but
// failed its fsync (errRenamedNotSynced), and clears that mark once it
// works: a raise to the same version and a reset's Again run it (#2299),
// and so does each worker pass (resync).
func (f *workerIdentityFloor) settle() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.settleLocked()
}

// resync is settle for a worker's pass (#2326). A plain pass never raises
// to the version it holds (identity.ApprovedFiles.Offer offers nothing
// for it), so without this a write left unsynced stayed so until the
// next version. It syncs only while the mark is set: a pass after a
// clean write takes the lock and no fsync. synced is true when this call
// cleared the mark.
func (f *workerIdentityFloor) resync() (synced bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !errors.Is(f.err, errRenamedNotSynced) {
		return false, nil
	}
	if err := f.settleLocked(); err != nil {
		return false, err
	}
	return true, nil
}

func (f *workerIdentityFloor) settleLocked() error {
	if !errors.Is(f.err, errRenamedNotSynced) {
		return nil
	}
	if err := syncFolder(filepath.Dir(f.path), f.syncDir); err != nil {
		workerFloorErrors.Add(workerFloorErrWrite, 1)
		return err
	}
	f.err = nil
	return nil
}

// workerMayUsePathFile is mayUsePathFile on a worker: it takes "none" only
// while its floor file names no version. A file it cannot read keeps it
// waiting too (fail closed).
func (s *Service) workerMayUsePathFile(a *approvedIdentity) bool {
	if a.workerFloor == nil {
		return true
	}
	fl, read, err := a.workerFloor.current()
	if read && fl.Version == 0 {
		return true
	}
	if s.floorLogDue(a) {
		if !read {
			s.logger.Warn("identity: a gateway answered that the cell holds no approved identity file, but this worker cannot read its floor file; still waiting",
				"path", a.workerFloor.path, "error", err,
				"hint", "fix or remove the file (see the SandboxdIdentityWaiting runbook); a signed version still ends the wait")
		} else {
			s.logger.Warn("identity: a gateway answered that the cell holds no approved identity file, but this worker used approved version before it restarted; still waiting for it",
				"version", fl.Version, "path", a.workerFloor.path,
				"hint", "a gateway that is behind, or the cell went back; see the SandboxdIdentityWaiting runbook")
		}
	}
	return false
}

// raiseWorkerFloor writes the version a worker took to its floor file. A
// write that fails is logged and counted, and the worker keeps the
// version: in its process "none" never takes it back (#2220).
func (s *Service) raiseWorkerFloor(a *approvedIdentity, ap identity.SignInApproval) {
	if a.workerFloor == nil {
		return
	}
	err := a.workerFloor.raise(ap.Version, ap.ContentSHA256)
	switch {
	case err == nil || s.logger == nil:
	case errors.Is(err, errRenamedNotSynced):
		s.logger.Warn("identity: wrote this worker's approved identity floor file, but could not sync its folder; a crash before the disk catches up may bring back the floor as it was",
			"version", ap.Version, "path", a.workerFloor.path, "error", err)
	default:
		s.logger.Warn("identity: could not write this worker's approved identity floor file; it keeps the version, but a restart before the next write starts from the file as it was",
			"version", ap.Version, "path", a.workerFloor.path, "error", err)
	}
}

// settleWorkerFloor runs resync on a worker's pass. A sync that fails
// keeps the mark and counts key write again (settleLocked), so
// SandboxdIdentityFloorFileErrors stays firing while the disk fails; its
// line is logged at once, then at most once a minute, as floorLogDue
// does for the wait.
func (s *Service) settleWorkerFloor(a *approvedIdentity) {
	if a.workerFloor == nil {
		return
	}
	synced, err := a.workerFloor.resync()
	switch {
	case s.logger == nil:
	case err != nil:
		if s.approvedLogDue(&a.settleLogged) {
			s.logger.Warn("identity: still cannot sync the folder of this worker's approved identity floor file; a crash before the disk catches up may bring back the floor as it was",
				"path", a.workerFloor.path, "error", err,
				"hint", "check the disk under SB_DB_PATH; see the SandboxdIdentityFloorFileErrors runbook")
		}
	case synced:
		s.logger.Info("identity: synced the folder of this worker's approved identity floor file; the file is durable",
			"path", a.workerFloor.path)
	}
}

// logWorkerFloor logs a worker's floor and its file once, at start.
func (s *Service) logWorkerFloor(a *approvedIdentity) {
	if a.workerFloor == nil || s.logger == nil {
		return
	}
	fl, read, err := a.workerFloor.state()
	if !read {
		s.logger.Warn("identity: this worker cannot read its approved identity floor file; it refuses the answer that the cell holds no approved file, and takes a signed version with no floor check",
			"path", a.workerFloor.path, "error", err, "hint", "see the SandboxdIdentityWaiting runbook")
		return
	}
	s.logger.Info("identity: this worker's approved identity floor", "version", fl.Version, "path", a.workerFloor.path)
}

// errWorkerFloorMoved: the floor file no longer holds the floor a reset
// names (a version the worker took meanwhile).
var errWorkerFloorMoved = errors.New("the floor file no longer holds the floor the reset names")

// reset moves the floor from from to to, for an operator's reset
// (#2228), only while the file holds from exactly: the CAS with raise,
// which a pass may run at the same time. A to of version 0 writes
// version 0, so the worker takes "no approved file" again. A write that
// fails before its rename leaves the file and the floor as they were. One
// whose rename landed but whose folder fsync failed (errRenamedNotSynced)
// moved the file: the floor follows it, so show tells the truth and the
// same reset sent again answers Again, and the caller says the reset may
// have been written (#2299).
func (f *workerIdentityFloor) reset(from, to identity.ApprovedFloor) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.read {
		f.loadLocked()
	}
	if !f.read {
		return fmt.Errorf("cannot read the floor file %s: %v", f.path, f.err)
	}
	if f.fl.Version != from.Version || !bytes.Equal(f.fl.ContentSHA256, from.ContentSHA256) {
		return errWorkerFloorMoved
	}
	w := workerFloorFile{Version: to.Version}
	if to.Version > 0 {
		w.ContentSHA256 = hex.EncodeToString(to.ContentSHA256)
	}
	raw, err := json.Marshal(w)
	if err == nil {
		err = writeFileAtomicDurableSync(f.path, append(raw, '\n'), 0o600, nil, f.syncDir)
	}
	if err != nil {
		workerFloorErrors.Add(workerFloorErrWrite, 1)
		if errors.Is(err, errRenamedNotSynced) {
			f.fl, f.read, f.err = identity.ApprovedFloor{Version: to.Version, ContentSHA256: bytes.Clone(to.ContentSHA256)}, true, err
		}
		return err
	}
	f.fl, f.read, f.err = identity.ApprovedFloor{Version: to.Version, ContentSHA256: bytes.Clone(to.ContentSHA256)}, true, nil
	return nil
}
