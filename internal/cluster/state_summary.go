package cluster

import (
	"bufio"
	"bytes"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc64"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/hashicorp/raft"
)

// StateSummaryPrefix starts every StateSummary line, so a reader can take
// them out of a longer key=value file (an online backup's MANIFEST.txt).
const StateSummaryPrefix = "state."

// raftSnapshotsDir and the two file names are hashicorp/raft's
// FileSnapshotStore layout. StateSummary reads them itself: the store's
// constructor writes a test file into the folder, and a summary of a
// restored or live folder must not write.
const (
	raftSnapshotsDir  = "snapshots"
	raftSnapshotMeta  = "meta.json"
	raftSnapshotState = "state.bin"
	raftSnapshotTmp   = ".tmp"
)

// snapshotFileMeta is the part of a FileSnapshotStore meta.json a summary
// reads. The store writes raft.SnapshotMeta's fields at the top level and
// a CRC-64 (ECMA) of state.bin beside them.
type snapshotFileMeta struct {
	Version raft.SnapshotVersion
	ID      string
	Index   uint64
	Term    uint64
	CRC     []byte
}

// StateSummary is `sandboxd state-summary`: what one Raft snapshot in
// raftDir holds, as sorted key=value lines, all starting with
// StateSummaryPrefix. index 0 is the newest snapshot (the one raft would
// restore); any other index must be a snapshot's, or it is an error: a
// drill compares a backup's summary with its restore's, and a summary of
// another snapshot would compare two different states.
//
// The lines are the snapshot's raft index and term, the FSM version, the
// action-log head (sequence and chain hash), and one record count per
// field of the snapshot payload: a list or map's length, else 1 when the
// field holds a value that is not empty and 0 when not. They name no record and hold no value, so
// they can go in a backup's MANIFEST.txt and a drill's report. The same
// snapshot gives the same lines on any host: an online backup writes them
// into MANIFEST.txt from its copy (backupRaftInto), and a restore puts that
// copy back unchanged.
//
// It reads only: the CRC in meta.json is checked, as raft checks it before
// a restore, and the payload is decoded as Restore decodes it.
func StateSummary(raftDir string, index uint64) ([]string, error) {
	return StateSummaryFits(raftDir, index, nil)
}

// StateSummaryFits is StateSummary that first hands fits the size of the
// state.bin it picked, before it reads a byte of it. When fits returns an
// error, nothing is read or decoded, and the error is returned wrapped: a
// caller with a memory limit refuses a file too big for it to decode. The
// size is the picked snapshot's, so a newer snapshot written meanwhile
// is never the one checked in its place. A nil fits checks nothing.
func StateSummaryFits(raftDir string, index uint64, fits func(stateBytes int64) error) ([]string, error) {
	meta, dir, err := pickSnapshot(filepath.Join(raftDir, raftSnapshotsDir), index)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, raftSnapshotState)
	if fits != nil {
		st, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("state summary: %w", err)
		}
		if err := fits(st.Size()); err != nil {
			return nil, fmt.Errorf("state summary: snapshot %s: %w", meta.ID, err)
		}
	}
	// state.bin is read twice, never held whole: once for its CRC, then
	// to decode. A drill's pod has 1 GiB, and the file is the cell's whole
	// state. The CRC comes first, so a damaged file never reaches the
	// decoder, which would trust its length prefixes. gob still buffers
	// the payload's one message while it decodes: that, and what it
	// decodes to, are the memory this takes. sandboxd's own Restore takes
	// more (it reads the file whole first).
	h := crc64.New(crc64.MakeTable(crc64.ECMA))
	if err := readInto(h, path); err != nil {
		return nil, fmt.Errorf("state summary: %w", err)
	}
	if !bytes.Equal(h.Sum(nil), meta.CRC) {
		return nil, fmt.Errorf("state summary: snapshot %s: state.bin does not match the CRC in meta.json", meta.ID)
	}
	payload, err := decodeSnapshotFile(path)
	if err != nil {
		return nil, fmt.Errorf("state summary: snapshot %s: decode: %w", meta.ID, err)
	}
	var seq uint64
	var head string
	if payload.ActionLog != nil {
		seq, head = payload.ActionLog.Last, payload.ActionLog.Head
	}
	if strings.ContainsAny(head, "\r\n") {
		return nil, fmt.Errorf("state summary: snapshot %s: the action-log head is not one line", meta.ID)
	}
	lines := []string{
		fmt.Sprintf("%sraft_index=%d", StateSummaryPrefix, meta.Index),
		fmt.Sprintf("%sraft_term=%d", StateSummaryPrefix, meta.Term),
		fmt.Sprintf("%sfsm_version=%d", StateSummaryPrefix, payload.Version),
		fmt.Sprintf("%saction_log_seq=%d", StateSummaryPrefix, seq),
		fmt.Sprintf("%saction_log_head=%s", StateSummaryPrefix, head),
	}
	v := reflect.ValueOf(payload)
	for i := range v.NumField() {
		f := v.Type().Field(i)
		if !f.IsExported() || f.Name == "Version" {
			continue
		}
		lines = append(lines, fmt.Sprintf("%srecords.%s=%d", StateSummaryPrefix, f.Name, recordCount(v.Field(i))))
	}
	slices.Sort(lines)
	return lines, nil
}

// recordCount is how many records one payload field holds.
func recordCount(v reflect.Value) int {
	switch v.Kind() {
	case reflect.Slice, reflect.Map, reflect.Array:
		return v.Len()
	case reflect.Pointer, reflect.Interface:
		// A record is its value, not the pointer: a server that holds
		// an empty set writes a pointer to it, one that never held one
		// writes nil, and both have no records.
		if v.IsNil() {
			return 0
		}
		return recordCount(v.Elem())
	default:
		if v.IsZero() {
			return 0
		}
		return 1
	}
}

// pickSnapshot finds the snapshot at index in dir (the newest one for 0),
// skipping what raft's FileSnapshotStore skips: unfinished (.tmp) folders,
// folders whose meta.json does not read, and snapshot versions it cannot
// restore. Among snapshots at the same index it takes the newest, in the
// store's order (term, index, ID).
func pickSnapshot(dir string, index uint64) (snapshotFileMeta, string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return snapshotFileMeta{}, "", fmt.Errorf("state summary: %w", err)
	}
	var best *snapshotFileMeta
	var bestDir string
	var held []uint64
	for _, e := range entries {
		if !e.IsDir() || strings.HasSuffix(e.Name(), raftSnapshotTmp) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name(), raftSnapshotMeta))
		if err != nil {
			continue
		}
		var m snapshotFileMeta
		if json.Unmarshal(raw, &m) != nil || m.Version < raft.SnapshotVersionMin || m.Version > raft.SnapshotVersionMax {
			continue
		}
		held = append(held, m.Index)
		if index != 0 && m.Index != index {
			continue
		}
		if best == nil || newerSnapshot(m, *best) {
			best, bestDir = &m, filepath.Join(dir, e.Name())
		}
	}
	if best != nil {
		return *best, bestDir, nil
	}
	if len(held) == 0 {
		return snapshotFileMeta{}, "", errors.New("state summary: " + dir + " holds no Raft snapshot")
	}
	slices.Sort(held)
	return snapshotFileMeta{}, "", fmt.Errorf("state summary: no Raft snapshot at index %d in %s; it holds %s", index, dir, joinUints(held))
}

func newerSnapshot(a, b snapshotFileMeta) bool {
	if a.Term != b.Term {
		return a.Term > b.Term
	}
	if a.Index != b.Index {
		return a.Index > b.Index
	}
	return a.ID > b.ID
}

func joinUints(v []uint64) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = fmt.Sprint(n)
	}
	return strings.Join(s, ", ")
}

// readInto copies the file at path into w, a piece at a time.
func readInto(w io.Writer, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

// decodeSnapshotFile decodes the snapshot payload at path as it reads it,
// as the FSM's restoreSnapshot decodes it: the payload envelope, else the
// bare map[string]Placement a snapshot held before the envelope existed. A
// summary must read every snapshot a restore reads, or a drill fails a disk
// sandboxd starts on. TestStateSummaryReadsTheBareMapFormat restores the
// same bytes through the FSM, so the two cannot drift apart.
func decodeSnapshotFile(path string) (fsmSnapshotPayload, error) {
	var payload fsmSnapshotPayload
	err := decodeGobFile(path, &payload)
	if err == nil {
		return payload, nil
	}
	var legacy map[string]Placement
	if decodeGobFile(path, &legacy) != nil {
		// Neither format: the envelope's error, as restoreSnapshot gives.
		return fsmSnapshotPayload{}, err
	}
	// No version in the bare map: restoreSnapshot takes the highest
	// placement version, so the FSM's version never goes back.
	payload = fsmSnapshotPayload{Placements: legacy}
	for _, p := range legacy {
		payload.Version = max(payload.Version, p.Version)
	}
	return payload, nil
}

// decodeGobFile decodes one gob value from the file at path into v, as it
// reads it.
func decodeGobFile(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return gob.NewDecoder(bufio.NewReader(f)).Decode(v)
}
