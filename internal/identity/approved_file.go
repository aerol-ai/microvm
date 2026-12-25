package identity

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"sync"

	"github.com/aerol-ai/microvm/pkg/signing"
)

// A split cell's data nodes use only an identity file the customer
// approved (plans/managed-sandbox-plane.md Phase 4i, CEO-D9; #2168 part
// 3). The cell, which Aerol runs, stores the approved file, but it holds
// no data ring and cannot sign one: a customer gateway signs each version
// with the data plane's approval key. So a gateway or worker takes a
// version only when:
//
//	signed        the approval checks under a live approval key the data
//	              ring vouches for (RecordKeys.ApprovalKeys), for this
//	              node's own cell
//	this file     the approval names this version and the SHA-256 of
//	              these bytes
//	newer         it is above the version this node uses; on a gateway
//	              also not below the floor in the gateways' Secret, and of
//	              the floor's content at the floor's version
//	chained       when the node holds the version it was made against,
//	              it names that version's hash
//	valid         it parses as an identity file
//	no new keys   a console proposal adds or changes no jwks_file: that
//	              is a path on the customer's machine, and the customer
//	              cannot see which keys it holds
//
// A proposal is never used: only the cell's current file is offered. A
// file that fails is not used: the node keeps the file it has, counts
// the refusal (aerolvm_identity_approval_refused_total{key}, alert
// SandboxdIdentityApprovalRefused) and logs it once.
//
// The chain and jwks_file checks need the version the approval was made
// against. A node that started after that version was replaced does not
// hold it, and takes a newer version on its signature: the gateway that
// approved it made both checks.

// ApprovedFile is one approved identity-file version as a data node is
// served it: by the cell's feed on a gateway, by a gateway's key feed on
// a worker. Neither source is trusted; the approval is.
type ApprovedFile struct {
	Version  uint64
	Content  []byte
	Approval []byte
}

// ApprovedFloor is the newest version the gateways approved, as their
// Secret holds it (internal/gatewaysigner IdentityFloor). Only a gateway
// reads one.
type ApprovedFloor struct {
	Version       uint64
	ContentSHA256 []byte
}

// The reasons a version is refused: aerolvm_identity_approval_refused_total{key}.
// no_keys, no_cell and no_floor say the node could not check the version
// yet (no gateway key feed has answered since it started, it has no
// cluster CA, or a gateway has not read its signing Secret); the rest say
// a source served a version the customer's gateways did not approve as it
// stands.
const (
	ApprovalRefusedNoKeys     = "no_keys"
	ApprovalRefusedNoCell     = "no_cell"
	ApprovalRefusedNoFloor    = "no_floor"
	ApprovalRefusedUnknownKey = "unknown_key"
	ApprovalRefusedSignature  = "bad_signature"
	ApprovalRefusedOtherCell  = "other_cell"
	ApprovalRefusedVersion    = "version"
	ApprovalRefusedHash       = "hash"
	ApprovalRefusedOlder      = "older"
	ApprovalRefusedBelowFloor = "below_floor"
	ApprovalRefusedFloorHash  = "floor_hash"
	ApprovalRefusedBase       = "base"
	ApprovalRefusedParse      = "parse"
	ApprovalRefusedJWKSFile   = "jwks_file"
)

// approvalRefused is aerolvm_identity_approval_refused_total{key=reason}.
var approvalRefused = expvar.NewMap("aerolvm_identity_approval_refused_total")

// maxRefusalMemo bounds the versions whose refusal was logged. Past it
// the memo starts over, so a source that serves a new bad version on
// every read logs once per read at worst, and never grows the map.
const maxRefusalMemo = 64

// ApprovedFiles checks the versions a remote data node is served and holds
// the one it uses.
type ApprovedFiles struct {
	keys RecordKeys
	// floor is a gateway's Secret floor; nil on a worker.
	floor  func() (ApprovedFloor, bool)
	logger *slog.Logger

	mu   sync.Mutex
	held *approvedHeld
	// refused notes, per version and content hash, the reason last
	// logged, so each bad version is logged once per reason.
	refused map[string]string
}

// approvedHeld is the version a node uses.
type approvedHeld struct {
	file     ApprovedFile
	sha      [32]byte
	cfg      *Config
	approval SignInApproval
}

// NewApprovedFiles is the check on a remote data node. floor is nil on a
// worker. With no keys there is nothing to check against, so it returns
// nil, and a nil *ApprovedFiles holds nothing and takes nothing.
func NewApprovedFiles(keys RecordKeys, floor func() (ApprovedFloor, bool), logger *slog.Logger) *ApprovedFiles {
	if keys == nil {
		return nil
	}
	return &ApprovedFiles{keys: keys, floor: floor, logger: logger, refused: map[string]string{}}
}

// Held is the version this node uses and its approval; ok is false before
// any passed. A gateway serves it to workers.
func (a *ApprovedFiles) Held() (ApprovedFile, SignInApproval, bool) {
	if a == nil {
		return ApprovedFile{}, SignInApproval{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.held == nil {
		return ApprovedFile{}, SignInApproval{}, false
	}
	f := a.held.file
	f.Content, f.Approval = bytes.Clone(f.Content), bytes.Clone(f.Approval)
	return f, a.held.approval, true
}

// HeldVersion is the version this node uses, 0 before any.
func (a *ApprovedFiles) HeldVersion() uint64 {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.held == nil {
		return 0
	}
	return a.held.file.Version
}

// Offer checks f and, when it passes and is newer than the version held,
// holds it and returns it parsed, with its approval. base is the file the
// node uses now: the Helm file before any approved version, for the
// jwks_file rule of a version made against version 0. A version at or
// below the one held is no change (refused as older only when its content
// differs at the same version, or it is below); an offer with no approval
// (the cell holds no approved file yet) is none.
func (a *ApprovedFiles) Offer(f ApprovedFile, base *Config) (*Config, SignInApproval, error) {
	if a == nil || f.Version == 0 || len(f.Approval) == 0 {
		return nil, SignInApproval{}, nil
	}
	sum := sha256.Sum256(f.Content)
	a.mu.Lock()
	held := a.held
	a.mu.Unlock()
	if held != nil && f.Version == held.file.Version && sum == held.sha {
		return nil, SignInApproval{}, nil
	}
	ap, cfg, reason, err := a.check(f, sum, held, base)
	if reason != "" {
		a.refuse(f.Version, sum, reason, err)
		return nil, SignInApproval{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	// Another offer may have held a version since the read above.
	if a.held != nil && a.held.file.Version >= f.Version {
		return nil, SignInApproval{}, nil
	}
	a.held = &approvedHeld{
		file:     ApprovedFile{Version: f.Version, Content: bytes.Clone(f.Content), Approval: bytes.Clone(f.Approval)},
		sha:      sum,
		cfg:      cfg,
		approval: ap,
	}
	return cfg, ap, nil
}

// check runs the rules in order and names the first that f breaks.
func (a *ApprovedFiles) check(f ApprovedFile, sum [32]byte, held *approvedHeld, base *Config) (SignInApproval, *Config, string, error) {
	if held != nil && f.Version <= held.file.Version {
		return SignInApproval{}, nil, ApprovalRefusedOlder,
			fmt.Errorf("identity: approved version %d is not above version %d, which this node uses", f.Version, held.file.Version)
	}
	ap, reason, err := a.verify(f.Approval)
	if reason != "" {
		return SignInApproval{}, nil, reason, err
	}
	if ap.Version != f.Version {
		return SignInApproval{}, nil, ApprovalRefusedVersion,
			fmt.Errorf("identity: the approval is of version %d, served as version %d", ap.Version, f.Version)
	}
	if ap.ContentSHA256 != sum {
		return SignInApproval{}, nil, ApprovalRefusedHash,
			fmt.Errorf("identity: version %d's bytes are not the ones approved", f.Version)
	}
	if a.floor != nil {
		fl, ok := a.floor()
		if !ok {
			return SignInApproval{}, nil, ApprovalRefusedNoFloor,
				errors.New("identity: this gateway has not read its signing Secret, which holds the approved floor, since it started")
		}
		switch {
		case f.Version < fl.Version:
			return SignInApproval{}, nil, ApprovalRefusedBelowFloor,
				fmt.Errorf("identity: version %d is below version %d, which the gateways' Secret holds as approved", f.Version, fl.Version)
		case f.Version == fl.Version && !bytes.Equal(fl.ContentSHA256, sum[:]):
			return SignInApproval{}, nil, ApprovalRefusedFloorHash,
				fmt.Errorf("identity: version %d is not the file the gateways' Secret holds at that version", f.Version)
		}
	}
	// The version this one was made against, when the node holds it.
	var prev *Config
	knowBase := false
	switch {
	case held != nil && ap.BaseVersion == held.file.Version:
		if ap.BaseSHA256 != held.sha {
			return SignInApproval{}, nil, ApprovalRefusedBase,
				fmt.Errorf("identity: version %d was made against another version %d than the one this node uses", f.Version, ap.BaseVersion)
		}
		prev, knowBase = held.cfg, true
	case held == nil && ap.BaseVersion == 0:
		prev, knowBase = base, true
	}
	cfg, err := Parse(f.Content)
	if err != nil {
		return SignInApproval{}, nil, ApprovalRefusedParse, fmt.Errorf("identity: approved version %d: %w", f.Version, err)
	}
	if ap.Source == SignInFromConsole && knowBase {
		if names := JWKSFileChanges(prev, cfg); len(names) > 0 {
			return SignInApproval{}, nil, ApprovalRefusedJWKSFile,
				fmt.Errorf("identity: console version %d adds or changes the jwks_file of issuer %v", f.Version, names)
		}
	}
	return ap, cfg, "", nil
}

// verify checks the approval's signature for one of this node's cells,
// reading the key feed once when it names a key the node does not hold.
func (a *ApprovedFiles) verify(signed []byte) (SignInApproval, string, error) {
	set, _, ok := a.keys.ApprovalKeys()
	if !ok {
		a.keys.RefreshApprovalKeys()
		if set, _, ok = a.keys.ApprovalKeys(); !ok {
			return SignInApproval{}, ApprovalRefusedNoKeys, errNoApprovalKeys
		}
	}
	cells := a.keys.Cells()
	if len(cells) == 0 {
		return SignInApproval{}, ApprovalRefusedNoCell, errors.New("identity: this node has no cell id (no cluster CA)")
	}
	ap, err := verifyForCells(set, cells, signed)
	if errors.Is(err, signing.ErrUnknownKey) {
		a.keys.RefreshApprovalKeys()
		if set, _, ok = a.keys.ApprovalKeys(); ok {
			ap, err = verifyForCells(set, cells, signed)
		}
	}
	switch {
	case err == nil:
		return ap, "", nil
	case errors.Is(err, ErrApprovalOtherCell):
		return SignInApproval{}, ApprovalRefusedOtherCell, err
	case errors.Is(err, signing.ErrUnknownKey):
		return SignInApproval{}, ApprovalRefusedUnknownKey, err
	}
	return SignInApproval{}, ApprovalRefusedSignature, err
}

// verifyForCells is VerifySignInApproval for any of cells: one, or two
// during a CA rotation.
func verifyForCells(set signing.KeySet, cells []string, signed []byte) (SignInApproval, error) {
	var err error
	for _, cell := range cells {
		var ap SignInApproval
		if ap, _, err = VerifySignInApproval(set, cell, signed); err == nil {
			return ap, nil
		}
		if !errors.Is(err, ErrApprovalOtherCell) {
			return SignInApproval{}, err
		}
	}
	return SignInApproval{}, err
}

// JWKSFileChanges names the issuers of next whose jwks_file prev does not
// hold as it is: one prev lacks, or whose url or jwks_file differ. A nil
// prev holds none.
func JWKSFileChanges(prev, next *Config) []string {
	if next == nil {
		return nil
	}
	var out []string
	for _, iss := range next.Issuers {
		if iss.JWKSFile == "" {
			continue
		}
		var was *Issuer
		if prev != nil {
			was, _ = prev.IssuerByName(iss.Name)
		}
		if was == nil || was.JWKSFile != iss.JWKSFile || was.URL != iss.URL {
			out = append(out, iss.Name)
		}
	}
	sort.Strings(out)
	return out
}

// refuse counts one refused offer and logs the version's first refusal
// for this reason.
func (a *ApprovedFiles) refuse(version uint64, sum [32]byte, reason string, err error) {
	approvalRefused.Add(reason, 1)
	key := strconv.FormatUint(version, 10) + ":" + fmt.Sprintf("%x", sum[:8])
	a.mu.Lock()
	if a.refused[key] == reason {
		a.mu.Unlock()
		return
	}
	if len(a.refused) >= maxRefusalMemo {
		clear(a.refused)
	}
	a.refused[key] = reason
	a.mu.Unlock()
	if a.logger == nil {
		return
	}
	switch reason {
	case ApprovalRefusedNoKeys, ApprovalRefusedNoCell, ApprovalRefusedNoFloor:
		a.logger.Warn("identity: could not check an approved identity file yet; keeping the file in use",
			"version", version, "reason", reason, "error", err,
			"hint", "this node has not read the keys, its cell id or the gateways' floor since it started")
	default:
		a.logger.Warn("identity: refused an identity file the customer's gateways did not approve as it stands; keeping the file in use",
			"version", version, "reason", reason, "error", err,
			"hint", "see the SandboxdIdentityApprovalRefused runbook")
	}
}
