package service

import (
	"context"
	"crypto/ed25519"
	"errors"
	"expvar"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/pkg/signing"
)

// The gateways' root on a remote cell's data nodes (#2004). The root signs
// every key-set entry and every revoked-token list (gatewaysigner
// RootKey). Before it the data ring signed them, and every worker holds the
// data ring: a worker could sign an entry of its own, and every other
// worker took it. Now a node checks them only with the roots it pins:
//
//	worker            the root file (SB_GATEWAY_ROOT_FILE): the root
//	                  ConfigMap, mounted read-only. Nothing else.
//	gateway           the root file too, and on a signer gateway also the
//	                  root of the state it holds, so its own entries check
//	                  at once after a root change, before its mount
//	                  catches up.
//
// A node that pins no root checks nothing and takes nothing: no entry, no
// revoked list, no cloud-identity key entry. It never falls back to the
// data ring. The chart lets the gateways' account read and update the
// ConfigMaps (one in the gateways' namespace, one in the workers'). The
// operator's account may only make one that is missing: it updates its own
// ConfigMaps alone, by name (#2463). A worker's account may not, and the
// orchestrator, which Aerol runs, has no access to the customer's cluster.
// A signer gateway writes its root back over anything else it finds there,
// and that pages (SandboxdGatewayRootChanged).

var (
	// gatewayRootsGauge is aerolvm_gateway_roots{key="pinned"}: how many
	// roots this node checks entries with. Set only on a remote cell's
	// data nodes that mount the root ConfigMap or sign, so on every other
	// node the series does not exist: a machine-install remote cell has no
	// gateway signer and no root, and must not page (alert
	// SandboxdGatewayRootMissing: 0 for 10 minutes). 0 is "no root yet"
	// or a list no node can read; a root that does not match is
	// aerolvm_gateway_keys_refused_total{key="unverified"} instead.
	// key="foreign", on a signer gateway only, is how many root ConfigMaps
	// hold something other than its root that it could not write back
	// (noteForeignRootMap). key="denied", also on a signer gateway only,
	// is how many its last publish was refused on (noteRootMapDenied).
	gatewayRootsGauge = expvar.NewMap("aerolvm_gateway_roots")
	// gatewayRootChanges is aerolvm_gateway_root_changes_total{key}: a
	// signer gateway's writes of a root ConfigMap. "first" is a root
	// written to an empty list (a new install, or a list someone emptied);
	// "replaced" is a root written over a ConfigMap that held anything but
	// that root alone (a wiped Secret, a Secret put back from before the
	// root, or something someone else wrote). Every "replaced" pages
	// (SandboxdGatewayRootChanged): nothing in normal running changes the
	// root.
	gatewayRootChanges = expvar.NewMap("aerolvm_gateway_root_changes_total")
)

// errNoGatewayRoot is a key-set check on a node that pins no root.
var errNoGatewayRoot = errors.New("this node pins no gateway root (SB_GATEWAY_ROOT_FILE), so it checks no key-set entry")

// gatewayRootLogEvery is how often a failing root file read or root
// publish is logged again.
const gatewayRootLogEvery = 10 * time.Minute

// gatewayRootState is a remote data node's side of the root.
type gatewayRootState struct {
	mu sync.Mutex
	// rootMaps are the root ConfigMaps' writers on a signer gateway
	// (UseGatewayRootMap), one per namespace; none elsewhere.
	rootMaps []*gatewaysigner.RootMap
	// foreign is, per root ConfigMap (namespace/name), whether its last
	// read found it foreign and the write did not land
	// (noteForeignRootMap).
	foreign map[string]bool
	// denied is, per root ConfigMap, whether the API server refused its
	// last publish (noteRootMapDenied).
	denied map[string]bool
	// fileErr, publishErr and their times throttle the log lines.
	fileErr       string
	fileLogged    time.Time
	publishErr    string
	publishLogged time.Time
}

// UseGatewayRootMap makes this signer gateway publish its root to the
// ConfigMap name in each of namespaces, through api (pkg/daemon, after
// UseGatewaySignerSecret): its own namespace, for the gateways' mounts,
// and the workers', for theirs. Nothing is read here: the pass publishes.
func (s *Service) UseGatewayRootMap(api gatewaysigner.ConfigMapAPI, name string, namespaces ...string) error {
	if len(namespaces) == 0 {
		return errors.New("gateway signer: the root ConfigMap needs a namespace")
	}
	maps := make([]*gatewaysigner.RootMap, 0, len(namespaces))
	for _, ns := range namespaces {
		m, err := gatewaysigner.NewRootMap(api, ns, name)
		if err != nil {
			return err
		}
		maps = append(maps, m)
	}
	r := &s.gatewayRoot
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rootMaps = maps
	return nil
}

// gatewayRoots is every root this node pins now, each once: the root
// file's, then this signer gateway's own. It reads the file at each call:
// it is a few hundred bytes, read at a
// key read (at most one every gatewayKeysRetryWait) or a cloud-identity
// token's check, never on a sandbox token's check.
func (s *Service) gatewayRoots() []ed25519.PublicKey {
	var roots []ed25519.PublicKey
	add := func(rs ...ed25519.PublicKey) {
		for _, r := range rs {
			dup := false
			for _, have := range roots {
				dup = dup || have.Equal(r)
			}
			if !dup {
				roots = append(roots, r)
			}
		}
	}
	add(s.gatewayRootFile()...)
	if g := s.gatewaySigner(); g != nil {
		if own, ok := g.Root(); ok {
			add(own)
		}
	}
	if s.remoteDataNode() && (s.cfg.GatewayRootFile != "" || s.gatewaySigner() != nil) {
		v := new(expvar.Int)
		v.Set(int64(len(roots)))
		gatewayRootsGauge.Set("pinned", v)
	}
	return roots
}

// gatewayRootFile is the roots SB_GATEWAY_ROOT_FILE lists: none when it is
// not set, missing, empty or unreadable. A list it cannot read whole is
// none: a node trusts no part of it.
func (s *Service) gatewayRootFile() []ed25519.PublicKey {
	path := s.cfg.GatewayRootFile
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	var roots []ed25519.PublicKey
	switch {
	case errors.Is(err, fs.ErrNotExist):
		// The chart's ConfigMap has no data until a gateway's first
		// pass, so its mount has no file: a fresh install, not a fault.
		err = errNoRootYet
	case err == nil:
		roots, err = gatewaysigner.ParseRoots(string(raw))
		if err == nil && len(roots) == 0 {
			err = errNoRootYet
		}
	}
	s.noteRootFile(err)
	if err != nil {
		return nil
	}
	return roots
}

// errNoRootYet is a root file that is missing or empty: no gateway has
// published the root yet, or the mount has not caught up.
var errNoRootYet = errors.New("no gateway root yet")

// noteRootFile logs a failing root file read, on a new error and then
// every gatewayRootLogEvery. No root yet is Info, with how long a fresh
// install waits; a file it cannot read is Warn. Neither is a root that
// does not match: that is an entry refused as unverified.
func (s *Service) noteRootFile(err error) {
	r := &s.gatewayRoot
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		r.fileErr = ""
		return
	}
	now := s.signingNow()
	if err.Error() == r.fileErr && now.Sub(r.fileLogged) < gatewayRootLogEvery {
		return
	}
	r.fileErr, r.fileLogged = err.Error(), now
	switch {
	case s.logger == nil:
	case errors.Is(err, errNoRootYet):
		s.logger.Info("gateway root: no gateway root yet; this node takes no gateway key until its mount of the root ConfigMap holds one. On a new install that is one gateway pass (30 s) and one kubelet refresh (up to about 2 minutes)", "path", s.cfg.GatewayRootFile)
	default:
		s.logger.Warn("gateway root: the root file is not readable; this node checks key-set entries only with the roots it holds otherwise", "path", s.cfg.GatewayRootFile, "error", err)
	}
}

// gatewayRootKeySet is the key set of the roots this node pins:
// errNoGatewayRoot with none. Never the data ring's keys.
func (s *Service) gatewayRootKeySet() (signing.KeySet, error) {
	roots := s.gatewayRoots()
	if len(roots) == 0 {
		return signing.KeySet{}, errNoGatewayRoot
	}
	ks, err := gatewaysigner.RootKeySet(roots...)
	if err != nil {
		return signing.KeySet{}, fmt.Errorf("the gateway roots: %w", err)
	}
	return ks, nil
}

// publishGatewayRoot is a signer gateway's root publish, in its pass after
// the Secret is read and before its entries go to the cell: the workers'
// mounts then catch up as soon as they can. Each ConfigMap is written on
// its own, so one the gateway cannot reach holds no other back. It counts
// and logs each change.
func (s *Service) publishGatewayRoot(ctx context.Context, g *gatewaysigner.Signer) {
	r := &s.gatewayRoot
	r.mu.Lock()
	maps := r.rootMaps
	r.mu.Unlock()
	root, ok := g.Root()
	if len(maps) == 0 || !ok {
		return
	}
	var errs []error
	for _, m := range maps {
		res, err := m.Publish(ctx, root)
		s.noteForeignRootMap(m.String(), res)
		s.noteRootMapDenied(m.String(), err)
		if err != nil {
			if res.Foreign {
				err = fmt.Errorf("it holds something other than this gateway's root, and nodes that mount it take what that signed until it is written back: %w", err)
			}
			errs = append(errs, fmt.Errorf("%s: %w", m, err))
			continue
		}
		if !res.Wrote {
			continue
		}
		kind := "first"
		if res.Foreign {
			kind = "replaced"
		}
		gatewayRootChanges.Add(kind, 1)
		if s.logger == nil {
			continue
		}
		if kind == "first" {
			s.logger.Info("gateway root: published the root to the root ConfigMap", "configmap", m.String(), "root_key_id", rootKeyID(root))
			continue
		}
		s.logger.Warn("gateway root: the root ConfigMap held something other than this root, and was written over; once a node's mount holds it, the node drops every key a root no longer listed signed and takes this root's. Find why: a wiped or restored signer Secret, or a write by someone other than the gateways",
			"configmap", m.String(), "root_key_id", rootKeyID(root))
	}
	s.notePublishRoot(errors.Join(errs...))
}

// noteForeignRootMap keeps aerolvm_gateway_roots{key="foreign"}: how many
// of this gateway's root ConfigMaps its last read found holding anything
// but its root alone, and that it could not write back (made immutable,
// say, or the gateways' update right taken away). The list then stands,
// and every node that mounts it takes what a root it lists signed, so the
// gauge stays raised until a read finds the ConfigMap right or a write
// lands (SandboxdGatewayRootChanged). A read that failed says nothing:
// the ConfigMap keeps the verdict of its last read.
func (s *Service) noteForeignRootMap(name string, res gatewaysigner.RootPublish) {
	r := &s.gatewayRoot
	r.mu.Lock()
	defer r.mu.Unlock()
	if !res.Read {
		return
	}
	if r.foreign == nil {
		r.foreign = map[string]bool{}
	}
	r.foreign[name] = res.Foreign && !res.Wrote
	n := 0
	for _, bad := range r.foreign {
		if bad {
			n++
		}
	}
	v := new(expvar.Int)
	v.Set(int64(n))
	gatewayRootsGauge.Set("foreign", v)
}

// noteRootMapDenied keeps aerolvm_gateway_roots{key="denied"}: how many
// of this gateway's root ConfigMaps the API server refused its last
// publish on (401 or 403, to the read or the write). Someone took the
// gateways' right away there, and the gateways no longer watch that
// ConfigMap: a denied read keeps the foreign verdict of the last read, so
// a root someone else then writes neither gets written back nor pages
// SandboxdGatewayRootChanged (#2440). The gauge drops at the first publish
// that gets through, so one refused pass (a Role being replaced) stays
// below SandboxdGatewayRootPublishDenied's 10 minutes. Any other error (the
// API server down, a conflict with another gateway's write) says nothing
// about the right, and keeps the verdict. A taken update right alone does
// not show here while the ConfigMap holds the root, since the gateway
// writes only to correct it. A foreign list it then may not write back
// shows here and in the foreign gauge (SandboxdGatewayRootChanged).
func (s *Service) noteRootMapDenied(name string, err error) {
	denied := errors.Is(err, gatewaysigner.ErrRootMapDenied)
	if err != nil && !denied {
		return
	}
	r := &s.gatewayRoot
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.denied == nil {
		r.denied = map[string]bool{}
	}
	r.denied[name] = denied
	n := 0
	for _, bad := range r.denied {
		if bad {
			n++
		}
	}
	v := new(expvar.Int)
	v.Set(int64(n))
	gatewayRootsGauge.Set("denied", v)
}

// notePublishRoot logs a failing root publish, on a new error and then
// every gatewayRootLogEvery: a gateway that cannot update the ConfigMap
// keeps the root the workers hold, so only a root change needs it.
func (s *Service) notePublishRoot(err error) {
	r := &s.gatewayRoot
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		r.publishErr = ""
		return
	}
	now := s.signingNow()
	if err.Error() == r.publishErr && now.Sub(r.publishLogged) < gatewayRootLogEvery {
		return
	}
	r.publishErr, r.publishLogged = err.Error(), now
	if s.logger != nil {
		s.logger.Warn("gateway root: the root ConfigMap was not updated", "error", err)
	}
}

// rootKeyID names a root in a log line: its pkg/signing key id.
func rootKeyID(root ed25519.PublicKey) string {
	id, err := signing.KeyID(root)
	if err != nil {
		return "unknown"
	}
	return id
}
