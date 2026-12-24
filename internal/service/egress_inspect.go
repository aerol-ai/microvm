package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/aerol-ai/microvm/internal/egress"
	"github.com/aerol-ai/microvm/internal/egress/inspect"
	"github.com/aerol-ai/microvm/internal/runtime"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/mounts"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// TLS inspection's node CA (plans/egress-domain-filtering.md §5.9, P3-1).
// sandboxd creates it the first time a sandbox asks for inspection, keeps
// the key sealed with the node cipher, and hands it to the gateway, which
// mints leaves from it. A sandbox created with inspect rules gets the CA
// certificate and environment that point its TLS clients at a bundle of
// its own trust store plus the CA; nothing else trusts it. A failover
// recreate builds the bundle again from the new node's CA, so trust follows
// the node that terminates TLS.

// ErrEgressInjectRecreate is a live policy change that injects an env key
// the sandbox already holds in clear (409, P3-2): only keys withheld at
// create can be protected.
var ErrEgressInjectRecreate = errors.New("recreate the sandbox with this inject rule: only env keys withheld at create can be injected")

// ErrEgressInspectRecreate is a live policy change that adds an inspect
// rule to a container sandbox created without one: trusting the node's CA
// is set up at create (409).
var ErrEgressInspectRecreate = errors.New("recreate the sandbox with inspect rules: trusting the egress gateway's CA is set up at create")

// Paths inside an inspect sandbox. toolboxd builds the bundle at start, in a
// small tmpfs any user can write, from the image's own trust store and the
// CA, so the image's custom CAs keep working.
const (
	inspectCAPath     = "/etc/aerolvm/egress-ca.pem"
	inspectBundleDir  = "/run/aerolvm"
	inspectBundlePath = "/run/aerolvm/ca-bundle.pem"
)

// inspectEnv points TLS clients at the bundle. A variable the create already
// sets wins: the owner chose their own trust store (Java's is a known gap).
var inspectEnv = map[string]string{
	"SSL_CERT_FILE":            inspectBundlePath,
	"REQUESTS_CA_BUNDLE":       inspectBundlePath,
	"PIP_CERT":                 inspectBundlePath,
	"CURL_CA_BUNDLE":           inspectBundlePath,
	"NODE_EXTRA_CA_CERTS":      inspectCAPath,
	"AEROLVM_EGRESS_CA":        inspectCAPath,
	"AEROLVM_EGRESS_CA_BUNDLE": inspectBundlePath,
}

// egressCARecord is the CA at rest: the certificate in clear, the key
// sealed.
type egressCARecord struct {
	CertPEM   string `json:"cert_pem"`
	SealedKey []byte `json:"sealed_key"`
}

func (s *Service) egressCADir() string {
	return filepath.Join(filepath.Dir(s.cfg.DBPath), "egress-ca")
}

func (s *Service) egressCACertPath() string { return filepath.Join(s.egressCADir(), "node-ca.pem") }

// ensureEgressCA returns the node CA, creating it on first use. Same lazy
// single-flight shape as EnsureLayer4Ready: the pointer is the latch.
func (s *Service) ensureEgressCA() (egress.InspectCA, error) {
	if ca := s.egressCA.Load(); ca != nil {
		return *ca, nil
	}
	s.egressCAMu.Lock()
	defer s.egressCAMu.Unlock()
	if ca := s.egressCA.Load(); ca != nil {
		return *ca, nil
	}
	ca, ok, err := s.loadEgressCA()
	if err != nil {
		return egress.InspectCA{}, err
	}
	if !ok {
		if ca, err = s.createEgressCA(); err != nil {
			return egress.InspectCA{}, err
		}
	}
	s.egressCA.Store(&ca)
	return ca, nil
}

// loadEgressCA reads the CA from disk; ok is false when there is none yet.
func (s *Service) loadEgressCA() (egress.InspectCA, bool, error) {
	if ca := s.egressCA.Load(); ca != nil {
		return *ca, true, nil
	}
	raw, err := os.ReadFile(filepath.Join(s.egressCADir(), "ca.json"))
	if errors.Is(err, os.ErrNotExist) {
		return egress.InspectCA{}, false, nil
	}
	if err != nil {
		return egress.InspectCA{}, false, fmt.Errorf("egress inspection CA: %w", err)
	}
	var rec egressCARecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return egress.InspectCA{}, false, fmt.Errorf("egress inspection CA: %w", err)
	}
	ring := s.dataRing()
	if ring == nil {
		return egress.InspectCA{}, false, errors.New("egress inspection CA: no node cipher to open its key")
	}
	key, err := ring.Decrypt(rec.SealedKey)
	if err != nil {
		return egress.InspectCA{}, false, fmt.Errorf("egress inspection CA key: %w", err)
	}
	ca := egress.InspectCA{CertPEM: []byte(rec.CertPEM), KeyPEM: key}
	// The certificate sandboxes mount must exist even if only ca.json
	// survived (a restore, a hand-copied state dir).
	if err := writeFileAtomic(s.egressCACertPath(), ca.CertPEM, 0o644); err != nil {
		return egress.InspectCA{}, false, err
	}
	return ca, true, nil
}

func (s *Service) createEgressCA() (egress.InspectCA, error) {
	// The CA signs certificates for the customer's sandbox traffic: its key
	// is the customer's data (key_rings.go).
	ring := s.dataRing()
	if ring == nil {
		return egress.InspectCA{}, errors.New("egress inspection needs the node cipher to seal its CA key")
	}
	name := "aerolvm-node"
	if c := s.Cluster(); c != nil && c.SelfNodeID() != "" {
		name = c.SelfNodeID()
	}
	certPEM, keyPEM, err := inspect.GenerateCA("AerolVM egress inspection CA ("+name+")", time.Now())
	if err != nil {
		return egress.InspectCA{}, err
	}
	sealed, err := ring.Encrypt(keyPEM)
	if err != nil {
		return egress.InspectCA{}, fmt.Errorf("seal egress inspection CA key: %w", err)
	}
	raw, _ := json.Marshal(egressCARecord{CertPEM: string(certPEM), SealedKey: sealed})
	if err := os.MkdirAll(s.egressCADir(), 0o700); err != nil {
		return egress.InspectCA{}, fmt.Errorf("egress inspection CA: %w", err)
	}
	// The certificate first: a crash between the writes leaves no record,
	// and the next create makes a fresh CA.
	if err := writeFileAtomic(s.egressCACertPath(), certPEM, 0o644); err != nil {
		return egress.InspectCA{}, err
	}
	if err := writeFileAtomic(filepath.Join(s.egressCADir(), "ca.json"), raw, 0o600); err != nil {
		return egress.InspectCA{}, err
	}
	s.logger.Info("egress: created the node's TLS inspection CA", "path", s.egressCACertPath())
	return egress.InspectCA{CertPEM: certPEM, KeyPEM: keyPEM}, nil
}

func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("egress inspection CA: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return fmt.Errorf("egress inspection CA: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("egress inspection CA: %w", err)
	}
	return nil
}

// pushEgressCA hands the gateway the CA once per gateway connection; the
// gateway keeps it in memory only. Callers hold egressMu or run before any
// attach that needs it.
//
// A push and a revoke's clear never overlap, and a push re-checks the
// revoke under the same lock: one already in flight when the key is
// revoked reaches the gateway before the clear does, never after it, and
// none starts once the key is revoked (eng D4).
func (s *Service) pushEgressCA(ctx context.Context, ca egress.InspectCA) error {
	if s.egressCAPushed.Load() {
		return nil
	}
	s.egressCAPushMu.Lock()
	defer s.egressCAPushMu.Unlock()
	if s.KeyRevoked() {
		return fmt.Errorf("%w: %w", ErrEgressGatewayUnavailable, secrets.ErrKeyRevoked)
	}
	if s.egressCAPushed.Load() {
		return nil
	}
	if s.cfg.CredentialKeyCustody == secrets.CustodyWrapped {
		// The revoke bound: a sandboxd whose key was revoked cannot boot to
		// send clear_inspect_ca, so the gateway drops the CA once this node
		// has been silent that long (plans/customer-key-custody.md §10).
		ca.DropAfterSeconds = int64((s.cfg.SecretProviderRecheckInterval * time.Duration(s.cfg.SecretProviderRevokeAfter)).Seconds())
	}
	if err := s.egressGateway().SetInspectCA(ctx, ca); err != nil {
		return fmt.Errorf("%w: hand the gateway its inspection CA: %v", ErrEgressGatewayUnavailable, err)
	}
	s.egressCAPushed.Store(true)
	return nil
}

// resyncEgressCA sends an existing CA to a gateway that just (re)connected,
// before its Sync, so inspect sandboxes it re-attaches are never left
// without one. A node that never inspected has nothing to send.
func (s *Service) resyncEgressCA(ctx context.Context) error {
	s.egressCAPushed.Store(false)
	// A revoked node never resends the CA, even to a gateway that just
	// restarted without it (eng D4); one that came back without having
	// restarted still holds it if the revoke's clear never reached it.
	if s.KeyRevoked() {
		s.retryEgressCAClear(ctx)
		return nil
	}
	// Under egressCAMu, as the revoke's drop is: a load that raced the
	// revoke is dropped after it, never kept.
	s.egressCAMu.Lock()
	ca, ok, err := s.loadEgressCA()
	if err == nil && ok {
		s.egressCA.Store(&ca)
	}
	s.egressCAMu.Unlock()
	if err != nil || !ok {
		return err
	}
	if err := s.pushEgressCA(ctx, ca); err != nil && !errors.Is(err, secrets.ErrKeyRevoked) {
		return err
	}
	return nil
}

// prepareInspect readies a container create with inspect rules: the CA
// exists and the gateway has it, and the sandbox gets the CA file, the
// bundle's tmpfs and the environment. Runs before the runtime create; the
// first inspect create on a node also pays the CA generation.
func (s *Service) prepareInspect(ctx context.Context, env map[string]string, rules []models.EgressRule) ([]mounts.ContainerBind, map[string]string, error) {
	ca, err := s.ensureEgressCA()
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrEgressGatewayUnavailable, err)
	}
	if err := s.EnsureEgressGatewayReady(ctx); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrEgressGatewayUnavailable, err)
	}
	if err := s.pushEgressCA(ctx, ca); err != nil {
		return nil, nil, err
	}
	out := maps.Clone(env)
	if out == nil {
		out = map[string]string{}
	}
	for k, v := range inspectEnv {
		if _, set := out[k]; !set {
			out[k] = v
		}
	}

	binds := []mounts.ContainerBind{
		{HostPath: s.egressCACertPath(), ContainerPath: inspectCAPath, ReadOnly: true},
		{ContainerPath: inspectBundleDir, Tmpfs: true},
	}
	return binds, out, nil
}

// withheldKeys are the env keys a container sandbox gets placeholders for
// (P3-2): the ones its inject rules name, plus any its spec already
// withheld, which stay withheld for the sandbox's life.
func withheldKeys(req *models.CreateSandboxRequest) []string {
	keys := append([]string(nil), req.EgressWithheldEnv...)
	for _, k := range injectKeys(req.NetworkEgressRules) {
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	return keys
}

// adoptEnvLoader returns the env a start hands a containerd warm-pool
// container again (runtime.EnvIdentityStarter), or a Nitro Firecracker VM
// booted afresh from its kept disk (a KVM restore never calls it: the
// restored memory holds the env). The container got its env in the adopt
// frame, so its spec holds none, and the re-adopt must carry
// exactly what the create's driver request did: the sealed env (which
// startSandboxLocked has already loaded into sb.Env) with placeholders for
// the keys the egress gateway injects (P3-2), as createSandbox builds it.
// Inspect rules' env never needs rebuilding here: their binds keep a create
// off the pool. The withheld keys are the stored ones (they stay withheld
// for the sandbox's life) plus what its current rules inject; the store is
// read only when the driver calls this, which is only for a container
// adopted with env, so no other start does more work. A store error fails
// the start rather than risk a real value where a placeholder belongs.
func (s *Service) adoptEnvLoader(sb *models.Sandbox) runtime.AdoptEnvLoader {
	env, id, rules := sb.Env, sb.ID, sb.NetworkEgressRules
	return func(ctx context.Context) (map[string]string, error) {
		st, err := s.store.GetEgressState(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("load withheld env keys: %w", err)
		}
		return withholdEnv(env, withheldKeys(&models.CreateSandboxRequest{EgressWithheldEnv: st.Withheld, NetworkEgressRules: rules})), nil
	}
}

// withholdEnv replaces keys' values in a copy of env with placeholders.
func withholdEnv(env map[string]string, keys []string) map[string]string {
	if len(keys) == 0 {
		return env
	}
	out := maps.Clone(env)
	if out == nil {
		out = map[string]string{}
	}
	for _, k := range keys {
		if _, ok := out[k]; ok {
			out[k] = egresspolicy.InjectPlaceholder(k)
		}
	}
	return out
}

// checkInjectKeys requires every injected env key to exist in a sandbox's
// sealed env, for a runtime that never shows the env to the sandbox
// (isolate).
func (s *Service) checkInjectKeys(ctx context.Context, sb *models.Sandbox, keys []string) error {
	env, err := s.loadEnv(ctx, sb.ID, sb.AuditIncarnationID)
	if err != nil {
		return err
	}
	return requireInjectKeys(env, keys)
}

// injectKeys lists the env keys a rule set injects.
func injectKeys(rules []models.EgressRule) []string {
	return egresspolicy.InjectEnvKeys(egressRuleSpecs(rules))
}

func requireInjectKeys(env map[string]string, keys []string) error {
	for _, k := range keys {
		if _, ok := env[k]; !ok {
			return fmt.Errorf("%w: network_egress_rules inject secret_ref env:%s: the sandbox's env has no %s", egresspolicy.ErrInvalid, k, k)
		}
	}
	return nil
}

// egressPid returns the host pid of a sandbox's init process, which the
// gateway traces connections from when rules name binaries (P3-3); 0 when
// none do, or when the runtime can't say (the gateway then refuses the
// flows those rules cover rather than guess).
func (s *Service) egressPid(ctx context.Context, sb *models.Sandbox) int {
	if !hasBinariesRule(sb.NetworkEgressRules) || sb.ContainerID == "" {
		return 0
	}
	cr, err := s.containerRuntimeForSandbox(sb)
	if err != nil {
		return 0
	}
	lookup, ok := cr.(interface {
		ContainerPID(ctx context.Context, containerRef string) (int, error)
	})
	if !ok {
		return 0
	}
	pid, err := lookup.ContainerPID(ctx, sb.ContainerID)
	if err != nil {
		s.logger.Warn("egress: sandbox pid unavailable; its per-binary flows are refused", "sandbox_id", sb.ID, "error", err)
		return 0
	}
	// Remembered by container, so a restart (a new container, a new init
	// process) is never answered with the old pid.
	s.egressPids.Store(sb.ID, egressPidEntry{container: sb.ContainerID, pid: pid})
	return pid
}

type egressPidEntry struct {
	container string
	pid       int
}

// ErrEgressProcidRefused refuses an executable lookup for a sandbox that
// isn't a started, gateway-mode sandbox with per-binary rules on this node.
var ErrEgressProcidRefused = errors.New("egress: no per-binary rules to trace for this sandbox")

// EgressProcidAuthorize answers the gateway's executable lookup (review
// finding 16) for one sandbox: the pid of its init process from sandboxd's
// own record, and the paths its rules list, the only ones it may be asked
// about. The gateway names a sandbox, never a pid.
func (s *Service) EgressProcidAuthorize(ctx context.Context, sandboxID string) (int, []string, error) {
	sb, err := s.store.Get(ctx, sandboxID)
	if err != nil {
		return 0, nil, err
	}
	if sb.Status != models.SandboxStatusStarted || !models.RuntimeUsesEgressGateway(sb.Runtime) || !isGatewayMode(sb) || !hasBinariesRule(sb.NetworkEgressRules) {
		return 0, nil, ErrEgressProcidRefused
	}
	var allowed []string
	for _, r := range sb.NetworkEgressRules {
		for _, b := range r.Binaries {
			if !slices.Contains(allowed, b) {
				allowed = append(allowed, b)
			}
		}
	}
	pid := 0
	if v, ok := s.egressPids.Load(sb.ID); ok && v.(egressPidEntry).container == sb.ContainerID {
		pid = v.(egressPidEntry).pid
	} else {
		pid = s.egressPid(ctx, sb)
	}
	if pid <= 0 {
		return 0, nil, fmt.Errorf("%w: its process is unknown", ErrEgressProcidRefused)
	}
	return pid, allowed, nil
}

// egressSecrets returns the values a sandbox's inject rules send (P3-2):
// from the env a create holds in memory, or the sealed env otherwise. A
// value it can't read is left out, so its requests are refused at the
// gateway rather than sent with the placeholder.
func (s *Service) egressSecrets(ctx context.Context, sb *models.Sandbox) map[string]string {
	// A revoked node sends the gateway no secrets (eng D21).
	if s.KeyRevoked() {
		return nil
	}
	keys := injectKeys(sb.NetworkEgressRules)
	if len(keys) == 0 {
		return nil
	}
	ctx = withAuditSubsystem(ctx, auditSubsystemEgress)
	env := sb.Env
	if requireInjectKeys(env, keys) != nil {
		loaded, err := s.loadEnv(ctx, sb.ID, sb.AuditIncarnationID)
		if err != nil {
			s.logger.Warn("egress: injected credentials unavailable; requests that need them are refused", "sandbox_id", sb.ID, "error", err)
			return nil
		}
		env = loaded
	}
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		if v, ok := env[k]; ok {
			out[k] = v
		}
	}
	return out
}
