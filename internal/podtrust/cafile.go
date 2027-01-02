package podtrust

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/filemark"
	"github.com/aerol-ai/microvm/pkg/subcawire"
)

// CAFile is the worker CA a sandbox pod trusts, read again when the
// mounted file changes (#2797). The operator moves the ConfigMap to the
// cell's renewed root (same key, later end); the kubelet updates the file,
// since the pod mounts the ConfigMap whole, never as a subPath
// (internal/runtime/kubepod). The next handshake takes it, so a sandbox
// that outlives the root's old copy still lets its worker in.
//
// A new file is taken only when it trusts exactly what the loaded one did
// (subcawire.CheckAnchorBundle): the same CAs, each changed one a renewal
// of the one it replaces. Anything else keeps the loaded pool. A sandbox
// started before the toolboxd that has this never reloads: it keeps the
// copy it read until the pod is made again.
type CAFile struct {
	path string
	now  func() time.Time
	// reloads is set once, at construction: the file is read again only
	// when its first content was a bundle of CAs.
	reloads bool

	mu   sync.Mutex
	mark string
	// refusedAt is when the file at mark was refused; zero when it was
	// taken. The same file is read again only after caFileRetry.
	refusedAt time.Time
	raw       []byte
	cas       []*x509.Certificate
	pool      atomic.Pointer[x509.CertPool]
}

// caFileRetry is how long a refused file waits before it is read again at
// the same mark: a copy refused for a moment (one that starts a little
// ahead of this clock) is taken then, with no change to the file.
const caFileRetry = time.Minute

// NewCAFile is the worker CA read from path, raw its content as read at
// start. It reads no file: raw is what was read. A bundle whose
// certificates are not all CAs is trusted as given and never read again.
func NewCAFile(path string, raw []byte) (*CAFile, error) {
	pool, err := LoadCAs(raw)
	if err != nil {
		return nil, err
	}
	f := &CAFile{path: path, now: time.Now, raw: raw}
	f.pool.Store(pool)
	if cas, err := subcawire.ParseCABundle(raw); err == nil && path != "" {
		f.cas, f.reloads = cas, true
		f.mark, _ = statMark(path)
	}
	return f, nil
}

// Pool is the pool in force, after reading the file again when it
// changed.
func (f *CAFile) Pool() *x509.CertPool {
	if !f.reloads {
		return f.pool.Load()
	}
	mark, err := statMark(f.path)
	if err != nil {
		return f.pool.Load()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if mark == f.mark && (f.refusedAt.IsZero() || f.now().Sub(f.refusedAt) < caFileRetry) {
		return f.pool.Load()
	}
	if err := f.take(mark); err != nil {
		// Kept: the loaded pool still works until the old copy ends.
		f.mark, f.refusedAt = mark, f.now()
	}
	return f.pool.Load()
}

// take reads the file and, when it passes, swaps it in.
func (f *CAFile) take(mark string) error {
	raw, err := os.ReadFile(f.path)
	if err != nil {
		return err
	}
	if bytes.Equal(raw, f.raw) {
		f.mark, f.refusedAt = mark, time.Time{}
		return nil
	}
	next, err := subcawire.ParseCABundle(raw)
	if err != nil {
		return fmt.Errorf("podtrust: the worker CA file: %w", err)
	}
	if _, err := subcawire.CheckAnchorBundle(f.cas, next, f.now()); err != nil {
		return fmt.Errorf("podtrust: the worker CA file: %w", err)
	}
	pool := x509.NewCertPool()
	for _, c := range next {
		pool.AddCert(c)
	}
	f.pool.Store(pool)
	f.raw, f.cas, f.mark, f.refusedAt = raw, next, mark, time.Time{}
	return nil
}

// statMark is the file's change key: the same as sandboxd's TLS files
// (internal/filemark: modification time, size, device, inode, change
// time; never the access time).
func statMark(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	return filemark.Of(fi), nil
}

// ServerConfigFile is ServerConfig whose client CAs are f's pool at each
// handshake.
func ServerConfigFile(f *CAFile, worker string) (*tls.Config, error) {
	if f == nil {
		return nil, errors.New("podtrust: a worker CA and a worker node ID are required")
	}
	base, err := ServerConfig(f.Pool(), worker)
	if err != nil {
		return nil, err
	}
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := base.Clone()
		cfg.GetConfigForClient = nil
		cfg.ClientCAs = f.Pool()
		return cfg, nil
	}
	return base, nil
}
