//go:build integration

package kubepod

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/podtrust"
	"github.com/aerol-ai/microvm/internal/podtrust/podtrusttest"
	sbruntime "github.com/aerol-ai/microvm/internal/runtime"
	dockerpkg "github.com/aerol-ai/microvm/pkg/docker"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The kind proof (integration-tests/k8s/kubepod-driver.sh). The script
// captures the traffic between the test pod and the sandbox pods and
// checks these two strings never appear in it.
const (
	kindToolboxToken = "tok-kind-never-in-a-spec"
	kindEnvCanary    = "env-kind-canary-7c2e"
)

// TestKindMakeWorkerCerts runs on the host, before the kind tests: it
// makes a cell CA in the cluster's shape and node certificates for the
// worker and for a second worker that takes a sandbox over (the lease
// fence's test), into AEROL_KUBEPOD_MAKE_CERTS (ca.crt, tls.crt, tls.key,
// peer.crt, peer.key). The script puts ca.crt in the sandbox namespace's
// worker CA ConfigMap and the pairs in a Secret the test pod mounts.
func TestKindMakeWorkerCerts(t *testing.T) {
	dir := os.Getenv("AEROL_KUBEPOD_MAKE_CERTS")
	if dir == "" {
		t.Skip("runs from integration-tests/k8s/kubepod-driver.sh")
	}
	cell := podtrusttest.NewCell(t)
	_, certPEM, keyPEM := cell.Node(t, kindEnv(t, "AEROL_KUBEPOD_WORKER"), "worker")
	_, peerPEM, peerKeyPEM := cell.Node(t, kindEnv(t, "AEROL_KUBEPOD_PEER_WORKER"), "worker")
	for name, b := range map[string][]byte{"ca.crt": cell.CertPEM, "tls.crt": certPEM, "tls.key": keyPEM, "peer.crt": peerPEM, "peer.key": peerKeyPEM} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func kindEnv(t *testing.T, k string) string {
	t.Helper()
	v := os.Getenv(k)
	if v == "" {
		t.Fatalf("%s is not set", k)
	}
	return v
}

// kindDriver is the driver as a pod-mode worker runs it: in this pod, with
// the worker's node certificate and the CA ConfigMap the script made.
func kindDriver(t *testing.T) (*Driver, *Client, string) {
	t.Helper()
	return kindDriverAs(t, "AEROL_KUBEPOD_WORKER", "tls", nil)
}

// kindDriverAs is kindDriver for the worker named by workerEnv, with its
// certificate pair certName.crt/.key, and edit applied to its config.
func kindDriverAs(t *testing.T, workerEnv, certName string, edit func(*Config)) (*Driver, *Client, string) {
	t.Helper()
	if os.Getenv("AEROL_KUBEPOD_KIND") != "1" {
		t.Skip("runs inside a kind pod; see integration-tests/k8s/kubepod-driver.sh")
	}
	client, err := InClusterClient()
	if err != nil {
		t.Fatal(err)
	}
	certDir := kindEnv(t, "AEROL_KUBEPOD_WORKER_CERT_DIR")
	cert, err := tls.LoadX509KeyPair(filepath.Join(certDir, certName+".crt"), filepath.Join(certDir, certName+".key"))
	if err != nil {
		t.Fatal(err)
	}
	ns := kindEnv(t, "AEROL_KUBEPOD_NAMESPACE")
	cfg := Config{
		Namespace:         ns,
		WorkerID:          kindEnv(t, workerEnv),
		RuntimeClasses:    map[string]string{models.RuntimeDocker: kindEnv(t, "AEROL_KUBEPOD_CLASS")},
		ToolboxImage:      kindEnv(t, "AEROL_KUBEPOD_TOOLBOX_IMAGE"),
		ToolboxPath:       kindEnv(t, "AEROL_KUBEPOD_TOOLBOX_PATH"),
		SpecDir:           t.TempDir(),
		StartTimeout:      2 * time.Minute,
		StopTimeout:       time.Minute,
		StopGrace:         2 * time.Second,
		WorkerCAConfigMap: kindEnv(t, "AEROL_KUBEPOD_WORKER_CA_CONFIGMAP"),
		ClientCertificate: func() (*tls.Certificate, error) { return &cert, nil },
	}
	if edit != nil {
		edit(&cfg)
	}
	d, err := New(cfg, client, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	return d, client, ns
}

func kindStep(t *testing.T) func(name string, fn func() error) {
	return func(name string, fn func() error) {
		t.Helper()
		start := time.Now()
		if err := fn(); err != nil {
			t.Fatalf("FAIL %s: %v", name, err)
		}
		t.Logf("PASS %s (%s)", name, time.Since(start).Round(time.Millisecond))
	}
}

func newSandboxID() string {
	raw := make([]byte, 8)
	_, _ = rand.Read(raw)
	return "sb-" + hex.EncodeToString(raw)
}

// TestKindDriver runs the driver against a real API server and kubelet,
// from inside an unprivileged pod (Pod Security "restricted") whose service
// account has only pods create, delete, get, list and watch in a sandbox
// namespace with Pod Security "baseline". Each sandbox proves who it is
// with its projected token, checked against the cluster's own keys, before
// the worker hands it the token and env over the pinned mTLS channel.
func TestKindDriver(t *testing.T) {
	d, client, ns := kindDriver(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	step := kindStep(t)
	loadEnv := func(context.Context) (map[string]string, error) {
		return map[string]string{"BANK_SECRET": kindEnvCanary}, nil
	}

	step("ping: the five-verb Role may list pods", func() error { return d.Ping(ctx) })

	id := newSandboxID()
	req := models.CreateSandboxRequest{Image: kindEnv(t, "AEROL_KUBEPOD_IMAGE"), CPU: 0.25, MemoryMB: 128, DiskGB: 1,
		Env: map[string]string{"BANK_SECRET": kindEnvCanary}}
	var st *models.SandboxRuntimeState
	step("create: the pod runs, proves who it is (projected token, cluster keys), and is adopted over the pinned mTLS channel", func() (err error) {
		st, err = d.Create(ctx, req, id, kindToolboxToken, nil)
		if err == nil && (st.ContainerIP == "" || st.Status != models.SandboxStatusStarted) {
			err = fmt.Errorf("state %+v", st)
		}
		return err
	})
	t.Cleanup(func() { _ = d.Destroy(context.Background(), &models.Sandbox{ID: id}) })

	step("the stored pod holds no token and no env, sets every SB_POD_* value, and projects the pod-bound token", func() error {
		p, err := client.GetPod(ctx, ns, podName(id))
		if err != nil {
			return err
		}
		b, _ := json.Marshal(p)
		s := string(b)
		switch {
		case strings.Contains(s, kindToolboxToken):
			return errors.New("the pod holds the toolbox token")
		case strings.Contains(s, kindEnvCanary):
			return errors.New("the pod holds the env")
		case p.Spec.AutomountServiceAccountToken == nil || *p.Spec.AutomountServiceAccountToken:
			return errors.New("the service account's API token is mounted")
		case !strings.Contains(s, `"audience":"`+podtrust.TokenAudience+`"`):
			return errors.New("no projected token for the adopt audience")
		}
		for _, k := range []string{"SB_POD_MODE", "SB_POD_WORKER", "SB_POD_ADOPT_PORT"} {
			if !strings.Contains(s, `"name":"`+k+`"`) {
				return fmt.Errorf("the spec does not set %s", k)
			}
		}
		return nil
	})

	// The plain port refuses every path but /health whatever token comes
	// with it, so the probe sends a dummy: the real token must never cross
	// the wire in clear (the script's capture checks that).
	plain := func(ip, path string) (int, error) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(ip, strconv.Itoa(defaultToolboxPort))+path, nil)
		req.Header.Set("Authorization", "Bearer plain-port-probe")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	api := func(path string, token bool) (int, string, error) {
		hc, base, err := d.ToolboxEndpoint(ctx, podName(id))
		if err != nil {
			return 0, "", err
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if token {
			req.Header.Set("Authorization", "Bearer "+kindToolboxToken)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, string(body), nil
	}
	checkAPI := func(ip string) error {
		if code, err := plain(ip, "/health"); err != nil || code != http.StatusOK {
			return fmt.Errorf("plain /health = %d, %v", code, err)
		}
		if code, err := plain(ip, "/files?path=/"); err != nil || code != http.StatusNotFound {
			return fmt.Errorf("plain /files = %d, %v; want 404 (the API is on mTLS only)", code, err)
		}
		if code, _, err := api("/files?path=/", false); err != nil || code != http.StatusUnauthorized {
			return fmt.Errorf("pinned /files without the token = %d, %v; want 401", code, err)
		}
		if code, body, err := api("/files?path=/", true); err != nil || code != http.StatusOK {
			return fmt.Errorf("pinned /files with the token = %d %s, %v", code, body, err)
		}
		return nil
	}
	step("the plain port answers /health only; the token-protected API answers over the pinned channel", func() error { return checkAPI(st.ContainerIP) })

	step("a second create is a duplicate", func() error {
		_, err := d.Create(ctx, req, id, kindToolboxToken, nil)
		if !errors.Is(err, dockerpkg.ErrSandboxContainerExists) {
			return fmt.Errorf("got %v", err)
		}
		return nil
	})

	step("inspect and list see it", func() error {
		got, err := d.Inspect(ctx, id)
		if err != nil || got.Status != models.SandboxStatusStarted {
			return fmt.Errorf("inspect %+v, %v", got, err)
		}
		all, err := d.ListManaged(ctx)
		if err != nil || all[id] == nil {
			return fmt.Errorf("list has %d, %v", len(all), err)
		}
		return nil
	})

	step("stop deletes the pod and waits until it is gone", func() error {
		if err := d.Stop(ctx, podName(id)); err != nil {
			return err
		}
		if _, err := client.GetPod(ctx, ns, podName(id)); !isNotFound(err) {
			return fmt.Errorf("pod after stop: %v", err)
		}
		got, err := d.Inspect(ctx, id)
		if err != nil || got.Status != models.SandboxStatusStopped {
			return fmt.Errorf("inspect after stop %+v, %v", got, err)
		}
		return nil
	})

	step("start makes the pod again, which proves itself again and gets its token and env again", func() error {
		got, err := d.StartWithIdentityEnv(ctx, podName(id), id, kindToolboxToken, loadEnv)
		if err != nil {
			return err
		}
		return checkAPI(got.ContainerIP)
	})

	step("destroy removes the pod and the spec", func() error {
		if err := d.Destroy(ctx, &models.Sandbox{ID: id}); err != nil {
			return err
		}
		got, err := d.Inspect(ctx, id)
		if !sbruntime.InstanceGone(got, err) {
			return fmt.Errorf("inspect after destroy %+v, %v", got, err)
		}
		return nil
	})

	step("the no-root rule: the kubelet refuses an image that runs as root, and nothing is left", func() error {
		rootID := newSandboxID()
		_, err := d.Create(ctx, models.CreateSandboxRequest{Image: kindEnv(t, "AEROL_KUBEPOD_IMAGE"), CPU: 0.25, MemoryMB: 128, RequireNonRootUser: true}, rootID, kindToolboxToken, nil)
		if err == nil || !strings.Contains(err.Error(), "CreateContainerConfigError") {
			_ = d.Destroy(ctx, &models.Sandbox{ID: rootID})
			return fmt.Errorf("create of a root image with the no-root rule = %v, want CreateContainerConfigError", err)
		}
		got, err := d.Inspect(ctx, rootID)
		if !sbruntime.InstanceGone(got, err) {
			return fmt.Errorf("inspect after the refused create %+v, %v", got, err)
		}
		return nil
	})
}

// TestKindDriverWatch is TestKindDriver's lifecycle with the watch running
// (M4 PR 2): the Role's watch right, a real watch stream, and the start and
// exit events a real kubelet's status gives.
func TestKindDriverWatch(t *testing.T) {
	d, client, ns := kindDriver(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		d.RunWatch(ctx)
	}()
	defer func() {
		cancel()
		<-watchDone
	}()
	events := make(chan dockerpkg.DockerEvent, 64)
	go func() { _ = d.StreamEvents(ctx, events) }()
	step := kindStep(t)
	expect := func(id, action string) error {
		deadline := time.After(time.Minute)
		for {
			select {
			case ev := <-events:
				if ev.SandboxID == id && ev.Action == action {
					if ev.Time.IsZero() {
						return fmt.Errorf("%s event with no time", action)
					}
					return nil
				}
			case <-deadline:
				return fmt.Errorf("no %s event for %s", action, id)
			}
		}
	}

	step("watch: the view goes live (list, then watch with the Role's watch right)", func() error {
		for i := 0; i < 300; i++ {
			if _, live := d.cache.changes(); live {
				return nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		return errors.New("never live")
	})

	id := newSandboxID()
	req := models.CreateSandboxRequest{Image: kindEnv(t, "AEROL_KUBEPOD_IMAGE"), CPU: 0.25, MemoryMB: 128}
	t.Cleanup(func() { _ = d.Destroy(context.Background(), &models.Sandbox{ID: id}) })

	step("create waits on the watch and a start event comes", func() error {
		st, err := d.Create(ctx, req, id, kindToolboxToken, nil)
		if err != nil {
			return err
		}
		if st.ContainerIP == "" {
			return fmt.Errorf("state %+v", st)
		}
		return expect(id, "start")
	})
	step("stop waits on the watch and a die event comes", func() error {
		if err := d.Stop(ctx, podName(id)); err != nil {
			return err
		}
		return expect(id, "die")
	})
	step("start again gives a new start event", func() error {
		if _, err := d.StartWithIdentityEnv(ctx, podName(id), id, kindToolboxToken, nil); err != nil {
			return err
		}
		return expect(id, "start")
	})
	step("a pod deleted behind the worker's back is a die, and the sandbox is stopped, not gone", func() error {
		p, err := client.GetPod(ctx, ns, podName(id))
		if err != nil {
			return err
		}
		if err := client.DeletePod(ctx, ns, podName(id), p.Metadata.UID, time.Second); err != nil {
			return err
		}
		if err := expect(id, "die"); err != nil {
			return err
		}
		if err := d.waitGone(ctx, id, p.Metadata.UID, time.Minute); err != nil {
			return err
		}
		got, err := d.Inspect(ctx, id)
		if err != nil || got.Status != models.SandboxStatusStopped {
			return fmt.Errorf("inspect %+v, %v", got, err)
		}
		return nil
	})
	step("destroy", func() error { return d.Destroy(ctx, &models.Sandbox{ID: id}) })
}

// TestKindDriverLease is the lease fence (plan D17) on a real kubelet: a
// failover.policy=recreate sandbox's pod runs while its worker renews its
// lease, ends by itself (every process, then the container, which the
// kubelet does not start again) once the worker can no longer prove it
// owns the sandbox, and a second worker taking the sandbox over makes its
// own pod only after the first one is gone.
func TestKindDriverLease(t *testing.T) {
	const lease = 6 * time.Second
	var owned atomic.Bool
	owned.Store(true)
	leaseEnd := func(string) (time.Time, bool) {
		if !owned.Load() {
			return time.Time{}, false
		}
		// A worker whose authoritative reads succeed.
		return time.Now().Add(lease), true
	}
	d, client, ns := kindDriverAs(t, "AEROL_KUBEPOD_WORKER", "tls", func(c *Config) { c.Lease, c.LeaseEnd = lease, leaseEnd })
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	leaseCtx, stopLease := context.WithCancel(ctx)
	leaseDone := make(chan struct{})
	go func() { defer close(leaseDone); d.RunLease(leaseCtx) }()
	defer func() { stopLease(); <-leaseDone }()
	step := kindStep(t)

	id := newSandboxID()
	req := models.CreateSandboxRequest{Image: kindEnv(t, "AEROL_KUBEPOD_IMAGE"), CPU: 0.25, MemoryMB: 128,
		ContainerCommand: []string{"sleep", "3600"}, Failover: &models.Failover{Policy: models.FailoverPolicyRecreate}}
	t.Cleanup(func() { _ = d.Destroy(context.Background(), &models.Sandbox{ID: id}) })
	step("create: the pod is leased before its adopt, and carries the fence in its spec", func() error {
		if _, err := d.Create(ctx, req, id, kindToolboxToken, nil); err != nil {
			return err
		}
		p, err := client.GetPod(ctx, ns, podName(id))
		if err != nil {
			return err
		}
		if leaseOf(p) != lease {
			return fmt.Errorf("the pod's lease is %s, want %s", leaseOf(p), lease)
		}
		return nil
	})
	running := func() (*Pod, error) {
		p, err := client.GetPod(ctx, ns, podName(id))
		if err != nil {
			return nil, err
		}
		if p.Status == nil || p.Status.Phase != PhaseRunning {
			return p, fmt.Errorf("pod phase %v", p.Status)
		}
		return p, nil
	}
	step("renewed: the pod still runs after three leases", func() error {
		time.Sleep(3 * lease)
		_, err := running()
		return err
	})
	step("the worker can no longer prove it owns the sandbox: the pod ends by itself, with the lease as its reason", func() error {
		owned.Store(false)
		lost := time.Now()
		for {
			p, err := client.GetPod(ctx, ns, podName(id))
			if err != nil {
				return err
			}
			if p.Status != nil && p.Status.Phase == PhaseFailed {
				cs := sandboxStatus(p)
				if cs == nil || cs.State.Terminated == nil || cs.State.Terminated.ExitCode != 75 || !strings.Contains(cs.State.Terminated.Message, "lease ran out") {
					return fmt.Errorf("the pod ended, but not by its lease: %+v", cs)
				}
				t.Logf("the pod ended %s after the worker lost its lease (lease %s)", time.Since(lost).Round(100*time.Millisecond), lease)
				return nil
			}
			if time.Since(lost) > 2*lease+10*time.Second {
				return fmt.Errorf("the pod still runs %s after the worker lost its lease", time.Since(lost).Round(time.Second))
			}
			time.Sleep(250 * time.Millisecond)
		}
	})
	stopLease()
	<-leaseDone

	peer, _, _ := kindDriverAs(t, "AEROL_KUBEPOD_PEER_WORKER", "peer", func(c *Config) {
		c.Lease = lease
		c.LeaseEnd = func(string) (time.Time, bool) { return time.Now().Add(lease), true }
	})
	t.Cleanup(func() { _ = peer.Destroy(context.Background(), &models.Sandbox{ID: id}) })
	step("a second worker takes the sandbox over: it waits for the first pod to go, then makes its own", func() error {
		waits := 0
		for {
			st, err := peer.Create(ctx, req, id, kindToolboxToken, nil)
			if err == nil {
				p, gerr := client.GetPod(ctx, ns, podName(id))
				if gerr != nil {
					return gerr
				}
				if p.Metadata.Labels[LabelWorker] != kindEnv(t, "AEROL_KUBEPOD_PEER_WORKER") || st.ContainerIP == "" {
					return fmt.Errorf("the new pod belongs to %q", p.Metadata.Labels[LabelWorker])
				}
				if waits == 0 {
					return errors.New("the new pod was made with no wait for the first")
				}
				t.Logf("the takeover waited %d tries for the first pod to go", waits)
				return nil
			}
			if !errors.Is(err, models.ErrEarlierCopyPresent) {
				return err
			}
			waits++
			if waits > 60 {
				return fmt.Errorf("still waiting for the first pod: %v", err)
			}
			time.Sleep(time.Second)
		}
	})
	step("destroy", func() error { return peer.Destroy(ctx, &models.Sandbox{ID: id}) })
}
