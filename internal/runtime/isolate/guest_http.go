package isolate

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/aerol-ai/microvm/pkg/models"
)

// guestHTTPProxy is the Phase-3 inbound bridge: the loopback mediator calls
// this, and we Invoke the sandbox's fetch handler on its group host. Routing
// is by sandbox id (driver-set x-sb-id inside Host.Invoke) — never by
// client-controlled Host header (plans/isolate-runtime.md §4).
//
// guestPort is the Caddy routing key only; isolates have a single fetch
// entrypoint, so the port is not forwarded into the worker.
func (d *Driver) guestHTTPProxy(sandboxID string, guestPort int, w http.ResponseWriter, r *http.Request) error {
	_ = guestPort
	host, err := d.loadedHost(r.Context(), sandboxID)
	if err != nil {
		return err
	}
	resp, err := host.Invoke(r.Context(), sandboxID, r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, err = io.Copy(w, resp.Body)
	return err
}

// loadedHost is the group host that serves a request or an exec to a
// started sandbox, after ensureLoaded. The status is read again after the
// load: a stop that landed while the bundle loaded wins, and the request
// is refused.
func (d *Driver) loadedHost(ctx context.Context, sandboxID string) (GroupHost, error) {
	if err := d.ensureLoaded(ctx, sandboxID); err != nil {
		return nil, err
	}
	d.mu.Lock()
	rec := d.byID[sandboxID]
	var groupKey string
	stopped := false
	if rec != nil {
		groupKey = rec.groupKey
		stopped = rec.state.Status != models.SandboxStatusStarted
	}
	d.mu.Unlock()
	if rec == nil || groupKey == "" {
		return nil, fmt.Errorf("isolate: sandbox %q not loaded", sandboxID)
	}
	if stopped {
		return nil, notRunning(sandboxID)
	}
	d.groupsMu.Lock()
	g := d.groups[groupKey]
	d.groupsMu.Unlock()
	if g == nil {
		return nil, fmt.Errorf("isolate: group %q gone", groupKey)
	}
	d.touchGroup(groupKey)
	return g.host, nil
}

// ensureLoaded loads a started sandbox's bundle on demand, for a request or
// an exec: after an idle-TTL reap, or a sandboxd restart, the sandbox is
// still started and its next request loads it again. A stopped sandbox is
// refused with ErrSandboxNotRunning: only Start loads one, and the service
// starts a sandbox only through its own start, which takes admission and
// checks quota. A request that loaded a stopped sandbox ran its handler and
// made the driver report it started, so reconcile wrote its row started
// with no start at all.
func (d *Driver) ensureLoaded(ctx context.Context, sandboxID string) error {
	d.mu.Lock()
	rec := d.byID[sandboxID]
	stopped := rec != nil && rec.state.Status != models.SandboxStatusStarted
	d.mu.Unlock()
	if stopped {
		return notRunning(sandboxID)
	}
	return d.loadIfUnloaded(ctx, sandboxID)
}

// loadIfUnloaded loads a sandbox's bundle onto a group host when it has none
// (an idle-TTL reap, a restart, or a stopped sandbox's start). No-op when
// it is loaded, or unknown.
func (d *Driver) loadIfUnloaded(ctx context.Context, sandboxID string) error {
	d.mu.Lock()
	rec := d.byID[sandboxID]
	needs := rec != nil && (rec.needsReload || rec.groupKey == "")
	d.mu.Unlock()
	if !needs {
		return nil
	}
	return d.reloadSandbox(ctx, sandboxID)
}

// reloadSandbox re-acquires the sandbox's group and re-loads its bundle +
// egress policy. It leaves the sandbox's status as it is: Start sets it,
// and a stop that lands during an on-demand reload must win.
//
// A reload from a request or an exec holds no lifecycle lock, so a destroy
// can run while it loads. The destroy finds no group to release the
// sandbox from (it has none yet), so the reload releases it when it finds
// the record gone: otherwise its member id and its loaded bundle stay on
// the group until the idle reaper or a restart, and keep the group from
// its last-member teardown.
func (d *Driver) reloadSandbox(ctx context.Context, sandboxID string) error {
	d.mu.Lock()
	rec := d.byID[sandboxID]
	if rec == nil {
		d.mu.Unlock()
		return fmt.Errorf("isolate: unknown sandbox %q", sandboxID)
	}
	tenantID := rec.tenantID
	bundleRef := rec.bundleRef
	cpu := 0.0
	memMB := 0
	d.mu.Unlock()

	if d.resolver == nil {
		return fmt.Errorf("isolate: bundle resolver not registered")
	}
	bundle, err := d.resolver.Resolve(ctx, tenantID, bundleRef)
	if err != nil {
		return fmt.Errorf("isolate: resolve bundle for reload: %w", err)
	}
	groupKey, err := d.groupKeyForCreate(tenantID, sandboxID)
	if err != nil {
		return err
	}
	host, err := d.acquireGroup(ctx, groupKey, sandboxID, cpu, memMB)
	if err != nil {
		return err
	}
	if err := host.Load(sandboxID, bundle); err != nil {
		d.releaseFromGroup(groupKey, sandboxID)
		return err
	}
	d.mu.Lock()
	rec = d.byID[sandboxID]
	if rec == nil {
		d.mu.Unlock()
		d.releaseFromGroup(groupKey, sandboxID)
		return unknownSandbox(sandboxID)
	}
	// Read the policy again and push it under d.mu: a live update
	// (UpdateEgressPolicy) that landed during the reload must win.
	if setter, ok := host.(EgressPolicySetter); ok {
		setter.SetEgressPolicy(sandboxID, rec.egress)
	}
	rec.groupKey = groupKey
	rec.needsReload = false
	d.mu.Unlock()
	d.touchGroup(groupKey)
	return nil
}
