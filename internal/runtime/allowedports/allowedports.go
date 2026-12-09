// Package allowedports hands a sandbox's exposed ports to its toolboxd, the
// list toolboxd's /proxy/<port>/ route serves (cmd/toolboxd handleProxy), and
// remembers which list each agent holds, so a push that would change nothing
// is never sent.
//
// The list lives only in toolboxd's memory and only sandboxd sets it, with
// POST /admin/allowed-ports and the sandbox's toolbox token. sandboxd sends
// it after every expose and unexpose, on every start and on every reconcile
// pass (Service.syncAllowedPorts). Most sandboxes expose no port, and a start
// is on a sandbox's wake path, so the runtime must not make an HTTP call for
// each of those: Known answers "the agent already holds this list" without
// any I/O, and the call is skipped.
//
// Each runtime says when its agent's list resets, since only it knows: a
// Firecracker KVM start restores the agent's memory, a container start runs
// a new toolboxd, a pod start makes a new pod.
package allowedports

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/toolboxhttp"
)

// Path is toolboxd's route for the list (cmd/toolboxd handleSetAllowedPorts).
const Path = "/admin/allowed-ports"

// Timeout bounds one push Sync sends. The agent's work is a map swap; the
// bound keeps a reconcile pass from waiting long on an agent that does not
// answer.
const Timeout = 2 * time.Second

// client sends Sync's pushes on the toolbox transport, which keeps no
// connection between calls: an address passes to the next sandbox on it.
var client = &http.Client{Transport: toolboxhttp.Transport, Timeout: Timeout}

// Push sends ports to the toolboxd at addr (host:port), in plain HTTP, with
// the sandbox's token. The caller bounds ctx.
func Push(ctx context.Context, c *http.Client, addr, token string, ports []int) error {
	if strings.TrimSpace(addr) == "" {
		return errors.New("push allowed ports: no toolbox address")
	}
	return PushURL(ctx, c, "http://"+addr, token, ports)
}

// PushURL sends ports to the toolboxd whose API is at base (scheme and host,
// such as a pod's pinned https link) with the sandbox's token. Only a 200 is
// success. The caller bounds ctx.
func PushURL(ctx context.Context, c *http.Client, base, token string, ports []int) error {
	// A list of ints always marshals.
	body, _ := json.Marshal(map[string][]int{"ports": Canonical(ports)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+Path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("push allowed ports: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("push allowed ports: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("push allowed ports: toolboxd answered %d", resp.StatusCode)
	}
	return nil
}

// Canonical is the list as toolboxd keeps it: the valid ports, each once, in
// order. Never nil, so it is sent as [] and not null.
func Canonical(ports []int) []int {
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if p > 0 && p <= 65535 {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Known records, per agent, the list it holds. The key names the agent as
// its runtime reaches it: a sandbox's address, or its pod. A key with no
// entry is unknown: the next call for it pushes. The entry carries the
// sandbox's token, so a new sandbox given the same address never matches the
// last one's entry. At most one entry per key, so it is bounded by the
// address pool (or the pods). The zero value is ready to use.
type Known struct {
	mu    sync.Mutex
	byKey map[string]entry
}

type entry struct {
	token string
	ports []int
}

// Fresh records an agent that holds no list: one just started, or one from a
// template or a warm pool, which no list was ever sent to.
func (k *Known) Fresh(key, token string) { k.Set(key, token, nil) }

// Set records that the agent at key, with token, holds ports.
func (k *Known) Set(key, token string, ports []int) {
	if key == "" || token == "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.byKey == nil {
		k.byKey = map[string]entry{}
	}
	k.byKey[key] = entry{token: token, ports: Canonical(ports)}
}

// Forget makes key unknown.
func (k *Known) Forget(key string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.byKey, key)
}

// ForgetToken makes unknown every key whose entry carries token: for a
// runtime about to replace a sandbox's agent before it knows the address
// the new one gets. A scan, bounded by the address pool; never on a path a
// sync takes.
func (k *Known) ForgetToken(token string) {
	if token == "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for key, e := range k.byKey {
		if e.token == token {
			delete(k.byKey, key)
		}
	}
}

// Held is the list the agent at key holds, whatever its token, and whether
// it is known. A Firecracker stop records it with the VM's saved memory. A
// known empty list is non-nil, so it is saved as [] and read back as known.
func (k *Known) Held(key string) ([]int, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	e, ok := k.byKey[key]
	if !ok {
		return nil, false
	}
	return append([]int{}, e.ports...), true
}

// holds reports whether the agent at key, with token, is known to hold ports.
func (k *Known) holds(key, token string, ports []int) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	e, ok := k.byKey[key]
	return ok && e.token == token && slices.Equal(e.ports, ports)
}

// PushIfChanged sends ports with push unless the agent at key is known to
// hold them already, and reports whether it sent. While the push is out the
// key is unknown, so nothing reads a list the agent may or may not have
// taken (an ack lost to a pause still leaves the agent holding the new list).
// A failed push leaves it unknown, and the next call pushes again.
func (k *Known) PushIfChanged(ctx context.Context, key, token string, ports []int, push func(context.Context, []int) error) (bool, error) {
	ports = Canonical(ports)
	if k.holds(key, token, ports) {
		return false, nil
	}
	k.Forget(key)
	if err := push(ctx, ports); err != nil {
		return true, err
	}
	k.Set(key, token, ports)
	return true, nil
}

// Sync is PushIfChanged for an agent reached in plain HTTP at addr: the push
// goes on the toolbox transport, bounded by Timeout. It returns the push's
// error, if one was sent and failed.
func (k *Known) Sync(ctx context.Context, key, token, addr string, ports []int) error {
	_, err := k.PushIfChanged(ctx, key, token, ports, func(ctx context.Context, ports []int) error {
		ctx, cancel := context.WithTimeout(ctx, Timeout)
		defer cancel()
		return Push(ctx, client, addr, token, ports)
	})
	return err
}
