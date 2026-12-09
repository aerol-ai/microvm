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
)

// Path is toolboxd's route for the list (cmd/toolboxd handleSetAllowedPorts).
const Path = "/admin/allowed-ports"

// Push sends ports to the toolboxd at addr (host:port) with the sandbox's
// token. Only a 200 is success. The caller bounds ctx.
func Push(ctx context.Context, client *http.Client, addr, token string, ports []int) error {
	if strings.TrimSpace(addr) == "" {
		return errors.New("push allowed ports: no toolbox address")
	}
	// A list of ints always marshals.
	body, _ := json.Marshal(map[string][]int{"ports": Canonical(ports)})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+Path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("push allowed ports: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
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

// Known records, per sandbox address, the list its agent holds. An address
// with no entry is unknown: the next call for it pushes. The entry carries
// the sandbox's token, so a new sandbox given the same address never matches
// the last one's entry. At most one entry per address, so it is bounded by
// the address pool. The zero value is ready to use.
type Known struct {
	mu   sync.Mutex
	byIP map[string]entry
}

type entry struct {
	token string
	ports []int
}

// Fresh records an agent that holds no list: one just booted, or one from a
// template or a warm pool, which no list was ever sent to.
func (k *Known) Fresh(ip, token string) { k.Set(ip, token, nil) }

// Set records that the agent at ip, with token, holds ports.
func (k *Known) Set(ip, token string, ports []int) {
	if ip == "" || token == "" {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.byIP == nil {
		k.byIP = map[string]entry{}
	}
	k.byIP[ip] = entry{token: token, ports: Canonical(ports)}
}

// Forget makes ip unknown.
func (k *Known) Forget(ip string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.byIP, ip)
}

// Held is the list the agent at ip holds, whatever its token, and whether it
// is known. A stop records it with the VM's saved memory. A known empty list
// is non-nil, so it is saved as [] and read back as known.
func (k *Known) Held(ip string) ([]int, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	e, ok := k.byIP[ip]
	if !ok {
		return nil, false
	}
	return append([]int{}, e.ports...), true
}

// holds reports whether the agent at ip, with token, is known to hold ports.
func (k *Known) holds(ip, token string, ports []int) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	e, ok := k.byIP[ip]
	return ok && e.token == token && slices.Equal(e.ports, ports)
}

// PushIfChanged sends ports with push unless the agent at ip is known to hold
// them already, and reports whether it sent. While the push is out the
// address is unknown, so nothing reads a list the agent may or may not have
// taken (an ack lost to a pause still leaves the agent holding the new list).
// A failed push leaves it unknown, and the next call pushes again.
func (k *Known) PushIfChanged(ctx context.Context, ip, token string, ports []int, push func(context.Context, []int) error) (bool, error) {
	ports = Canonical(ports)
	if k.holds(ip, token, ports) {
		return false, nil
	}
	k.Forget(ip)
	if err := push(ctx, ports); err != nil {
		return true, err
	}
	k.Set(ip, token, ports)
	return true, nil
}
