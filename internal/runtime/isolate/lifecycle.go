package isolate

import (
	"context"
	"time"
)

// RunIdleReaper tears down isolate-group processes that have been idle longer
// than cfg.IdleTTL (plans/isolate-runtime.md §11 I22 / Phase 2 leftover).
// Last-member teardown already stops empty groups; this reaper covers the
// scale-to-zero case — a group that still has pinned sandboxes but has seen
// no Create/Invoke traffic for IdleTTL. Members stay started, marked for a
// reload, and their bundles stay in the content-addressed store, so their
// next request or Start respawns the group and re-pins. A reap is not a
// stop: it frees the group's process, and the sandboxes keep their status,
// their row and their admission.
//
// Nil or non-positive IdleTTL disables the reaper (tests / operators that want
// groups sticky until last-member teardown). The loop exits when ctx is
// cancelled.
func (d *Driver) RunIdleReaper(ctx context.Context) {
	ttl := d.cfg.IdleTTL
	if ttl <= 0 {
		return
	}
	// Tick at ttl/2 so a group that crosses the threshold is reaped within
	// roughly one TTL of going idle, without waking every few ms.
	interval := ttl / 2
	if interval < time.Second {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.reapIdleGroups(ttl)
		}
	}
}

// reapIdleGroups stops every group whose lastUsed is older than ttl. Extracted
// so tests can drive a single sweep without sleeping on the ticker.
func (d *Driver) reapIdleGroups(ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	now := time.Now()
	type victim struct {
		key  string
		host GroupHost
		idle time.Duration
	}
	var victims []victim

	d.groupsMu.Lock()
	for key, g := range d.groups {
		if g == nil {
			continue
		}
		last := g.lastUsed
		if last.IsZero() {
			last = now // freshly spawned, give it a full TTL
			g.lastUsed = last
		}
		if now.Sub(last) < ttl {
			continue
		}
		// Remove before Stop so a concurrent acquireGroup spawns fresh
		// rather than joining a host we are about to kill.
		delete(d.groups, key)
		victims = append(victims, victim{key: key, host: g.host, idle: now.Sub(last)})
	}
	d.groupsMu.Unlock()

	for _, v := range victims {
		n := d.markGroupMembersUnloaded(v.key)
		_ = v.host.Stop()
		// Said out loud: a reaped isolate loses what it held in memory and
		// starts fresh on its next request, which looks like a lost
		// sandbox to anyone who does not know the group sat idle.
		if d.logger != nil {
			d.logger.Info("isolate idle reaper stopped a group; its sandboxes start fresh on their next request",
				"group", v.key, "sandboxes", n, "idle", v.idle.Round(time.Second).String(), "idle_ttl", ttl.String())
		}
	}
}

// markGroupMembersUnloaded marks every sandbox pinned to groupKey for a
// reload and clears the groupKey so a later Destroy is a no-op against the
// dead host. Each keeps its status: a started one is still started, and its
// next request loads it again (ensureLoaded). It used to be marked stopped:
// reconcile then wrote its row stopped, and the next request ran it
// anyway, so reconcile wrote it started again with no start. The record
// stays in byID so Inspect/ListManaged still see it. It returns how many it
// marked.
func (d *Driver) markGroupMembersUnloaded(groupKey string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, rec := range d.byID {
		if rec != nil && rec.groupKey == groupKey {
			rec.groupKey = ""
			rec.needsReload = true
			n++
		}
	}
	return n
}

// touchGroup records activity on a live group so the idle reaper leaves it alone.
func (d *Driver) touchGroup(groupKey string) {
	d.groupsMu.Lock()
	if g := d.groups[groupKey]; g != nil {
		g.lastUsed = time.Now()
	}
	d.groupsMu.Unlock()
}
