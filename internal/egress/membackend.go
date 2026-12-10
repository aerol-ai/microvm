package egress

import (
	"fmt"
	"sync"
	"time"
)

// MemBackend is an in-memory Backend for tests in this and other packages.
// It models the properties the gateway relies on: per-call atomicity,
// layout presence, and idempotent element add/delete.
type MemBackend struct {
	mu      sync.Mutex
	present bool
	layout  LayoutConfig
	sets    map[string]map[Elem]struct{}
	// FailApply, when set, makes the next Apply/Replace fail without
	// changing anything (all-or-nothing, like an nft transaction).
	FailApply error
	// Calls counts Apply+Replace transactions.
	Calls int
	// FailCarry, when set, makes reading the sets a layout replacement
	// carries fail (the old layout is then kept).
	FailCarry error
	// Clock is the time dynamic flow-set elements age by (time.Now when
	// nil).
	Clock func() time.Time
	// DumpHook, when set, runs inside List just before (false) and just
	// after (true) the time left is read: a test that moves its clock
	// there makes the dump take time on either side of that instant.
	DumpHook func(after bool)
	// BeforeApply, when set, runs at the start of every Apply, before the
	// backend's lock: a test can hold one kernel write there while other
	// calls run.
	BeforeApply func(ops []Op)
	// lastPacket is, by set, when each element Refresh added last saw a
	// packet.
	lastPacket map[string]map[Elem]time.Time
}

// Refresh plays the layout's update rule on a dynamic flow set
// (learn_flows, rejected_flows): a packet at at adds the element or resets
// its timeout. List then reports the time it has left, as the kernel does,
// and drops it once FlowSetTTL has passed. An element added with Apply
// reports no time left.
func (m *MemBackend) Refresh(set string, e Elem, at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := key(e)
	m.setLocked(set)[k] = struct{}{}
	if m.lastPacket == nil {
		m.lastPacket = map[string]map[Elem]time.Time{}
	}
	if m.lastPacket[set] == nil {
		m.lastPacket[set] = map[Elem]time.Time{}
	}
	m.lastPacket[set][k] = at
}

func (m *MemBackend) nowLocked() time.Time {
	if m.Clock != nil {
		return m.Clock()
	}
	return time.Now()
}

// NewMemBackend returns an empty MemBackend with no layout.
func NewMemBackend() *MemBackend { return &MemBackend{sets: map[string]map[Elem]struct{}{}} }

func (m *MemBackend) EnsureLayout(cfg LayoutConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.present && m.layout == cfg {
		return nil
	}
	var carried map[string][]Elem
	if m.present {
		var err error
		carried, err = carryContents(func(name string) ([]Elem, bool, bool, error) {
			if m.FailCarry != nil {
				return nil, true, true, m.FailCarry
			}
			set, ok := m.sets[name]
			if !ok {
				return nil, false, false, nil
			}
			var out []Elem
			for e := range set {
				out = append(out, e)
			}
			return out, true, true, nil
		})
		if err != nil {
			return err
		}
	}
	m.present, m.layout = true, cfg
	m.sets = map[string]map[Elem]struct{}{}
	m.lastPacket = nil // flow sets are not carried
	for name, elems := range carried {
		set := m.setLocked(name)
		for _, e := range elems {
			set[key(e)] = struct{}{}
		}
	}
	return nil
}

func (m *MemBackend) CheckLayout() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.present {
		return ErrLayoutMissing
	}
	return nil
}

// DropLayout simulates `nft flush ruleset` / table deletion.
func (m *MemBackend) DropLayout() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.present = false
	m.sets = map[string]map[Elem]struct{}{}
	m.lastPacket = nil
}

func key(e Elem) Elem { e.Timeout = 0; return e }

func (m *MemBackend) Apply(ops []Op) error {
	if m.BeforeApply != nil {
		m.BeforeApply(ops)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failLocked(); err != nil {
		return err
	}
	m.Calls++
	for _, op := range ops {
		set := m.setLocked(op.Set)
		for _, e := range op.Elems {
			if op.Del {
				delete(set, key(e))
				delete(m.lastPacket[op.Set], key(e))
			} else {
				set[key(e)] = struct{}{}
			}
		}
	}
	return nil
}

func (m *MemBackend) Replace(contents map[string][]Elem) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.failLocked(); err != nil {
		return err
	}
	m.Calls++
	for name, elems := range contents {
		set := map[Elem]struct{}{}
		for _, e := range elems {
			set[key(e)] = struct{}{}
		}
		m.sets[name] = set
		delete(m.lastPacket, name)
	}
	return nil
}

func (m *MemBackend) List(name string) ([]Elem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.present {
		return nil, ErrLayoutMissing
	}
	out := make([]Elem, 0, len(m.sets[name]))
	if m.DumpHook != nil {
		m.DumpHook(false)
	}
	now := m.nowLocked()
	for e := range m.sets[name] {
		if at, ok := m.lastPacket[name][e]; ok {
			left := at.Add(FlowSetTTL).Sub(now)
			if left <= 0 {
				delete(m.sets[name], e)
				delete(m.lastPacket[name], e)
				continue
			}
			e.Timeout = left
		}
		out = append(out, e)
	}
	if m.DumpHook != nil {
		m.DumpHook(true)
	}
	return out, nil
}

// Has reports whether a set holds an element (ignoring timeouts).
func (m *MemBackend) Has(name string, e Elem) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.sets[name][key(e)]
	return ok
}

// Len returns a set's element count.
func (m *MemBackend) Len(name string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sets[name])
}

func (m *MemBackend) setLocked(name string) map[Elem]struct{} {
	s := m.sets[name]
	if s == nil {
		s = map[Elem]struct{}{}
		m.sets[name] = s
	}
	return s
}

func (m *MemBackend) failLocked() error {
	if !m.present {
		return fmt.Errorf("apply: %w", ErrLayoutMissing)
	}
	if m.FailApply != nil {
		return m.FailApply
	}
	return nil
}
