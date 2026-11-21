//go:build unit

package sentinel

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"time"
)

// MemoryStore is an in-memory Store implementation for unit tests
// It emulates leases through per-entry expirations and exposes hooks that simulate quorum loss
type MemoryStore struct {
	mu sync.Mutex

	k        keys
	memberID string
	leaseTTL time.Duration
	nowFn    func() time.Time

	views    map[string]CheckerView
	state    *StateRecord
	history  []Transition
	maint    *MaintenanceState
	override *OverrideState
	autoFB   bool
	dnsLast  *DNSLastRecord
	intents  map[string]Intent
	events   []EventRecord
	leader   string
	quorum   bool
	// failLock makes WithDNSLock return an error, used to test lock timeouts
	failLock bool
	// lockHeld reports whether the DNS lock is currently held
	lockHeld bool
}

// NewMemoryStore creates a fake store for tests
func NewMemoryStore(memberID string, leaseTTL time.Duration) *MemoryStore {
	return &MemoryStore{
		k:        keys{"test-cluster"},
		memberID: memberID,
		leaseTTL: leaseTTL,
		nowFn:    func() time.Time { return time.Now().UTC() },
		views:    make(map[string]CheckerView),
		intents:  make(map[string]Intent),
		quorum:   true,
	}
}

// SetNow overrides the clock used for lease expiry
func (m *MemoryStore) SetNow(fn func() time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nowFn = fn
}

// SetQuorum simulates the loss or restoration of the etcd majority
func (m *MemoryStore) SetQuorum(ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.quorum = ok
}

// SetFailLock makes the next DNS lock acquisition fail
func (m *MemoryStore) SetFailLock(v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failLock = v
}

// LockHeld reports whether the DNS lock is held, for tests
func (m *MemoryStore) LockHeld() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lockHeld
}

func (m *MemoryStore) requireQuorum() error {
	if !m.quorum {
		return fmt.Errorf("etcd cluster has no quorum")
	}
	return nil
}

// PublishView stores the view with lease semantics
func (m *MemoryStore) PublishView(_ context.Context, view CheckerView) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return err
	}
	if view.CheckerID == "" {
		view.CheckerID = m.memberID
	}
	m.views[view.TargetID+"/"+view.CheckerID] = view
	return nil
}

// Views returns the live views
func (m *MemoryStore) Views(_ context.Context) (map[TargetID]map[string]CheckerView, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[TargetID]map[string]CheckerView)
	now := m.nowFn()
	for k, v := range m.views {
		if !v.Fresh(time.Duration(m.leaseTTL)*time.Second+m.leaseTTL, now) && v.CheckedAt.Before(now.Add(-m.leaseTTL)) {
			// Expired leases drop entries even when the timestamp lies
			if now.Sub(v.CheckedAt) > m.leaseTTL {
				delete(m.views, k)
				continue
			}
		}
		target := TargetID(v.TargetID)
		if out[target] == nil {
			out[target] = make(map[string]CheckerView)
		}
		out[target][v.CheckerID] = v
	}
	return out, nil
}

// LoadState returns the persisted record
func (m *MemoryStore) LoadState(_ context.Context) (*StateRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return nil, err
	}
	if m.state == nil {
		return nil, nil //nolint:nilnil
	}
	cp := *m.state
	return &cp, nil
}

// SaveState stores the record
func (m *MemoryStore) SaveState(_ context.Context, rec StateRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return err
	}
	m.state = &rec
	return nil
}

// AppendHistory journals a transition
func (m *MemoryStore) AppendHistory(_ context.Context, tr Transition) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return err
	}
	m.history = append(m.history, tr)
	return nil
}

// History returns the journal
func (m *MemoryStore) History(_ context.Context, limit int) ([]Transition, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]Transition{}, m.history...)
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

// SetMaintenance stores or clears maintenance
func (m *MemoryStore) SetMaintenance(_ context.Context, ms *MaintenanceState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return err
	}
	if ms == nil {
		m.maint = nil
		return nil
	}
	cp := *ms
	m.maint = &cp
	return nil
}

// Maintenance returns maintenance state
func (m *MemoryStore) Maintenance(_ context.Context) (*MaintenanceState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.maint == nil {
		return nil, nil //nolint:nilnil
	}
	cp := *m.maint
	return &cp, nil
}

// SetOverride stores or clears the override
func (m *MemoryStore) SetOverride(_ context.Context, o *OverrideState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return err
	}
	if o == nil {
		m.override = nil
		return nil
	}
	cp := *o
	m.override = &cp
	return nil
}

// Override returns the override
func (m *MemoryStore) Override(_ context.Context) (*OverrideState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.override == nil {
		return nil, nil //nolint:nilnil
	}
	cp := *m.override
	return &cp, nil
}

// SetAutoFailback stores the failback policy
func (m *MemoryStore) SetAutoFailback(_ context.Context, enabled bool, initiator string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return err
	}
	m.autoFB = enabled
	return nil
}

// AutoFailback reports the failback policy
func (m *MemoryStore) AutoFailback(_ context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.autoFB, nil
}

// SaveDNSLast stores the DNS record
func (m *MemoryStore) SaveDNSLast(_ context.Context, rec DNSLastRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return err
	}
	cp := rec
	m.dnsLast = &cp
	return nil
}

// DNSLast returns the DNS record
func (m *MemoryStore) DNSLast(_ context.Context) (*DNSLastRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.dnsLast == nil {
		return nil, nil //nolint:nilnil
	}
	cp := *m.dnsLast
	return &cp, nil
}

// PushIntent queues an intent
func (m *MemoryStore) PushIntent(_ context.Context, i Intent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return err
	}
	if i.ID == "" {
		i.ID = strconv.FormatInt(m.nowFn().UnixNano(), 36)
	}
	m.intents[i.ID] = i
	return nil
}

// ConsumeIntents drains the queue
func (m *MemoryStore) ConsumeIntents(_ context.Context) ([]Intent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(m.intents))
	for id := range m.intents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Intent, 0, len(ids))
	for _, id := range ids {
		out = append(out, m.intents[id])
		delete(m.intents, id)
	}
	return out, nil
}

// AppendEvent records an event
func (m *MemoryStore) AppendEvent(_ context.Context, e EventRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return err
	}
	e.ID = int64(len(m.events) + 1)
	if e.At.IsZero() {
		e.At = m.nowFn()
	}
	m.events = append(m.events, e)
	return nil
}

// Events returns the event journal
func (m *MemoryStore) Events(_ context.Context, limit int) ([]EventRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]EventRecord{}, m.events...)
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

// Campaign makes this member the leader
func (m *MemoryStore) Campaign(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return err
	}
	if m.leader != "" && m.leader != m.memberID {
		return fmt.Errorf("another member (%s) already holds leadership", m.leader)
	}
	m.leader = m.memberID
	return nil
}

// Resign releases leadership
func (m *MemoryStore) Resign(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.leader == m.memberID {
		m.leader = ""
	}
	return nil
}

// SetLeader overrides the leader identity, for tests
func (m *MemoryStore) SetLeader(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.leader = id
}

// IsLeader reports leadership of this member
func (m *MemoryStore) IsLeader(_ context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	err := m.requireQuorum()
	if err != nil {
		return false, err
	}
	return m.leader == m.memberID, nil
}

// LeaderID returns the current leader
func (m *MemoryStore) LeaderID(_ context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.leader, nil
}

// QuorumOK reports the simulated quorum
func (m *MemoryStore) QuorumOK(_ context.Context) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.quorum, nil
}

// ClusterInfo reports the fake cluster
func (m *MemoryStore) ClusterInfo(_ context.Context) (ClusterInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return ClusterInfo{
		QuorumOK: m.quorum,
		Leader:   m.leader,
		Members: []ClusterMember{
			{ID: m.memberID, Name: m.memberID, Healthy: m.quorum, IsLeader: m.leader == m.memberID},
		},
	}, nil
}

// WithDNSLock runs fn under the fake lock
func (m *MemoryStore) WithDNSLock(_ context.Context, _ time.Duration, fn func(ctx context.Context) error) error {
	m.mu.Lock()
	if m.failLock {
		m.mu.Unlock()
		return fmt.Errorf("failed to acquire the DNS lock")
	}
	if m.lockHeld {
		m.mu.Unlock()
		return fmt.Errorf("failed to acquire the DNS lock: held by another operation")
	}
	m.lockHeld = true
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.lockHeld = false
		m.mu.Unlock()
	}()
	return fn(context.Background())
}

// Close is a no-op
func (m *MemoryStore) Close() error {
	return nil
}
