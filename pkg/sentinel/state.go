package sentinel

import (
	"fmt"
	"sync"
	"time"
)

// State is a state of the failover state machine
type State string

// The states of the machine, matching the technical specification
const (
	StatePrimaryActive   State = "PRIMARY_ACTIVE"
	StatePrimaryDegraded State = "PRIMARY_DEGRADED"
	StateFailoverPending State = "FAILOVER_PENDING"
	StateStandbyActive   State = "STANDBY_ACTIVE"
	StateRecoveryPending State = "RECOVERY_PENDING"
	StateMaintenance     State = "MAINTENANCE"
	StateManualOverride  State = "MANUAL_OVERRIDE"
	StateNoHealthyTarget State = "NO_HEALTHY_TARGET"
	StateNoQuorum        State = "NO_QUORUM"
	StateDNSUpdateError  State = "DNS_UPDATE_ERROR"
)

// TransitionKind marks how a transition was triggered
type TransitionKind string

const (
	TransitionAuto    TransitionKind = "auto"
	TransitionManual  TransitionKind = "manual"
	TransitionControl TransitionKind = "control"
)

// allowedTransitions lists the legal successors of every state
// Maintenance may be entered from any state and returns to the remembered previous state, so its row permits every state
var allowedTransitions = map[State][]State{
	StatePrimaryActive: {
		StatePrimaryDegraded, StateFailoverPending, StateMaintenance, StateManualOverride, StateNoQuorum, StateNoHealthyTarget,
	},
	StatePrimaryDegraded: {
		StatePrimaryActive, StateFailoverPending, StateMaintenance, StateManualOverride, StateNoQuorum, StateNoHealthyTarget,
	},
	StateFailoverPending: {
		StateStandbyActive, StatePrimaryActive, StateDNSUpdateError, StateNoHealthyTarget, StateMaintenance, StateManualOverride, StateNoQuorum,
	},
	StateStandbyActive: {
		StateRecoveryPending, StateFailoverPending, StateMaintenance, StateManualOverride, StateNoQuorum, StateNoHealthyTarget,
	},
	StateRecoveryPending: {
		StateStandbyActive, StateFailoverPending, StateMaintenance, StateManualOverride, StateNoQuorum,
	},
	StateMaintenance: {
		StatePrimaryActive, StatePrimaryDegraded, StateFailoverPending, StateStandbyActive, StateRecoveryPending, StateManualOverride, StateNoHealthyTarget, StateNoQuorum, StateDNSUpdateError,
	},
	StateManualOverride: {
		StatePrimaryActive, StatePrimaryDegraded, StateStandbyActive, StateFailoverPending, StateMaintenance, StateNoQuorum,
	},
	StateNoHealthyTarget: {
		StatePrimaryActive, StatePrimaryDegraded, StateFailoverPending, StateStandbyActive, StateMaintenance, StateManualOverride, StateNoQuorum,
	},
	StateNoQuorum: {
		StatePrimaryActive, StatePrimaryDegraded, StateFailoverPending, StateStandbyActive, StateRecoveryPending, StateMaintenance, StateManualOverride, StateNoHealthyTarget, StateDNSUpdateError,
	},
	StateDNSUpdateError: {
		StateFailoverPending, StateStandbyActive, StatePrimaryActive, StateNoHealthyTarget, StateMaintenance, StateManualOverride, StateNoQuorum,
	},
}

// CanTransition reports whether the direct transition is legal
func CanTransition(from, to State) bool {
	if from == to {
		return false
	}
	for _, s := range allowedTransitions[from] {
		if s == to {
			return true
		}
	}
	return false
}

// Transition is one recorded state machine transition
type Transition struct {
	At        time.Time      `json:"at"`
	From      State          `json:"from"`
	To        State          `json:"to"`
	Reason    string         `json:"reason"`
	Initiator string         `json:"initiator"`
	Kind      TransitionKind `json:"kind"`
	// Evidence carries a short, safe summary of the data behind the decision
	Evidence map[string]any `json:"evidence,omitempty"`
}

// StateRecord is the persisted state of the machine
type StateRecord struct {
	State State     `json:"state"`
	Since time.Time `json:"since"`
	// PreviousState remembers where to return after maintenance ends
	PreviousState State `json:"previous_state,omitempty"`
	// ActiveTarget is the target DNS currently points to, empty when unknown
	ActiveTarget string `json:"active_target,omitempty"`
	// LastSwitchAt is the time of the last automatic or manual DNS switch
	LastSwitchAt time.Time `json:"last_switch_at,omitempty"`
	// PrimaryStableSince is when the primary became continuously healthy, driving the failback stability window
	PrimaryStableSince time.Time `json:"primary_stable_since,omitempty"`
	// DriftPending marks an unresolved external DNS drift that holds automatic actions
	DriftPending bool      `json:"drift_pending,omitempty"`
	DriftDetail  string    `json:"drift_detail,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// PersistFunc saves a state record
type PersistFunc func(rec StateRecord) error

// HistoryFunc appends a journal entry
type HistoryFunc func(tr Transition) error

// Machine is the failover state machine
// Transitions are serialized by a mutex, and every transition is journaled and persisted through the callbacks
type Machine struct {
	mu sync.Mutex

	cur                State
	prev               State
	since              time.Time
	lastSwitch         time.Time
	activeTarget       string
	primaryStableSince time.Time
	driftPending       bool
	driftDetail        string

	// cooldown suppresses automatic switches right after a successful switch
	cooldown time.Duration
	// now is replaceable in tests
	now     func() time.Time
	persist PersistFunc
	history HistoryFunc
}

// NewMachine creates a machine starting in startState
func NewMachine(startState State, cooldown time.Duration, persist PersistFunc, history HistoryFunc) (*Machine, error) {
	if !isKnownState(startState) {
		return nil, fmt.Errorf("unknown state %q", startState)
	}
	m := &Machine{
		cur:      startState,
		since:    time.Now().UTC(),
		cooldown: cooldown,
		now:      func() time.Time { return time.Now().UTC() },
		persist:  persist,
		history:  history,
	}
	if persist != nil {
		err := persist(m.record())
		if err != nil {
			return nil, fmt.Errorf("failed to persist initial state: %w", err)
		}
	}
	return m, nil
}

func isKnownState(s State) bool {
	_, ok := allowedTransitions[s]
	return ok
}

// record builds the persisted snapshot, the caller must hold the mutex
func (m *Machine) record() StateRecord {
	return StateRecord{
		State:              m.cur,
		Since:              m.since,
		PreviousState:      m.prev,
		ActiveTarget:       m.activeTarget,
		LastSwitchAt:       m.lastSwitch,
		PrimaryStableSince: m.primaryStableSince,
		DriftPending:       m.driftPending,
		DriftDetail:        m.driftDetail,
		UpdatedAt:          m.now(),
	}
}

// Current returns the current state and when it was entered
func (m *Machine) Current() (State, time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cur, m.since
}

// Record returns a snapshot of the persisted state
func (m *Machine) Record() StateRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.record()
}

// Restore loads a previously persisted record into the machine
func (m *Machine) Restore(rec StateRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !isKnownState(rec.State) {
		return fmt.Errorf("unknown persisted state %q", rec.State)
	}
	m.cur = rec.State
	m.prev = rec.PreviousState
	m.since = rec.Since
	if m.since.IsZero() {
		m.since = m.now()
	}
	m.lastSwitch = rec.LastSwitchAt
	m.activeTarget = rec.ActiveTarget
	m.primaryStableSince = rec.PrimaryStableSince
	m.driftPending = rec.DriftPending
	m.driftDetail = rec.DriftDetail
	return nil
}

// SetActiveTarget updates the target DNS is known to point to, and stamps the switch time
func (m *Machine) SetActiveTarget(target string, switched bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.activeTarget = target
	if switched {
		m.lastSwitch = m.now()
	}
	if m.persist != nil {
		// Best effort, a persistence failure is reported by Transition as well
		_ = m.persist(m.record())
	}
}

// SetPrimaryStableSince updates the time the primary became continuously healthy, zero clears it
func (m *Machine) SetPrimaryStableSince(t time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.primaryStableSince = t
	if m.persist != nil {
		_ = m.persist(m.record())
	}
}

// PrimaryStableSince returns the tracked stability start of the primary
func (m *Machine) PrimaryStableSince() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.primaryStableSince
}

// SetDrift marks or clears the unresolved external DNS drift flag
func (m *Machine) SetDrift(pending bool, detail string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.driftPending = pending
	m.driftDetail = detail
	if m.persist != nil {
		_ = m.persist(m.record())
	}
}

// Drift reports the current drift flag state
func (m *Machine) Drift() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.driftPending, m.driftDetail
}

// Transition applies a transition and journals it
// The cooldown applies only to automatic switches into the active states, control and manual transitions always pass
func (m *Machine) Transition(to State, reason string, initiator string, kind TransitionKind, evidence map[string]any) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if to == m.cur {
		return false, nil
	}
	if !isKnownState(to) {
		return false, fmt.Errorf("unknown target state %q", to)
	}
	if !CanTransition(m.cur, to) {
		return false, fmt.Errorf("illegal transition %s -> %s", m.cur, to)
	}
	if kind == TransitionAuto && (to == StateStandbyActive || to == StatePrimaryActive) {
		if m.cooldown > 0 && !m.lastSwitch.IsZero() && time.Since(m.lastSwitch) < m.cooldown {
			return false, fmt.Errorf("automatic switch to %s suppressed by post-switch cooldown", to)
		}
	}

	now := m.now()
	tr := Transition{
		At:        now,
		From:      m.cur,
		To:        to,
		Reason:    reason,
		Initiator: initiator,
		Kind:      kind,
		Evidence:  evidence,
	}

	m.prev = m.cur
	m.cur = to
	m.since = now
	// The lastSwitch stamp is set only by SetActiveTarget after a real DNS switch, entering an active state through other paths must not arm the cooldown

	if m.history != nil {
		err := m.history(tr)
		if err != nil {
			return false, fmt.Errorf("failed to journal transition: %w", err)
		}
	}
	if m.persist != nil {
		err := m.persist(m.record())
		if err != nil {
			return false, fmt.Errorf("failed to persist state: %w", err)
		}
	}
	return true, nil
}

// InCooldown reports whether an automatic switch is currently suppressed by the cooldown
func (m *Machine) InCooldown() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cooldown > 0 && !m.lastSwitch.IsZero() && time.Since(m.lastSwitch) < m.cooldown
}

// Previous returns the remembered previous state, used to leave maintenance
func (m *Machine) Previous() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.prev
}
