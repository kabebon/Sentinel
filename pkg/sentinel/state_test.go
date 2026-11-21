package sentinel

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCanTransitionMatrix verifies the legal transition table
func TestCanTransitionMatrix(t *testing.T) {
	legal := [][2]State{
		{StatePrimaryActive, StatePrimaryDegraded},
		{StatePrimaryActive, StateFailoverPending},
		{StatePrimaryDegraded, StatePrimaryActive},
		{StatePrimaryDegraded, StateFailoverPending},
		{StateFailoverPending, StateStandbyActive},
		{StateFailoverPending, StateDNSUpdateError},
		{StateStandbyActive, StateRecoveryPending},
		{StateStandbyActive, StateFailoverPending},
		{StateRecoveryPending, StateFailoverPending},
		{StateRecoveryPending, StateStandbyActive},
		{StatePrimaryActive, StateMaintenance},
		{StatePrimaryActive, StateManualOverride},
		{StatePrimaryActive, StateNoQuorum},
		{StatePrimaryActive, StateNoHealthyTarget},
		{StateNoQuorum, StatePrimaryActive},
		{StateNoQuorum, StateStandbyActive},
		{StateNoHealthyTarget, StateStandbyActive},
		{StateDNSUpdateError, StateFailoverPending},
		{StateMaintenance, StatePrimaryActive},
		{StateMaintenance, StateStandbyActive},
		{StateManualOverride, StatePrimaryActive},
		{StateManualOverride, StateStandbyActive},
	}
	for _, pair := range legal {
		assert.True(t, CanTransition(pair[0], pair[1]), "expected legal: %s -> %s", pair[0], pair[1])
	}

	illegal := [][2]State{
		{StatePrimaryActive, StatePrimaryActive},
		{StatePrimaryActive, StateRecoveryPending},
		{StatePrimaryActive, StateDNSUpdateError},
		{StateStandbyActive, StatePrimaryActive},
		{StateStandbyActive, StatePrimaryDegraded},
		{StatePrimaryDegraded, StateStandbyActive},
		{StateRecoveryPending, StatePrimaryActive},
		{StateManualOverride, StateRecoveryPending},
	}
	for _, pair := range illegal {
		assert.False(t, CanTransition(pair[0], pair[1]), "expected illegal: %s -> %s", pair[0], pair[1])
	}
}

// TestMachineTransitionJournalsAndPersists checks history and persistence callbacks
func TestMachineTransitionJournalsAndPersists(t *testing.T) {
	var records []StateRecord
	var journal []Transition
	m, err := NewMachine(StatePrimaryActive, 0,
		func(rec StateRecord) error {
			records = append(records, rec)
			return nil
		},
		func(tr Transition) error {
			journal = append(journal, tr)
			return nil
		})
	require.NoError(t, err)

	changed, err := m.Transition(StatePrimaryDegraded, "test reason", "tester", TransitionAuto, nil)
	require.NoError(t, err)
	assert.True(t, changed)

	cur, since := m.Current()
	assert.Equal(t, StatePrimaryDegraded, cur)
	assert.False(t, since.IsZero())

	assert.Len(t, journal, 1)
	assert.Equal(t, StatePrimaryActive, journal[0].From)
	assert.Equal(t, StatePrimaryDegraded, journal[0].To)
	assert.Equal(t, "test reason", journal[0].Reason)
	assert.Len(t, records, 2)

	// A no-op transition to the same state changes nothing
	changed, err = m.Transition(StatePrimaryDegraded, "noop", "tester", TransitionAuto, nil)
	require.NoError(t, err)
	assert.False(t, changed)
	assert.Len(t, journal, 1)
}

// TestMachineRejectsIllegalTransitions checks the FSM guards
func TestMachineRejectsIllegalTransitions(t *testing.T) {
	m, err := NewMachine(StatePrimaryActive, 0, nil, nil)
	require.NoError(t, err)

	_, err = m.Transition(StateRecoveryPending, "skip ahead", "tester", TransitionAuto, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "illegal transition")

	_, err = m.Transition(State("MADE_UP"), "bogus", "tester", TransitionAuto, nil)
	require.Error(t, err)
}

// TestMachineCooldownSuppressesAutoSwitch checks the anti-flapping window
func TestMachineCooldownSuppressesAutoSwitch(t *testing.T) {
	m, err := NewMachine(StatePrimaryActive, 120*time.Second, nil, nil)
	require.NoError(t, err)

	// Reach the standby state through a pending transition
	_, err = m.Transition(StateFailoverPending, "failover", "tester", TransitionAuto, nil)
	require.NoError(t, err)
	_, err = m.Transition(StateStandbyActive, "switched", "tester", TransitionAuto, nil)
	require.NoError(t, err)

	// The cooldown arms only after the real DNS switch completes
	assert.False(t, m.InCooldown())
	m.SetActiveTarget("standby", true)
	assert.True(t, m.InCooldown())

	// An immediate automatic switch back is suppressed by the cooldown
	_, err = m.Transition(StateFailoverPending, "flap back", "tester", TransitionAuto, nil)
	require.NoError(t, err)
	_, err = m.Transition(StatePrimaryActive, "flap", "tester", TransitionAuto, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cooldown")
	assert.True(t, m.InCooldown())

	// Manual transitions are never suppressed
	_, err = m.Transition(StatePrimaryActive, "operator", "operator", TransitionManual, nil)
	require.NoError(t, err)
}

// TestMachineRestoreLoadsPersistedState checks Restore validation and fields
func TestMachineRestoreLoadsPersistedState(t *testing.T) {
	m, err := NewMachine(StatePrimaryActive, 0, nil, nil)
	require.NoError(t, err)

	rec := StateRecord{
		State:        StateStandbyActive,
		Since:        time.Now().UTC().Add(-time.Minute),
		ActiveTarget: "standby",
	}
	err = m.Restore(rec)
	require.NoError(t, err)

	cur, _ := m.Current()
	assert.Equal(t, StateStandbyActive, cur)
	assert.Equal(t, "standby", m.Record().ActiveTarget)

	rec.State = State("BOGUS")
	err = m.Restore(rec)
	require.Error(t, err)
}

// TestMachineMaintenanceRoundTrip checks entering and leaving maintenance through the previous state
func TestMachineMaintenanceRoundTrip(t *testing.T) {
	m, err := NewMachine(StatePrimaryActive, 0, nil, nil)
	require.NoError(t, err)

	_, err = m.Transition(StateMaintenance, "window opened", "operator", TransitionControl, nil)
	require.NoError(t, err)
	assert.Equal(t, StatePrimaryActive, m.Previous())

	_, err = m.Transition(StatePrimaryActive, "window closed", "operator", TransitionControl, nil)
	require.NoError(t, err)
}
