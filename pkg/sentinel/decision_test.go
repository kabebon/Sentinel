package sentinel

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// decisionTestInput builds a standard input with two checkers and the specification defaults
func decisionTestInput(now time.Time) DecisionInput {
	return DecisionInput{
		Now:                   now,
		Freshness:             15 * time.Second,
		FailureThreshold:      3,
		RecoveryThreshold:     5,
		CheckerIDs:            []string{"ru3", "ru4"},
		Views:                 make(map[TargetID]map[string]CheckerView),
		RequireStandbyHealthy: true,
		FailoverEnabled:       true,
		AutoFailback:          false,
		RecoveryStability:     300 * time.Second,
	}
}

// view builds a checker view
func view(checker string, target TargetID, ok bool, failures, successes int, age time.Duration, now time.Time) CheckerView {
	return CheckerView{
		CheckerID:            checker,
		TargetID:             string(target),
		OK:                   ok,
		ConsecutiveFailures:  failures,
		ConsecutiveSuccesses: successes,
		CheckedAt:            now.Add(-age),
	}
}

// setHealthy makes both checkers report the target healthy
func setHealthy(in DecisionInput, t TargetID, now time.Time) {
	in.Views[t] = map[string]CheckerView{
		"ru3": view("ru3", t, true, 0, 1, 0, now),
		"ru4": view("ru4", t, true, 0, 1, 0, now),
	}
}

// setDown makes both checkers report the target down at the threshold
func setDown(in DecisionInput, t TargetID, now time.Time) {
	in.Views[t] = map[string]CheckerView{
		"ru3": view("ru3", t, false, 3, 0, 0, now),
		"ru4": view("ru4", t, false, 3, 0, 0, now),
	}
}

// TestEvaluateHealthyHolds checks the nominal case produces no action
func TestEvaluateHealthyHolds(t *testing.T) {
	now := time.Now()
	in := decisionTestInput(now)
	setHealthy(in, TargetPrimary, now)
	setHealthy(in, TargetStandby, now)

	d := in.Evaluate()
	assert.False(t, d.Failover)
	assert.False(t, d.Failback)
	assert.False(t, d.PrimaryDegraded)
	assert.False(t, d.NoHealthyTarget)
	assert.False(t, d.Disagreement)
}

// TestEvaluateBelowThresholdDoesNotFailover covers negative scenario 1 and 2 of the specification
func TestEvaluateBelowThresholdDoesNotFailover(t *testing.T) {
	now := time.Now()
	in := decisionTestInput(now)
	setHealthy(in, TargetStandby, now)
	// Only two of the three required consecutive failures
	in.Views[TargetPrimary] = map[string]CheckerView{
		"ru3": view("ru3", TargetPrimary, false, 2, 0, 0, now),
		"ru4": view("ru4", TargetPrimary, false, 2, 0, 0, now),
	}

	d := in.Evaluate()
	assert.False(t, d.Failover)
	assert.True(t, d.PrimaryDegraded)
}

// TestEvaluateAtThresholdFailsOver covers the exact boundary of the failure threshold
func TestEvaluateAtThresholdFailsOver(t *testing.T) {
	now := time.Now()
	in := decisionTestInput(now)
	setHealthy(in, TargetStandby, now)
	setDown(in, TargetPrimary, now)

	d := in.Evaluate()
	assert.True(t, d.Failover)
	assert.False(t, d.PrimaryDegraded)
}

// TestEvaluateDisagreementHolds covers negative scenarios 3 and 4 of the specification
func TestEvaluateDisagreementHolds(t *testing.T) {
	now := time.Now()
	in := decisionTestInput(now)
	setHealthy(in, TargetStandby, now)
	in.Views[TargetPrimary] = map[string]CheckerView{
		// ru3 declares the outage, ru4 disagrees
		"ru3": view("ru3", TargetPrimary, false, 3, 0, 0, now),
		"ru4": view("ru4", TargetPrimary, true, 0, 1, 0, now),
	}

	d := in.Evaluate()
	assert.False(t, d.Failover)
	assert.True(t, d.Disagreement)
	assert.True(t, d.PrimaryDegraded)
}

// TestEvaluateStaleViewsHold covers negative scenario 29 of the specification
func TestEvaluateStaleViewsHold(t *testing.T) {
	now := time.Now()
	in := decisionTestInput(now)
	setHealthy(in, TargetStandby, now)
	in.Views[TargetPrimary] = map[string]CheckerView{
		"ru3": view("ru3", TargetPrimary, false, 5, 0, 30*time.Second, now),
		"ru4": view("ru4", TargetPrimary, false, 5, 0, 0, now),
	}

	d := in.Evaluate()
	assert.False(t, d.Failover)
	// Stale results must never drive a decision
	assert.Contains(t, d.DegradedReason, "stale")
}

// TestEvaluateMissingCheckerHolds ensures a dead checker blocks automatic actions
func TestEvaluateMissingCheckerHolds(t *testing.T) {
	now := time.Now()
	in := decisionTestInput(now)
	setHealthy(in, TargetStandby, now)
	in.Views[TargetPrimary] = map[string]CheckerView{
		// ru4 published nothing
		"ru3": view("ru3", TargetPrimary, false, 5, 0, 0, now),
	}

	d := in.Evaluate()
	assert.False(t, d.Failover)
}

// TestEvaluateBothDownNoHealthyTarget covers negative scenario 7 of the specification
func TestEvaluateBothDownNoHealthyTarget(t *testing.T) {
	now := time.Now()
	in := decisionTestInput(now)
	setDown(in, TargetPrimary, now)
	setDown(in, TargetStandby, now)

	d := in.Evaluate()
	assert.False(t, d.Failover)
	assert.True(t, d.NoHealthyTarget)
}

// TestEvaluateStandbyNotReadyNoFailover covers negative scenario 6 of the specification
func TestEvaluateStandbyNotReadyNoFailover(t *testing.T) {
	now := time.Now()
	in := decisionTestInput(now)
	setDown(in, TargetPrimary, now)
	// The standby is alive but ru4 does not confirm it
	in.Views[TargetStandby] = map[string]CheckerView{
		"ru3": view("ru3", TargetStandby, true, 0, 1, 0, now),
		"ru4": view("ru4", TargetStandby, false, 1, 0, 0, now),
	}

	d := in.Evaluate()
	assert.False(t, d.Failover)
	assert.True(t, d.NoHealthyTarget)
}

// TestEvaluateFailoverDisabledHolds checks the global policy switch
func TestEvaluateFailoverDisabledHolds(t *testing.T) {
	now := time.Now()
	in := decisionTestInput(now)
	in.FailoverEnabled = false
	setHealthy(in, TargetStandby, now)
	setDown(in, TargetPrimary, now)

	d := in.Evaluate()
	assert.False(t, d.Failover)
	assert.Contains(t, d.DegradedReason, "disabled")
}

// TestEvaluateFailbackBlockedBeforeStability covers negative scenarios 19 and 20
func TestEvaluateFailbackBlockedBeforeStability(t *testing.T) {
	now := time.Now()

	// The primary recovered 100 seconds ago, below the 300 second window
	in := decisionTestInput(now)
	setHealthy(in, TargetStandby, now)
	in.Views[TargetPrimary] = map[string]CheckerView{
		"ru3": view("ru3", TargetPrimary, true, 0, 6, 0, now),
		"ru4": view("ru4", TargetPrimary, true, 0, 6, 0, now),
	}
	in.AutoFailback = true
	in.PrimaryStableSince = now.Add(-100 * time.Second)

	d := in.Evaluate()
	assert.False(t, d.Failback)

	// After the full window the failback is allowed
	in.PrimaryStableSince = now.Add(-301 * time.Second)
	d = in.Evaluate()
	assert.True(t, d.Failback)
}

// TestEvaluateFailbackDisabledByPolicy checks the default auto-failback off behavior
func TestEvaluateFailbackDisabledByPolicy(t *testing.T) {
	now := time.Now()
	in := decisionTestInput(now)
	setHealthy(in, TargetStandby, now)
	in.Views[TargetPrimary] = map[string]CheckerView{
		"ru3": view("ru3", TargetPrimary, true, 0, 9, 0, now),
		"ru4": view("ru4", TargetPrimary, true, 0, 9, 0, now),
	}
	in.PrimaryStableSince = now.Add(-400 * time.Second)
	// AutoFailback stays false

	d := in.Evaluate()
	assert.False(t, d.Failback)
}

// TestEvaluateRecoveryThresholdRequired ensures failback needs full consecutive successes
func TestEvaluateRecoveryThresholdRequired(t *testing.T) {
	now := time.Now()
	in := decisionTestInput(now)
	setHealthy(in, TargetStandby, now)
	// Only 4 successes of the required 5
	in.Views[TargetPrimary] = map[string]CheckerView{
		"ru3": view("ru3", TargetPrimary, true, 0, 4, 0, now),
		"ru4": view("ru4", TargetPrimary, true, 0, 4, 0, now),
	}
	in.AutoFailback = true
	in.PrimaryStableSince = now.Add(-400 * time.Second)

	d := in.Evaluate()
	assert.False(t, d.Failback)
}

// TestTargetReady verifies the readiness helper used before manual switches
func TestTargetReady(t *testing.T) {
	now := time.Now()
	in := decisionTestInput(now)
	setHealthy(in, TargetPrimary, now)
	assert.True(t, in.TargetReady(TargetPrimary))

	in.Views[TargetPrimary] = map[string]CheckerView{
		"ru3": view("ru3", TargetPrimary, true, 0, 1, 0, now),
	}
	assert.False(t, in.TargetReady(TargetPrimary))

	in.Views[TargetPrimary] = map[string]CheckerView{
		"ru3": view("ru3", TargetPrimary, false, 1, 0, 0, now),
		"ru4": view("ru4", TargetPrimary, false, 1, 0, 0, now),
	}
	assert.False(t, in.TargetReady(TargetPrimary))
}

// TestViewFreshnessChecksTheWindow verifies the freshness predicate edge values
func TestViewFreshnessChecksTheWindow(t *testing.T) {
	now := time.Now()
	v := view("ru3", TargetPrimary, true, 0, 1, 0, now)
	assert.True(t, v.Fresh(15*time.Second, now))

	// Exactly at the window boundary the view is still fresh
	v.CheckedAt = now.Add(-15 * time.Second)
	assert.True(t, v.Fresh(15*time.Second, now))

	v.CheckedAt = now.Add(-16 * time.Second)
	assert.False(t, v.Fresh(15*time.Second, now))

	// Zero timestamps are never fresh
	v.CheckedAt = time.Time{}
	assert.False(t, v.Fresh(15*time.Second, now))
}
