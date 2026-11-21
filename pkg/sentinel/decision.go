package sentinel

import (
	"fmt"
	"time"
)

// TargetID is the identifier of a failover target
type TargetID string

// The two failover targets
const (
	TargetPrimary TargetID = "primary"
	TargetStandby TargetID = "standby"
)

// CheckerView is the per-target verdict published by one checker node
// The consecutive counters are maintained by the checker itself, so the leader does not need the full history
type CheckerView struct {
	CheckerID string `json:"checker_id"`
	TargetID  string `json:"target_id"`
	OK        bool   `json:"ok"`
	// ConsecutiveFailures is the number of the latest consecutive failed probes
	ConsecutiveFailures int `json:"consecutive_failures"`
	// ConsecutiveSuccesses is the number of the latest consecutive successful probes
	ConsecutiveSuccesses int     `json:"consecutive_successes"`
	LatencyMS            float64 `json:"latency_ms"`
	Status               int     `json:"status"`
	Error                string  `json:"error,omitempty"`
	// CheckedAt is when the probe ran, staleness is judged against the freshness window
	CheckedAt time.Time `json:"checked_at"`
}

// Fresh reports whether the view is recent enough to be trusted
func (v CheckerView) Fresh(freshness time.Duration, now time.Time) bool {
	if v.CheckedAt.IsZero() {
		return false
	}
	age := now.Sub(v.CheckedAt)
	return age >= 0 && age <= freshness
}

// DecisionInput is everything the decision engine needs
// The engine is pure, side effects live in the agent
type DecisionInput struct {
	Now       time.Time
	Freshness time.Duration
	// FailureThreshold is how many consecutive failures each checker must report to declare a target down
	FailureThreshold int
	// RecoveryThreshold is how many consecutive successes each checker must report to declare a target recovery-ready
	RecoveryThreshold int
	// CheckerIDs are the checker nodes whose views are required, witness nodes are deliberately not health checkers
	CheckerIDs []string
	// Views maps target -> checker ID -> latest published view
	Views map[TargetID]map[string]CheckerView
	// RequireStandbyHealthy blocks a failover when the standby is not ready
	RequireStandbyHealthy bool
	// FailoverEnabled is the global failover switch
	FailoverEnabled bool
	// AutoFailback enables the automatic return to the primary
	AutoFailback bool
	// RecoveryStability is how long the primary must stay healthy before a failback
	RecoveryStability time.Duration
	// PrimaryStableSince is tracked by the machine, zero when the primary is not continuously healthy
	PrimaryStableSince time.Time
}

// Decision is the outcome of one evaluation
type Decision struct {
	// Failover is true when the primary is confirmed down and the standby confirmed ready
	Failover       bool
	FailoverReason string
	// Failback is true when the primary has recovered stably and the policy allows the return
	Failback       bool
	FailbackReason string
	// PrimaryDegraded is true when the primary shows failures that do not yet confirm an outage
	PrimaryDegraded bool
	DegradedReason  string
	// NoHealthyTarget is true when the primary is down and the standby is not ready either
	NoHealthyTarget bool
	NoHealthyReason string
	// Disagreement is true when checkers do not agree on the primary
	Disagreement       bool
	DisagreementReason string
}

// String renders a short summary for logs and notifications
func (d Decision) String() string {
	if d.Failover {
		return "failover: " + d.FailoverReason
	}
	if d.Failback {
		return "failback: " + d.FailbackReason
	}
	if d.NoHealthyTarget {
		return "no healthy target: " + d.NoHealthyReason
	}
	if d.Disagreement {
		return "disagreement: " + d.DisagreementReason
	}
	if d.PrimaryDegraded {
		return "primary degraded: " + d.DegradedReason
	}
	return "hold"
}

// targetState summarizes what the checkers say about one target
type targetState struct {
	// missing lists the checkers whose views are absent or stale
	missing []string
	// downBy lists the checkers declaring the target down at the failure threshold
	downBy []string
	// okBy lists the checkers declaring the target healthy
	okBy []string
	// readyBy lists the healthy checkers with at least the recovery threshold of successes
	readyBy []string
	// anyFailure is true when at least one checker reports any current failure streak
	anyFailure bool
	// maxLatency and lastStatus are informative
	maxLatency float64
}

// evaluateTarget collects the per-checker verdicts for one target
func (in DecisionInput) evaluateTarget(t TargetID) targetState {
	st := targetState{}
	for _, id := range in.CheckerIDs {
		v, ok := in.Views[t][id]
		if !ok || !v.Fresh(in.Freshness, in.Now) {
			st.missing = append(st.missing, id)
			continue
		}
		if v.LatencyMS > st.maxLatency {
			st.maxLatency = v.LatencyMS
		}
		if v.ConsecutiveFailures >= in.FailureThreshold {
			st.downBy = append(st.downBy, id)
		}
		if v.OK {
			st.okBy = append(st.okBy, id)
			if v.ConsecutiveSuccesses >= in.RecoveryThreshold {
				st.readyBy = append(st.readyBy, id)
			}
		} else {
			st.anyFailure = true
		}
	}
	return st
}

// allConfirm reports whether every configured checker appears in the list
func (in DecisionInput) allConfirm(ids []string) bool {
	return len(ids) == len(in.CheckerIDs)
}

// Evaluate runs the decision logic for one tick
// The quorum check and the DNS effects live outside, this function only reads health data and policy flags
func (in DecisionInput) Evaluate() Decision {
	var d Decision

	primary := in.evaluateTarget(TargetPrimary)
	standby := in.evaluateTarget(TargetStandby)

	// Missing or stale views from any checker hold every automatic action
	if len(primary.missing) > 0 || len(standby.missing) > 0 {
		missing := append(append([]string{}, primary.missing...), standby.missing...)
		d.DegradedReason = fmt.Sprintf("missing or stale views from: %v", missing)
		d.PrimaryDegraded = true
		return d
	}

	primaryDown := in.allConfirm(primary.downBy)
	primaryReady := in.allConfirm(primary.okBy)
	primaryRecoveryReady := in.allConfirm(primary.readyBy)
	standbyReady := in.allConfirm(standby.okBy)

	// Checkers disagree on the primary: some at the failure threshold, others healthy
	primaryDisagreement := len(primary.downBy) > 0 && len(primary.okBy) > 0

	switch {
	case primaryDisagreement:
		d.Disagreement = true
		d.DisagreementReason = fmt.Sprintf("checkers disagree on primary: down=%v ok=%v", primary.downBy, primary.okBy)
		d.PrimaryDegraded = true

	case primaryDown:
		if !standbyReady {
			d.NoHealthyTarget = true
			if len(standby.downBy) == len(in.CheckerIDs) {
				d.NoHealthyReason = "primary is down and the standby is down for all checkers"
			} else {
				d.NoHealthyReason = fmt.Sprintf("primary is down, standby not ready (ok=%v)", standby.okBy)
			}
			return d
		}
		if !in.FailoverEnabled {
			d.DegradedReason = "primary is down but failover is disabled by policy"
			d.PrimaryDegraded = true
			return d
		}
		d.Failover = true
		d.FailoverReason = fmt.Sprintf("primary down for all checkers at threshold %d, standby ready", in.FailureThreshold)

	case primaryRecoveryReady && in.AutoFailback:
		stable := in.PrimaryStableSince
		if stable.IsZero() {
			d.FailbackReason = "primary recovered, stability window not started"
			break
		}
		elapsed := in.Now.Sub(stable)
		if elapsed >= in.RecoveryStability {
			d.Failback = true
			d.FailbackReason = fmt.Sprintf("primary stable for %s >= %s", elapsed.Round(time.Second), in.RecoveryStability)
		} else {
			d.FailbackReason = fmt.Sprintf("primary stable for %s, needs %s", elapsed.Round(time.Second), in.RecoveryStability)
		}

	case primaryReady && !in.AutoFailback:
		// The primary is healthy again, but the automatic return is disabled: the operator decides
		d.FailbackReason = "primary is healthy, automatic failback is disabled"

	default:
		if primary.anyFailure {
			d.PrimaryDegraded = true
			d.DegradedReason = fmt.Sprintf("primary has failing checks (down=%v ok=%v, threshold=%d)", primary.downBy, primary.okBy, in.FailureThreshold)
		}
	}

	return d
}

// TargetReady reports whether both checkers currently confirm the target is serving
// It is used before a manual switch to verify the target, unless the operator forces the operation
func (in DecisionInput) TargetReady(t TargetID) bool {
	st := in.evaluateTarget(t)
	return len(st.missing) == 0 && in.allConfirm(st.okBy)
}
