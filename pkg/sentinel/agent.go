package sentinel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"
)

// ProbeFunc performs one probe, injectable in tests
type ProbeFunc func(ctx context.Context, spec ProbeSpec) ProbeResult

// Agent is the Sentinel agent: it probes targets, publishes verdicts, and, when leader, executes decisions
type Agent struct {
	cfg      *Config
	store    Store
	fsm      *Machine
	dns      *DNSManager
	notif    *Notifier
	metrics  *Metrics
	log      *slog.Logger
	probe    ProbeFunc
	memberID string
	witness  bool

	// streaks hold the local consecutive counters per target
	streaksMu sync.Mutex
	streaks   map[TargetID]*streakCounters

	// lastLeader is the previously seen Sentinel leader, driving leader change events
	lastLeader string
	// postMaintenanceHold defers automatic actions for one tick after maintenance ends
	postMaintenanceHold bool
	// lastReconcile is when drift detection last ran
	lastReconcile time.Time
	// lastFailbackNotice suppresses repeated manual-failback hints
	lastFailbackNotice time.Time
	// executing serializes leader ticks and manual executions
	execLock sync.Mutex
}

// streakCounters track consecutive failures and successes for one target
type streakCounters struct {
	failures  int
	successes int
}

// NewAgent builds the agent
func NewAgent(cfg *Config, store Store, fsm *Machine, dnsMgr *DNSManager, notif *Notifier, metrics *Metrics, log *slog.Logger) *Agent {
	role := "watchdog"
	if cfg.Cluster.Role == "witness" {
		role = "witness"
	}
	return &Agent{
		cfg:      cfg,
		store:    store,
		fsm:      fsm,
		dns:      dnsMgr,
		notif:    notif,
		metrics:  metrics,
		log:      log.With("member", cfg.Cluster.MemberID),
		probe:    RunProbe,
		memberID: cfg.Cluster.MemberID,
		witness:  role == "witness",
		streaks: map[TargetID]*streakCounters{
			TargetPrimary: {},
			TargetStandby: {},
		},
	}
}

// SetProbe replaces the probe implementation, used by tests
func (a *Agent) SetProbe(p ProbeFunc) {
	a.probe = p
}

// Run drives the agent until the context is canceled
func (a *Agent) Run(ctx context.Context) error {
	if a.witness {
		a.log.Info("Sentinel agent starting in witness mode, no health checks are performed")
	} else {
		a.log.Info("Sentinel agent starting in watchdog mode", "interval", a.cfg.Interval())
	}

	ticker := time.NewTicker(a.cfg.Interval())
	defer ticker.Stop()

	// The campaign goroutine keeps trying to win leadership, witnesses never campaign
	campaignDone := make(chan struct{})
	if !a.witness && a.cfg.Cloudflare.APIToken != "" {
		go a.campaignLoop(ctx, campaignDone)
	} else if !a.witness {
		a.log.Warn("This member has no Cloudflare credentials, it will never become the leader")
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}

		a.metrics.SetQuorum(a.quorumQuiet(ctx))
		a.observeLeader(ctx)

		if a.witness {
			continue
		}

		a.probeAndPublish(ctx)

		isLeader, err := a.store.IsLeader(ctx)
		if err != nil {
			a.log.WarnContext(ctx, "Failed to check leadership", "error", err)
			continue
		}
		if isLeader {
			a.leaderTick(ctx)
		}
	}
}

// campaignLoop runs leadership elections until the context ends
func (a *Agent) campaignLoop(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	for {
		err := a.store.Campaign(ctx)
		if err == nil {
			a.log.Info("This member is now the leader")
			// Wait until leadership is lost or the context ends
			a.waitWhileLeader(ctx)
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil && !errors.Is(err, context.Canceled) {
			a.log.WarnContext(ctx, "Campaign failed, retrying", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(a.cfg.Interval()):
		}
	}
}

// waitWhileLeader blocks while this member holds leadership
func (a *Agent) waitWhileLeader(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		time.Sleep(a.cfg.Interval())
		isLeader, err := a.store.IsLeader(ctx)
		if err != nil {
			// Lost contact with etcd means lost leadership, fail-closed
			a.log.WarnContext(ctx, "Leadership check failed, assuming leadership is lost", "error", err)
			return
		}
		if !isLeader {
			a.log.Info("This member lost leadership")
			return
		}
	}
}

// observeLeader tracks the Sentinel-level leader for metrics and events
func (a *Agent) observeLeader(ctx context.Context) {
	leader, err := a.store.LeaderID(ctx)
	if err != nil {
		return
	}
	a.metrics.SetLeader(leader)
	if leader != a.lastLeader {
		if a.lastLeader != "" {
			a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventLeaderChanged, "leader changed from "+a.lastLeader+" to "+leader), "leader-change")
		} else if leader != "" {
			a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventLeaderChanged, "leader is now "+leader), "leader-change")
		}
	}
	a.lastLeader = leader
}

// quorumQuiet reads the quorum state, treating errors as lost quorum
func (a *Agent) quorumQuiet(ctx context.Context) bool {
	ok, err := a.store.QuorumOK(ctx)
	if err != nil {
		return false
	}
	return ok
}

// probeAndPublish probes every target and publishes the local verdicts
func (a *Agent) probeAndPublish(ctx context.Context) {
	for _, t := range []TargetID{TargetPrimary, TargetStandby} {
		spec := a.probeSpec(t)
		start := time.Now()
		res := a.probe(ctx, spec)
		latency := time.Since(start)

		a.metrics.RecordHealthCheck(a.memberID, string(t), res.OK, latency)

		a.streaksMu.Lock()
		st := a.streaks[t]
		if res.OK {
			st.failures = 0
			st.successes++
		} else {
			st.successes = 0
			st.failures++
		}
		view := CheckerView{
			CheckerID:            a.memberID,
			TargetID:             string(t),
			OK:                   res.OK,
			ConsecutiveFailures:  st.failures,
			ConsecutiveSuccesses: st.successes,
			LatencyMS:            res.TotalMS,
			Status:               res.Status,
			Error:                res.Error,
			CheckedAt:            res.CheckedAt,
		}
		a.streaksMu.Unlock()

		err := a.store.PublishView(ctx, view)
		if err != nil {
			a.log.WarnContext(ctx, "Failed to publish health view", "target", t, "error", err)
		}
	}
}

// probeSpec builds the probe configuration for a target
func (a *Agent) probeSpec(t TargetID) ProbeSpec {
	tc := &a.cfg.Targets.Primary
	if t == TargetStandby {
		tc = &a.cfg.Targets.Standby
	}
	checkDNS := tc.CheckDNSResolution == nil || *tc.CheckDNSResolution
	return ProbeSpec{
		Hostname:           tc.Hostname,
		ConnectIP:          tc.IP,
		Port:               tc.Port,
		TLS:                tc.TLS == nil || *tc.TLS,
		Path:               tc.HealthPath,
		Timeout:            time.Duration(a.cfg.Health.TimeoutSeconds) * time.Second,
		ExpectedStatus:     tc.ExpectedStatus,
		ExpectBodyRegex:    tc.ExpectBodyRegex,
		MaxLatency:         time.Duration(tc.MaxLatencyMS) * time.Millisecond,
		CheckDNSResolution: checkDNS,
	}
}

// leaderTick performs one leader iteration: intents, maintenance, override, drift, decision
func (a *Agent) leaderTick(ctx context.Context) {
	a.execLock.Lock()
	defer a.execLock.Unlock()

	quorum, err := a.store.QuorumOK(ctx)
	if err != nil || !quorum {
		a.handleQuorumLost(ctx)
		return
	}

	// 1. Process operator intents
	err = a.processIntents(ctx)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to process intents", "error", err)
	}

	// 2. Maintenance lifecycle
	maint, err := a.store.Maintenance(ctx)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to read maintenance state", "error", err)
		return
	}
	if maint != nil && maint.ExpiresAt != nil && maint.ExpiresAt.Before(a.now()) {
		a.log.Info("Maintenance window expired")
		a.setMaintenance(ctx, false, "ttl-expired", maint.Reason)
		maint = nil
		// After maintenance ends, automatic actions wait for the next tick with fresh checks
		a.postMaintenanceHold = true
	}
	a.metrics.SetMaintenance(maint != nil)

	// 2b. On a fresh cluster, adopt the active target from the actual DNS before any checks
	a.determineActiveTarget(ctx)

	// 3. Drift detection on schedule
	err = a.detectDrift(ctx)
	if err != nil {
		a.log.WarnContext(ctx, "Drift detection failed", "error", err)
	}

	// 4. Build the decision input
	views, err := a.store.Views(ctx)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to read health views", "error", err)
		return
	}
	autoFB, err := a.store.AutoFailback(ctx)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to read the failback policy", "error", err)
		autoFB = a.cfg.AutoFailbackEnabled()
	}

	input := DecisionInput{
		Now:                   a.now(),
		Freshness:             a.cfg.Freshness(),
		FailureThreshold:      a.cfg.Health.FailureThreshold,
		RecoveryThreshold:     a.cfg.Health.RecoveryThreshold,
		CheckerIDs:            a.checkerIDs(views),
		Views:                 views,
		RequireStandbyHealthy: a.cfg.RequireStandbyHealthyEnabled(),
		FailoverEnabled:       a.cfg.Failover.Enabled,
		AutoFailback:          autoFB,
		RecoveryStability:     a.cfg.RecoveryStability(),
		PrimaryStableSince:    a.fsm.PrimaryStableSince(),
	}

	// 5. Overlay states and the decision
	cur, _ := a.fsm.Current()
	a.metrics.SetState(cur)

	switch {
	case maint != nil:
		a.enterMaintenance(ctx, cur)

	case cur == StateMaintenance:
		// Maintenance was cleared, return to the remembered state
		a.leaveMaintenance(ctx)

	case a.postMaintenanceHold:
		a.postMaintenanceHold = false
		a.log.Info("Automatic actions are held for one tick after maintenance")

	default:
		override, err := a.store.Override(ctx)
		if err != nil {
			a.log.WarnContext(ctx, "Failed to read the override state", "error", err)
			return
		}
		if override != nil {
			a.applyOverride(ctx, override, views, input)
			return
		}
		if cur == StateManualOverride {
			a.clearOverrideState(ctx)
			cur, _ = a.fsm.Current()
		}
		a.applyDecision(ctx, cur, input, views)
	}
}

// checkerIDs returns the sorted checker identities found in the views
func (a *Agent) checkerIDs(views map[TargetID]map[string]CheckerView) []string {
	seen := make(map[string]struct{})
	for _, perChecker := range views {
		for id := range perChecker {
			seen[id] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// handleQuorumLost records the quorum loss, DNS stays untouched
func (a *Agent) handleQuorumLost(ctx context.Context) {
	cur, _ := a.fsm.Current()
	a.metrics.SetQuorum(false)
	if cur != StateNoQuorum {
		a.log.Error("Coordination quorum lost, DNS operations are forbidden")
		_, _ = a.fsm.Transition(StateNoQuorum, "etcd quorum lost", a.memberID, TransitionAuto, nil)
		a.notif.Emit(ctx, nil, a.notifyCtx(ctx, EventQuorumLost, "etcd quorum lost, DNS changes are forbidden until quorum is restored"), "")
	}
}

// determineActiveTarget adopts the active target from the actual records on a fresh cluster
func (a *Agent) determineActiveTarget(ctx context.Context) {
	rec := a.fsm.Record()
	if rec.ActiveTarget != "" {
		return
	}
	current, err := a.dns.Current(ctx)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to read DNS for the initial target adoption", "error", err)
		return
	}
	for _, r := range current {
		if r.Type != "A" {
			continue
		}
		switch r.Content {
		case a.cfg.Targets.Primary.IP:
			a.fsm.SetActiveTarget(string(TargetPrimary), false)
			a.log.Info("Adopted the primary as the active target from the actual DNS")
			return
		case a.cfg.Targets.Standby.IP:
			a.fsm.SetActiveTarget(string(TargetStandby), false)
			a.log.Info("Adopted the standby as the active target from the actual DNS")
			return
		}
	}
	a.log.Warn("The current DNS does not match either target, leaving the active target unknown")
}

// detectDrift runs the scheduled reconciliation against the active target
func (a *Agent) detectDrift(ctx context.Context) error {
	interval := time.Duration(a.cfg.Cloudflare.ReconcileIntervalSeconds) * time.Second
	if !a.lastReconcile.IsZero() && a.now().Sub(a.lastReconcile) < interval {
		return nil
	}
	a.lastReconcile = a.now()

	rec := a.fsm.Record()
	drift, detail, err := a.dns.DetectDrift(ctx, TargetID(rec.ActiveTarget))
	if err != nil {
		return err
	}

	pending, _ := a.fsm.Drift()
	if drift && !pending {
		a.fsm.SetDrift(true, detail)
		a.log.Warn("External DNS drift detected", "detail", detail)
		if a.cfg.Cloudflare.OnDrift == "adopt" {
			// Adopting makes the external state the new desired state
			actual, err := a.dns.Current(ctx)
			if err == nil {
				_ = a.store.SaveDNSLast(ctx, DNSLastRecord{
					Target:     rec.ActiveTarget,
					Records:    actual,
					VerifiedAt: a.now(),
					By:         a.memberID,
				})
			}
			a.fsm.SetDrift(false, "")
			a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventExternalDrift, "external DNS change adopted: "+detail), "drift")
		} else {
			a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventExternalDrift, "external DNS change detected, automatic actions are held: "+detail), "")
		}
	}
	return nil
}

// enterMaintenance transitions into the maintenance overlay state
func (a *Agent) enterMaintenance(ctx context.Context, cur State) {
	if cur == StateMaintenance {
		return
	}
	_, err := a.fsm.Transition(StateMaintenance, "maintenance mode enabled", a.memberID, TransitionControl, nil)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to enter maintenance state", "error", err)
	}
}

// leaveMaintenance returns to the remembered previous state without any DNS action
func (a *Agent) leaveMaintenance(ctx context.Context) {
	target := a.fsm.Previous()
	if target == "" || target == StateMaintenance {
		target = StatePrimaryActive
	}
	_, err := a.fsm.Transition(target, "maintenance ended, re-verified server health", a.memberID, TransitionControl, nil)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to leave maintenance state", "error", err)
	}
}

// applyOverride keeps DNS pinned to the override target
func (a *Agent) applyOverride(ctx context.Context, o *OverrideState, views map[TargetID]map[string]CheckerView, input DecisionInput) {
	cur, _ := a.fsm.Current()
	if cur != StateManualOverride {
		_, _ = a.fsm.Transition(StateManualOverride, "manual override active on "+o.Target, o.Initiator, TransitionControl, nil)
	}

	rec := a.fsm.Record()
	if rec.ActiveTarget == o.Target {
		return
	}
	// Safety check: the override target must be ready unless the operator forced it
	if !o.Force && !input.TargetReady(TargetID(o.Target)) {
		a.log.Warn("Override target is not ready, refusing to switch", "target", o.Target)
		a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventManualOverrideSet, "override target "+o.Target+" is not ready, switch refused"), "override")
		return
	}
	_, err := a.executeSwitch(ctx, TargetID(o.Target), o.Initiator, TransitionControl, EventManualOverrideSet)
	if err != nil {
		a.log.Error("Manual override switch failed", "target", o.Target, "error", err)
	}
}

// clearOverrideState returns from MANUAL_OVERRIDE to the state matching the current DNS
func (a *Agent) clearOverrideState(ctx context.Context) {
	rec := a.fsm.Record()
	target := StatePrimaryActive
	if rec.ActiveTarget == string(TargetStandby) {
		target = StateStandbyActive
	}
	_, err := a.fsm.Transition(target, "manual override cleared, returning to automatic mode", a.memberID, TransitionControl, nil)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to clear the override state", "error", err)
	}
}

// applyDecision acts on the evaluated decision for the current state
func (a *Agent) applyDecision(ctx context.Context, cur State, input DecisionInput, views map[TargetID]map[string]CheckerView) {
	d := input.Evaluate()

	// Drift holds every automatic DNS action
	if pending, _ := a.fsm.Drift(); pending {
		if d.Failover || d.Failback {
			a.log.Warn("Automatic switch held because of unresolved DNS drift")
		}
		d.Failover = false
		d.Failback = false
	}

	switch {
	case d.Failover && cur != StateFailoverPending:
		_, _ = a.fsm.Transition(StateFailoverPending, d.FailoverReason, a.memberID, TransitionAuto, decisionEvidence(input, views))
		a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventFailoverStarted, d.FailoverReason), "failover")
		_, err := a.executeSwitch(ctx, TargetStandby, a.memberID, TransitionAuto, EventFailoverCompleted)
		if err != nil {
			a.log.Error("Automatic failover failed", "error", err)
		}

	case d.Failback:
		_, _ = a.fsm.Transition(StateFailoverPending, d.FailbackReason, a.memberID, TransitionAuto, decisionEvidence(input, views))
		a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventFailoverStarted, "failback: "+d.FailbackReason), "failback")
		_, err := a.executeSwitch(ctx, TargetPrimary, a.memberID, TransitionAuto, EventFailbackCompleted)
		if err != nil {
			a.log.Error("Automatic failback failed", "error", err)
		}

	case d.NoHealthyTarget:
		if cur != StateNoHealthyTarget {
			_, _ = a.fsm.Transition(StateNoHealthyTarget, d.NoHealthyReason, a.memberID, TransitionAuto, decisionEvidence(input, views))
			a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventBothUnhealthy, d.NoHealthyReason), "")
		}

	case d.Disagreement:
		a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventDisagreement, d.DisagreementReason), "disagreement")
		if cur == StatePrimaryActive {
			_, _ = a.fsm.Transition(StatePrimaryDegraded, d.DisagreementReason, a.memberID, TransitionAuto, decisionEvidence(input, views))
		}

	case d.PrimaryDegraded:
		a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventPrimaryDegraded, d.DegradedReason), "degraded")
		if cur == StatePrimaryActive {
			_, _ = a.fsm.Transition(StatePrimaryDegraded, d.DegradedReason, a.memberID, TransitionAuto, decisionEvidence(input, views))
		}

	default:
		a.applyHealthyTransitions(ctx, cur, input)
	}

	// Notify once per cooldown while the standby serves and the primary is ready for a manual failback
	if cur == StateStandbyActive || cur == StateRecoveryPending {
		if input.TargetReady(TargetPrimary) && !input.AutoFailback && a.now().Sub(a.lastFailbackNotice) > time.Duration(a.cfg.Notifications.CooldownSeconds)*time.Second {
			a.lastFailbackNotice = a.now()
			a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventRecoveryPeriodStarted, "primary is healthy again, automatic failback is disabled, manual failback is available"), "failback-notice")
		}
	}
}

// applyHealthyTransitions handles recovery tracking and the return to the primary state
func (a *Agent) applyHealthyTransitions(ctx context.Context, cur State, input DecisionInput) {
	primaryReady := input.TargetReady(TargetPrimary)

	switch cur {
	case StatePrimaryActive:
		// Healthy and staying healthy
	case StatePrimaryDegraded:
		if primaryReady {
			_, _ = a.fsm.Transition(StatePrimaryActive, "primary recovered before threshold", a.memberID, TransitionAuto, nil)
			a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventPrimaryRecovered, "primary recovered, threshold never reached"), "")
		}
	case StateStandbyActive:
		if primaryReady {
			a.trackRecovery(ctx, input)
		} else {
			a.fsm.SetPrimaryStableSince(time.Time{})
		}
	case StateRecoveryPending:
		if !primaryReady {
			// The primary failed again during the stability window
			a.fsm.SetPrimaryStableSince(time.Time{})
			_, _ = a.fsm.Transition(StateStandbyActive, "primary failed again during the recovery window", a.memberID, TransitionAuto, nil)
			return
		}
		a.trackRecovery(ctx, input)
	case StateNoHealthyTarget:
		// One of the targets recovered, let the decision re-run on the next tick
		rec := a.fsm.Record()
		next := StatePrimaryActive
		if rec.ActiveTarget == string(TargetStandby) {
			next = StateStandbyActive
		}
		_, _ = a.fsm.Transition(next, "a target recovered from the no-healthy-target state", a.memberID, TransitionControl, nil)
	case StateNoQuorum:
		// Quorum is back, verify the actual DNS before resuming
		a.resumeAfterQuorum(ctx)
	}
}

// trackRecovery starts or extends the recovery stability window
func (a *Agent) trackRecovery(ctx context.Context, input DecisionInput) {
	stable := input.PrimaryStableSince
	if stable.IsZero() {
		a.fsm.SetPrimaryStableSince(input.Now)
		cur, _ := a.fsm.Current()
		if cur == StateStandbyActive {
			_, _ = a.fsm.Transition(StateRecoveryPending, "primary recovered, stability window started", a.memberID, TransitionAuto, nil)
			a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventPrimaryRecovered, "primary recovered, stability window started"), "")
		}
	}
}

// resumeAfterQuorum re-checks the actual DNS after quorum restoration
func (a *Agent) resumeAfterQuorum(ctx context.Context) {
	rec := a.fsm.Record()
	drift, detail, err := a.dns.DetectDrift(ctx, TargetID(rec.ActiveTarget))
	if err != nil {
		a.log.WarnContext(ctx, "Post-quorum DNS verification failed, holding", "error", err)
		return
	}
	if drift {
		a.fsm.SetDrift(true, detail)
		a.log.Warn("DNS drifted during the quorum loss", "detail", detail)
	}
	target := StatePrimaryActive
	if rec.ActiveTarget == string(TargetStandby) {
		target = StateStandbyActive
	}
	_, _ = a.fsm.Transition(target, "quorum restored, DNS state re-verified", a.memberID, TransitionControl, nil)
}

// executeSwitch performs the guarded DNS switch to the target
// Guards run in order: quorum, leadership, the cluster lock, then the verified update
func (a *Agent) executeSwitch(ctx context.Context, t TargetID, initiator string, kind TransitionKind, successEvent string) (DNSLastRecord, error) {
	quorum, err := a.store.QuorumOK(ctx)
	if err != nil || !quorum {
		return DNSLastRecord{}, fmt.Errorf("refusing to switch: no quorum")
	}

	// Re-verify leadership immediately before the operation, a stale leader must not send requests
	isLeader, err := a.store.IsLeader(ctx)
	if err != nil {
		return DNSLastRecord{}, fmt.Errorf("refusing to switch: leadership check failed: %w", err)
	}
	if !isLeader {
		a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventNonLeaderDNSAttempt, fmt.Sprintf("member %s tried a DNS switch without leadership", a.memberID)), "")
		return DNSLastRecord{}, fmt.Errorf("refusing to switch: this member is not the leader")
	}

	var result DNSLastRecord
	lockTimeout := time.Duration(a.cfg.DNSOperation.LockTimeoutSeconds) * time.Second
	err = a.store.WithDNSLock(ctx, lockTimeout, func(opCtx context.Context) error {
		// The leadership re-check repeats inside the lock, covering the take-over window
		innerLeader, lerr := a.store.IsLeader(opCtx)
		if lerr != nil || !innerLeader {
			return fmt.Errorf("refusing to switch inside the lock: leadership was lost: %w", lerr)
		}
		opTimeout := time.Duration(a.cfg.DNSOperation.TimeoutSeconds) * time.Second
		opCtx, cancel := context.WithTimeout(opCtx, opTimeout)
		defer cancel()
		var serr error
		result, serr = a.dns.Switch(opCtx, t, initiator)
		return serr
	})
	if err != nil {
		a.metrics.RecordDNSUpdate(err)
		a.handleSwitchFailure(ctx, t, initiator, err)
		return DNSLastRecord{}, err
	}

	// Success: persist the verified DNS state and transition
	// The transition runs before the switch stamp, so the cooldown of its own success cannot suppress it
	err = a.store.SaveDNSLast(ctx, result)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to persist the DNS record", "error", err)
	}
	a.metrics.SetLastDNSUpdate(result.VerifiedAt)

	cur, _ := a.fsm.Current()
	next := StateStandbyActive
	if t == TargetPrimary {
		next = StatePrimaryActive
	}
	if cur != next {
		_, terr := a.fsm.Transition(next, "DNS switched to "+string(t)+" and verified", initiator, kind, map[string]any{
			"records": len(result.Records),
		})
		if terr != nil {
			a.log.WarnContext(ctx, "State transition after switch failed", "error", terr)
		}
	}
	a.fsm.SetActiveTarget(string(t), true)
	a.fsm.SetPrimaryStableSince(time.Time{})

	event := successEvent
	if event == "" {
		event = EventFailoverCompleted
	}
	a.notif.Emit(ctx, a.store, a.notifyCtxWithDNS(ctx, event, "DNS switched to "+string(t), result), "")
	return result, nil
}

// handleSwitchFailure maps a failed switch to the state machine and notifications
func (a *Agent) handleSwitchFailure(ctx context.Context, t TargetID, initiator string, opErr error) {
	var se *SwitchError
	classified := errors.As(opErr, &se)

	cur, _ := a.fsm.Current()
	detail := opErr.Error()
	if classified {
		detail = se.Detail
	}

	switch {
	case classified && se.Partial:
		// A partial switch is critical: A and AAAA disagree, IPv6 users may still hit the dead server
		a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventAAAAMismatch, "partial DNS switch to "+string(t)+": "+detail), "")
		_, _ = a.fsm.Transition(StateDNSUpdateError, "partial switch: "+detail, initiator, TransitionAuto, nil)
	case classified && se.Unknown:
		a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventFailoverFailed, "switch result unknown, reconciled before giving up: "+detail), "switch-"+string(t))
		_, _ = a.fsm.Transition(StateDNSUpdateError, "switch result unknown: "+detail, initiator, TransitionAuto, nil)
	default:
		a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventFailoverFailed, "DNS switch to "+string(t)+" failed: "+detail), "switch-"+string(t))
		if cur == StateFailoverPending {
			_, _ = a.fsm.Transition(StateDNSUpdateError, "switch failed: "+detail, initiator, TransitionAuto, nil)
		}
	}
}

// processIntents drains and executes operator intents
func (a *Agent) processIntents(ctx context.Context) error {
	intents, err := a.store.ConsumeIntents(ctx)
	if err != nil {
		return err
	}
	for _, i := range intents {
		a.log.Info("Processing intent", "type", i.Type, "initiator", i.Initiator, "reason", i.Reason)
		err = a.executeIntent(ctx, i)
		if err != nil {
			a.log.Error("Intent failed", "type", i.Type, "error", err)
			a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventFailoverFailed, "management operation "+string(i.Type)+" failed: "+err.Error()), "intent-"+i.ID)
		}
	}
	return nil
}

// executeIntent applies one management intent with all safety checks
func (a *Agent) executeIntent(ctx context.Context, i Intent) error {
	switch i.Type {
	case IntentMaintenanceEnable:
		a.setMaintenance(ctx, true, i.Initiator, i.Reason, i.IntentTTLSeconds())
		return nil

	case IntentMaintenanceDisable:
		a.setMaintenance(ctx, false, i.Initiator, i.Reason)
		a.postMaintenanceHold = true
		return nil

	case IntentAutoFailbackEnable:
		err := a.store.SetAutoFailback(ctx, true, i.Initiator)
		if err == nil {
			a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventAutoFailbackChanged, "automatic failback enabled by "+i.Initiator), "")
		}
		return err

	case IntentAutoFailbackDisable:
		err := a.store.SetAutoFailback(ctx, false, i.Initiator)
		if err == nil {
			a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventAutoFailbackChanged, "automatic failback disabled by "+i.Initiator), "")
		}
		return err

	case IntentOverrideSet:
		target := i.IntentTarget()
		if target != string(TargetPrimary) && target != string(TargetStandby) {
			return fmt.Errorf("override target must be %s or %s", TargetPrimary, TargetStandby)
		}
		force := i.IntentForce()
		views, err := a.store.Views(ctx)
		if err != nil {
			return err
		}
		input := a.decisionInput(views)
		if !force && !input.TargetReady(TargetID(target)) {
			return fmt.Errorf("override target %s is not ready, pass force to override the safety check", target)
		}
		err = a.store.SetOverride(ctx, &OverrideState{
			Target:    target,
			Initiator: i.Initiator,
			Reason:    i.Reason,
			Since:     a.now(),
			Force:     force,
		})
		if err != nil {
			return err
		}
		a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventManualOverrideSet, "manual override set to "+target+" by "+i.Initiator), "")
		return nil

	case IntentOverrideClear:
		err := a.store.SetOverride(ctx, nil)
		if err == nil {
			a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, EventManualOverrideCleared, "manual override cleared by "+i.Initiator), "")
		}
		return err

	case IntentFailover, IntentFailback:
		t := TargetStandby
		if i.Type == IntentFailback {
			t = TargetPrimary
		}
		force := i.IntentForce()
		views, err := a.store.Views(ctx)
		if err != nil {
			return err
		}
		input := a.decisionInput(views)
		if !force && !input.TargetReady(t) {
			return fmt.Errorf("target %s is not ready, pass force to switch anyway", t)
		}
		// Manual switches enter the machine with their own kind
		kind := TransitionManual
		_, err = a.fsm.Transition(StateFailoverPending, "manual switch to "+string(t)+" by "+i.Initiator, i.Initiator, kind, nil)
		if err != nil {
			return fmt.Errorf("state machine rejected the manual switch: %w", err)
		}
		event := EventManualFailover
		if i.Type == IntentFailback {
			event = EventManualFailback
		}
		_, err = a.executeSwitch(ctx, t, i.Initiator, kind, event)
		return err

	case IntentReconcile:
		rec := a.fsm.Record()
		if rec.ActiveTarget == "" {
			return fmt.Errorf("no active target recorded, nothing to reconcile to")
		}
		drift, detail, err := a.dns.DetectDrift(ctx, TargetID(rec.ActiveTarget))
		if err != nil {
			return err
		}
		if !drift {
			a.fsm.SetDrift(false, "")
			return nil
		}
		_, err = a.executeSwitch(ctx, TargetID(rec.ActiveTarget), i.Initiator, TransitionControl, EventFailoverCompleted)
		if err == nil {
			a.fsm.SetDrift(false, "")
		} else {
			return fmt.Errorf("reconcile switch failed after drift %q: %w", detail, err)
		}
		return err
	}
	return fmt.Errorf("unknown intent type %q", i.Type)
}

// setMaintenance stores or clears the maintenance window and emits the event
func (a *Agent) setMaintenance(ctx context.Context, enable bool, initiator, reason string, ttlSeconds ...int) {
	var m *MaintenanceState
	if enable {
		m = &MaintenanceState{
			Enabled:   true,
			Reason:    reason,
			Initiator: initiator,
			Since:     a.now(),
		}
		if len(ttlSeconds) > 0 && ttlSeconds[0] > 0 {
			exp := a.now().Add(time.Duration(ttlSeconds[0]) * time.Second)
			m.ExpiresAt = &exp
		}
	}
	err := a.store.SetMaintenance(ctx, m)
	if err != nil {
		a.log.Error("Failed to persist maintenance state", "error", err)
		return
	}
	event := EventMaintenanceDisabled
	if enable {
		event = EventMaintenanceEnabled
		detail := "maintenance mode enabled by " + initiator
		if reason != "" {
			detail += ": " + reason
		}
		a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, event, detail), "")
		return
	}
	a.notif.Emit(ctx, a.store, a.notifyCtx(ctx, event, "maintenance mode disabled by "+initiator), "")
}

// decisionInput builds the decision input from the current store contents
func (a *Agent) decisionInput(views map[TargetID]map[string]CheckerView) DecisionInput {
	autoFB := a.cfg.AutoFailbackEnabled()
	if v, err := a.store.AutoFailback(context.Background()); err == nil {
		autoFB = v
	}
	return DecisionInput{
		Now:                   a.now(),
		Freshness:             a.cfg.Freshness(),
		FailureThreshold:      a.cfg.Health.FailureThreshold,
		RecoveryThreshold:     a.cfg.Health.RecoveryThreshold,
		CheckerIDs:            a.checkerIDs(views),
		Views:                 views,
		RequireStandbyHealthy: a.cfg.RequireStandbyHealthyEnabled(),
		FailoverEnabled:       a.cfg.Failover.Enabled,
		AutoFailback:          autoFB,
		RecoveryStability:     a.cfg.RecoveryStability(),
		PrimaryStableSince:    a.fsm.PrimaryStableSince(),
	}
}

// decisionEvidence builds a safe evidence snapshot for the journal
func decisionEvidence(input DecisionInput, views map[TargetID]map[string]CheckerView) map[string]any {
	ev := map[string]any{}
	for _, t := range []TargetID{TargetPrimary, TargetStandby} {
		for id, v := range views[t] {
			key := string(t) + "/" + id
			ev[key] = map[string]any{
				"ok": v.OK, "fails": v.ConsecutiveFailures, "successes": v.ConsecutiveSuccesses, "status": v.Status,
			}
		}
	}
	return ev
}

// notifyCtx builds the notification context
func (a *Agent) notifyCtx(ctx context.Context, event, reason string) NotificationContext {
	rec := a.fsm.Record()
	primary, standby := a.describeTargets(rec)
	return NotificationContext{
		Time:         a.now(),
		Event:        event,
		State:        string(rec.State),
		PrimaryState: primary,
		StandbyState: standby,
		CurrentDNS:   describeDNSCached(rec),
		Leader:       a.lastLeader,
		Member:       a.memberID,
		Reason:       reason,
	}
}

// notifyCtxWithDNS includes the fresh DNS record in the notification
func (a *Agent) notifyCtxWithDNS(ctx context.Context, event, reason string, dnsRec DNSLastRecord) NotificationContext {
	nctx := a.notifyCtx(ctx, event, reason)
	nctx.CurrentDNS = describeDNS(&dnsRec, nctx.CurrentDNS)
	nctx.Result = "verified through the provider API"
	return nctx
}

func (a *Agent) describeTargets(rec StateRecord) (string, string) {
	primary := "unknown"
	standby := "unknown"
	switch rec.State {
	case StatePrimaryActive, StatePrimaryDegraded:
		primary = string(rec.State)
		standby = "standby"
	case StateStandbyActive, StateRecoveryPending:
		standby = string(rec.State)
		primary = "recovering"
	case StateNoHealthyTarget:
		primary = "down"
		standby = "down"
	}
	return primary, standby
}

// describeDNSCached renders the DNS from the state record
func describeDNSCached(rec StateRecord) string {
	if rec.ActiveTarget == "" {
		return "unknown"
	}
	return "points to " + rec.ActiveTarget
}

// now returns the agent clock
func (a *Agent) now() time.Time {
	return time.Now().UTC()
}
