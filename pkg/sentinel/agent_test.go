package sentinel

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/ddup/pkg/dns"
)

// agentHarness wires an agent over a memory store with injectable probes and DNS
type agentHarness struct {
	store    *MemoryStore
	fsm      *Machine
	cfg      *Config
	agent    *Agent
	dnsProv  *fakeProvider
	probeRes map[TargetID]ProbeResult
}

// newAgentHarness builds the harness as the leader ru3
func newAgentHarness(t *testing.T) *agentHarness {
	t.Helper()
	cfg := sentinelTestConfig(t)

	store := NewMemoryStore("ru3", 15*time.Second)
	err := store.Campaign(context.Background())
	require.NoError(t, err)

	fsm, err := NewMachine(StatePrimaryActive, cfg.PostSwitchCooldown(),
		func(rec StateRecord) error {
			return store.SaveState(context.Background(), rec)
		},
		func(tr Transition) error {
			return store.AppendHistory(context.Background(), tr)
		})
	require.NoError(t, err)

	provider := newFakeProvider("203.0.113.10")
	mgr := newTestDNSManager(t, cfg, provider, &fakeResolver{answers: map[string][]string{"A": {"203.0.113.11"}, "AAAA": {"2001:db8::11"}}})

	notif := &Notifier{cooldown: time.Second, lastSent: map[string]time.Time{}}

	agent := NewAgent(cfg, store, fsm, mgr, notif, NewMetrics(), discardLogger())
	h := &agentHarness{
		store:    store,
		fsm:      fsm,
		cfg:      cfg,
		agent:    agent,
		dnsProv:  provider,
		probeRes: make(map[TargetID]ProbeResult),
	}
	agent.SetProbe(func(ctx context.Context, spec ProbeSpec) ProbeResult {
		// The spec identifies the target through the connect address
		if spec.ConnectIP == cfg.Targets.Primary.IP {
			return h.probeRes[TargetPrimary]
		}
		return h.probeRes[TargetStandby]
	})
	return h
}

// healthyResult is a passing probe result
func healthyResult(now time.Time) ProbeResult {
	return ProbeResult{OK: true, Status: 200, StatusExpected: true, TLSVerified: true, CheckedAt: now, TotalMS: 42}
}

// failingResult is a failing probe result
func failingResult(now time.Time, errText string) ProbeResult {
	return ProbeResult{OK: false, Status: 503, CheckedAt: now, Error: errText, TotalMS: 42}
}

// publishForeignView simulates the second checker node, ru4
func publishForeignView(t *testing.T, store *MemoryStore, target TargetID, ok bool, failures, successes int, age time.Duration) {
	t.Helper()
	now := time.Now().UTC()
	err := store.PublishView(context.Background(), CheckerView{
		CheckerID:            "ru4",
		TargetID:             string(target),
		OK:                   ok,
		ConsecutiveFailures:  failures,
		ConsecutiveSuccesses: successes,
		CheckedAt:            now.Add(-age),
	})
	require.NoError(t, err)
}

// probeNow runs one agent probe cycle
func (h *agentHarness) probeNow(t *testing.T) {
	t.Helper()
	now := time.Now().UTC()
	primary := h.probeRes[TargetPrimary]
	primary.CheckedAt = now
	h.probeRes[TargetPrimary] = primary
	standby := h.probeRes[TargetStandby]
	standby.CheckedAt = now
	h.probeRes[TargetStandby] = standby
	h.agent.probeAndPublish(context.Background())
}

// tickLeader runs one full leader iteration
func (h *agentHarness) tickLeader(t *testing.T) {
	t.Helper()
	h.agent.leaderTick(context.Background())
}

// TestFullFailoverScenario runs the 10-step happy path of specification 17.2
func TestFullFailoverScenario(t *testing.T) {
	h := newAgentHarness(t)
	ctx := context.Background()

	// Steps 1-3: both healthy, DNS points to the primary
	now := time.Now().UTC()
	h.probeRes[TargetPrimary] = healthyResult(now)
	h.probeRes[TargetStandby] = healthyResult(now)
	publishForeignView(t, h.store, TargetPrimary, true, 0, 1, 0)
	publishForeignView(t, h.store, TargetStandby, true, 0, 1, 0)
	h.probeNow(t)
	h.tickLeader(t)

	cur, _ := h.fsm.Current()
	assert.Equal(t, StatePrimaryActive, cur)
	assert.Equal(t, "203.0.113.10", h.dnsProv.records["A"], "DNS must stay on the primary")

	// Steps 4-5: RU1 goes down, both checkers confirm at the threshold
	for i := 1; i <= 3; i++ {
		now = time.Now().UTC()
		h.probeRes[TargetPrimary] = failingResult(now, "connection refused")
		h.probeNow(t)
		publishForeignView(t, h.store, TargetPrimary, false, i, 0, 0)
	}
	// Step 6: RU2 passes readiness
	publishForeignView(t, h.store, TargetStandby, true, 0, 2, 0)
	// Step 7: the cluster decides
	h.tickLeader(t)

	// Step 8-9: DNS switched and verified
	assert.Equal(t, "203.0.113.11", h.dnsProv.records["A"])
	dnsLast, err := h.store.DNSLast(ctx)
	require.NoError(t, err)
	require.NotNil(t, dnsLast)
	assert.Equal(t, "standby", dnsLast.Target)
	assert.False(t, dnsLast.VerifiedAt.IsZero())

	// Step 10: the system recorded the event
	events, err := h.store.Events(ctx, 50)
	require.NoError(t, err)
	types := map[string]int{}
	for _, e := range events {
		types[e.Type]++
	}
	assert.GreaterOrEqual(t, types[EventFailoverStarted], 1)
	assert.GreaterOrEqual(t, types[EventFailoverCompleted], 1)

	cur, _ = h.fsm.Current()
	assert.Equal(t, StateStandbyActive, cur)

	// The transition journal carries the switch
	history, err := h.store.History(ctx, 50)
	require.NoError(t, err)
	last := history[len(history)-1]
	assert.Equal(t, StateStandbyActive, last.To)
}

// TestSingleFailureDoesNotSwitch covers negative scenario 1
func TestSingleFailureDoesNotSwitch(t *testing.T) {
	h := newAgentHarness(t)

	now := time.Now().UTC()
	h.probeRes[TargetPrimary] = failingResult(now, "timeout")
	h.probeRes[TargetStandby] = healthyResult(now)
	publishForeignView(t, h.store, TargetPrimary, false, 1, 0, 0)
	publishForeignView(t, h.store, TargetStandby, true, 0, 1, 0)
	h.probeNow(t)
	h.tickLeader(t)

	cur, _ := h.fsm.Current()
	assert.Equal(t, StatePrimaryDegraded, cur)
	assert.Equal(t, "203.0.113.10", h.dnsProv.records["A"], "one failure must never switch DNS")
}

// TestStandbyUnhealthyNoFailover covers negative scenario 6
func TestStandbyUnhealthyNoFailover(t *testing.T) {
	h := newAgentHarness(t)

	for i := 1; i <= 3; i++ {
		now := time.Now().UTC()
		h.probeRes[TargetPrimary] = failingResult(now, "down")
		h.probeRes[TargetStandby] = failingResult(now, "down")
		h.probeNow(t)
		publishForeignView(t, h.store, TargetPrimary, false, i, 0, 0)
		publishForeignView(t, h.store, TargetStandby, false, i, 0, 0)
	}
	h.tickLeader(t)

	cur, _ := h.fsm.Current()
	assert.Equal(t, StateNoHealthyTarget, cur)
	assert.Equal(t, "203.0.113.10", h.dnsProv.records["A"], "DNS must not point at a broken server")
}

// TestQuorumLossBlocksOperations covers negative scenarios 8, 9 and the fail-closed requirement
func TestQuorumLossBlocksOperations(t *testing.T) {
	h := newAgentHarness(t)
	ctx := context.Background()

	now := time.Now().UTC()
	h.probeRes[TargetPrimary] = failingResult(now, "down")
	h.probeRes[TargetStandby] = healthyResult(now)
	publishForeignView(t, h.store, TargetStandby, true, 0, 1, 0)
	for i := 1; i <= 3; i++ {
		h.probeNow(t)
		publishForeignView(t, h.store, TargetPrimary, false, i, 0, 0)
	}

	// Lose the etcd majority, the stored views remain but writes fail
	h.store.SetQuorum(false)
	h.tickLeader(t)

	// DNS is untouched, the state is NO_QUORUM
	assert.Equal(t, "203.0.113.10", h.dnsProv.records["A"])
	cur, _ := h.fsm.Current()
	assert.Equal(t, StateNoQuorum, cur)

	// A manual switch intent is rejected without quorum
	err := h.agent.executeIntent(ctx, Intent{Type: IntentFailover, Initiator: "operator"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "quorum")
}

// TestStaleLeaderCannotSwitch covers negative scenario 23 and scenario J
func TestStaleLeaderCannotSwitch(t *testing.T) {
	h := newAgentHarness(t)
	ctx := context.Background()

	now := time.Now().UTC()
	h.probeRes[TargetPrimary] = failingResult(now, "down")
	h.probeRes[TargetStandby] = healthyResult(now)
	publishForeignView(t, h.store, TargetPrimary, false, 3, 0, 0)
	publishForeignView(t, h.store, TargetStandby, true, 0, 1, 0)
	h.probeNow(t)

	// The member loses leadership right before executing the switch
	h.store.SetLeader("ru4")

	_, err := h.agent.executeSwitch(ctx, TargetStandby, "ru3", TransitionAuto, EventFailoverCompleted)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not the leader")
	assert.Equal(t, "203.0.113.10", h.dnsProv.records["A"], "a stale leader must not touch DNS")

	// The blocked attempt is recorded as a critical event
	events, err := h.store.Events(ctx, 50)
	require.NoError(t, err)
	found := false
	for _, e := range events {
		if e.Type == EventNonLeaderDNSAttempt {
			found = true
		}
	}
	assert.True(t, found, "the non-leader attempt must be journaled")
}

// TestManualFailoverRequiresReadyTargetUnlessForced checks the manual switch safety
func TestManualFailoverRequiresReadyTargetUnlessForced(t *testing.T) {
	h := newAgentHarness(t)
	ctx := context.Background()

	// The standby is not ready
	now := time.Now().UTC()
	h.probeRes[TargetPrimary] = healthyResult(now)
	h.probeRes[TargetStandby] = failingResult(now, "down")
	publishForeignView(t, h.store, TargetPrimary, true, 0, 1, 0)
	publishForeignView(t, h.store, TargetStandby, false, 2, 0, 0)
	h.probeNow(t)

	err := h.agent.executeIntent(ctx, Intent{Type: IntentFailover, Initiator: "operator"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not ready")
	assert.Equal(t, "203.0.113.10", h.dnsProv.records["A"])

	// Forcing the switch executes it and lands in MANUAL-independent manual flow
	err = h.agent.executeIntent(ctx, Intent{Type: IntentFailover, Initiator: "operator", Payload: map[string]any{"force": true}})
	require.NoError(t, err)
	assert.Equal(t, "203.0.113.11", h.dnsProv.records["A"])
	cur, _ := h.fsm.Current()
	assert.Equal(t, StateStandbyActive, cur)
}

// TestMaintenanceBlocksFailover covers negative scenario 18
func TestMaintenanceBlocksFailover(t *testing.T) {
	h := newAgentHarness(t)
	ctx := context.Background()

	now := time.Now().UTC()
	h.probeRes[TargetPrimary] = healthyResult(now)
	h.probeRes[TargetStandby] = healthyResult(now)
	publishForeignView(t, h.store, TargetPrimary, true, 0, 1, 0)
	publishForeignView(t, h.store, TargetStandby, true, 0, 1, 0)
	h.probeNow(t)
	h.tickLeader(t)

	// Enable maintenance
	err := h.agent.executeIntent(ctx, Intent{Type: IntentMaintenanceEnable, Initiator: "operator", Reason: "upgrade", Payload: map[string]any{"ttl_seconds": 600}})
	require.NoError(t, err)
	h.tickLeader(t)
	cur, _ := h.fsm.Current()
	assert.Equal(t, StateMaintenance, cur)

	// The primary dies during the window, no automatic switch may happen
	for i := 1; i <= 3; i++ {
		now = time.Now().UTC()
		h.probeRes[TargetPrimary] = failingResult(now, "down")
		h.probeNow(t)
		publishForeignView(t, h.store, TargetPrimary, false, i, 0, 0)
	}
	publishForeignView(t, h.store, TargetStandby, true, 0, 2, 0)
	h.tickLeader(t)
	h.tickLeader(t)

	cur, _ = h.fsm.Current()
	assert.Equal(t, StateMaintenance, cur)
	assert.Equal(t, "203.0.113.10", h.dnsProv.records["A"], "maintenance must block automatic failover")

	// Disable maintenance: the system returns to the previous state, then failover can proceed
	err = h.agent.executeIntent(ctx, Intent{Type: IntentMaintenanceDisable, Initiator: "operator"})
	require.NoError(t, err)
	h.tickLeader(t) // leaves maintenance
	h.tickLeader(t) // holds actions for one tick
	h.tickLeader(t) // acts on the decision

	cur, _ = h.fsm.Current()
	assert.Equal(t, StateStandbyActive, cur)
	assert.Equal(t, "203.0.113.11", h.dnsProv.records["A"])
}

// TestFailbackRequiresStabilityAndPolicy covers negative scenarios 19 and 20
func TestFailbackRequiresStabilityAndPolicy(t *testing.T) {
	h := newAgentHarness(t)
	ctx := context.Background()

	// Fail over first, the threshold needs three consecutive rounds from both checkers
	publishForeignView(t, h.store, TargetStandby, true, 0, 1, 0)
	for i := 1; i <= 3; i++ {
		now := time.Now().UTC()
		h.probeRes[TargetPrimary] = failingResult(now, "down")
		h.probeRes[TargetStandby] = healthyResult(now)
		h.probeNow(t)
		publishForeignView(t, h.store, TargetPrimary, false, i, 0, 0)
	}
	h.tickLeader(t)
	require.Equal(t, "203.0.113.11", h.dnsProv.records["A"])

	// The primary recovers, but the automatic failback is disabled by default
	for i := 1; i <= 5; i++ {
		now := time.Now().UTC()
		h.probeRes[TargetPrimary] = healthyResult(now)
		h.probeNow(t)
		publishForeignView(t, h.store, TargetPrimary, true, 0, i, 0)
	}
	h.tickLeader(t)

	cur, _ := h.fsm.Current()
	assert.Equal(t, StateRecoveryPending, cur)
	assert.Equal(t, "203.0.113.11", h.dnsProv.records["A"], "no automatic failback while disabled")

	// Stability window not elapsed, enabling auto failback still holds the switch
	err := h.agent.executeIntent(ctx, Intent{Type: IntentAutoFailbackEnable, Initiator: "operator"})
	require.NoError(t, err)
	h.tickLeader(t)
	assert.Equal(t, "203.0.113.11", h.dnsProv.records["A"])

	// The manual failback executes immediately after the target check
	err = h.agent.executeIntent(ctx, Intent{Type: IntentFailback, Initiator: "operator"})
	require.NoError(t, err)
	assert.Equal(t, "203.0.113.10", h.dnsProv.records["A"])
	cur, _ = h.fsm.Current()
	assert.Equal(t, StatePrimaryActive, cur)
}

// TestExternalDriftDetectedAndReconciled covers negative scenario 22 and the drift policy
func TestExternalDriftDetectedAndReconciled(t *testing.T) {
	h := newAgentHarness(t)
	ctx := context.Background()

	now := time.Now().UTC()
	h.probeRes[TargetPrimary] = healthyResult(now)
	h.probeRes[TargetStandby] = healthyResult(now)
	publishForeignView(t, h.store, TargetPrimary, true, 0, 1, 0)
	publishForeignView(t, h.store, TargetStandby, true, 0, 1, 0)
	h.probeNow(t)
	h.tickLeader(t)

	// An operator edits the record manually in the Cloudflare dashboard
	h.dnsProv.records["A"] = "198.51.100.77"

	// The scheduled drift check runs
	h.agent.lastReconcile = time.Time{}
	h.tickLeader(t)

	pending, detail := h.fsm.Drift()
	assert.True(t, pending)
	assert.Contains(t, detail, "198.51.100.77")

	// While drift is pending, an automatic failover is held
	for i := 1; i <= 3; i++ {
		now = time.Now().UTC()
		h.probeRes[TargetPrimary] = failingResult(now, "down")
		h.probeNow(t)
		publishForeignView(t, h.store, TargetPrimary, false, i, 0, 0)
	}
	publishForeignView(t, h.store, TargetStandby, true, 0, 3, 0)
	h.tickLeader(t)
	assert.Equal(t, "198.51.100.77", h.dnsProv.records["A"], "held drift must block automatic switching")

	// The reconcile intent repairs DNS to the recorded target and clears the drift flag
	err := h.agent.executeIntent(ctx, Intent{Type: IntentReconcile, Initiator: "operator"})
	require.NoError(t, err)
	pending, _ = h.fsm.Drift()
	assert.False(t, pending)
	assert.Equal(t, "203.0.113.10", h.dnsProv.records["A"])
}

// TestNoQuorumIntentRejectedCoversFailClosed verifies the store level gate too
func TestNoQuorumIntentRejectedCoversFailClosed(t *testing.T) {
	store := NewMemoryStore("ru3", 15*time.Second)
	store.SetQuorum(false)

	err := store.PushIntent(context.Background(), Intent{Type: IntentFailover, ID: "x"})
	require.Error(t, err)
}

// TestWitnessAgentDoesNotProbe ensures the witness publishes no views
func TestWitnessAgentDoesNotProbe(t *testing.T) {
	cfg := sentinelTestConfig(t)
	cfg.Cluster.Role = "witness"
	cfg.Cluster.MemberID = "ru5"
	cfg.Health.IntervalSeconds = 1

	store := NewMemoryStore("ru5", 15*time.Second)
	fsm, err := NewMachine(StatePrimaryActive, 0, nil, nil)
	require.NoError(t, err)
	provider := newFakeProvider("203.0.113.10")
	mgr := newTestDNSManager(t, cfg, provider, nil)
	agent := NewAgent(cfg, store, fsm, mgr, nil, NewMetrics(), discardLogger())
	agent.SetProbe(func(ctx context.Context, spec ProbeSpec) ProbeResult {
		t.Error("the witness must not probe")
		return ProbeResult{}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	err = agent.Run(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	views, err := store.Views(context.Background())
	require.NoError(t, err)
	assert.Empty(t, views, "the witness must not publish health views")
}

// TestAgentHarnessFakeProviderContract guards the fake against silent drift from the real provider contract
func TestAgentHarnessFakeProviderContract(t *testing.T) {
	var provider dns.Provider = newFakeProvider("127.0.0.1")
	var lister RecordLister = newFakeProvider("127.0.0.1")
	_ = provider
	_ = lister
}

// TestSwitchErrorClassification keeps the classification stable for callers
func TestSwitchErrorClassification(t *testing.T) {
	partial := &SwitchError{Partial: true, Detail: "x"}
	require.True(t, errors.As(error(partial), new(*SwitchError)))
	assert.True(t, partial.Partial)

	unknown := &SwitchError{Unknown: true, Detail: "y"}
	require.True(t, errors.As(error(unknown), new(*SwitchError)))
	assert.True(t, unknown.Unknown)

	plain := errors.New("plain")
	require.False(t, errors.As(plain, new(*SwitchError)))
}
