package sentinel

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/ddup/pkg/config"
	"github.com/italypaleale/ddup/pkg/dns"
)

// sentinelTestConfig builds a fully validated configuration for tests
func sentinelTestConfig(t *testing.T) *Config {
	t.Helper()
	tlsOff := true
	cfg := &Config{
		Cluster: ClusterConfig{
			ID:                "test-cluster",
			MemberID:          "ru3",
			Role:              "watchdog",
			EtcdEndpoints:     []string{"127.0.0.1:2379"},
			SessionTTLSeconds: 15,
		},
		Targets: TargetsConfig{
			Primary: TargetConfig{ID: "ru1", Hostname: "site.example.com", IP: "203.0.113.10", IPv6: "2001:db8::10", HealthPath: "/health/ready"},
			Standby: TargetConfig{ID: "ru2", Hostname: "site.example.com", IP: "203.0.113.11", IPv6: "2001:db8::11", HealthPath: "/health/ready"},
		},
		Health: HealthConfig{
			IntervalSeconds:   5,
			TimeoutSeconds:    3,
			FailureThreshold:  3,
			RecoveryThreshold: 5,
			FreshnessSeconds:  15,
		},
		Failover: FailoverConfig{
			Enabled:                  true,
			AutoFailback:             &tlsOff,
			RecoveryStabilitySeconds: 300,
		},
		Cloudflare: CloudflareConfig{
			APIToken:   "test-token",
			ZoneID:     "testzone",
			RecordName: "site.example.com",
			TTL:        60,
			OnDrift:    "alert",
			APIBaseURL: "http://127.0.0.1:1",
		},
		Notifications: NotificationsConfig{CooldownSeconds: 1},
	}
	// Disable AAAA management by default, individual tests flip it on
	noAAAA := false
	cfg.Cloudflare.ManageAAAA = &noAAAA
	cfg.Cloudflare.ManageA = &tlsOff
	cfg.Failover.AutoFailback = &tlsOff
	// TLS defaults must resolve through Validate, the flag above is reused as the pointer default
	_ = tlsOff

	err := cfg.Validate()
	require.NoError(t, err)
	return cfg
}

// fakeProvider is an in-memory DNS provider with failure injection
type fakeProvider struct {
	records     map[string]string // type -> content
	updateCalls int
	// failWith fails the next N updates with this error after applying nothing
	failWith error
	failLeft int
	// applyThenFail applies the change and then fails, simulating a timeout after the write
	applyThenFail int
	// breakAAAA keeps the AAAA record stale while updating A
	breakAAAA bool
}

func newFakeProvider(primaryIP string) *fakeProvider {
	return &fakeProvider{
		records: map[string]string{"A": primaryIP},
	}
}

func (f *fakeProvider) Name() string {
	return "fake"
}

func (f *fakeProvider) ProviderType() string {
	return "cloudflare"
}

func (f *fakeProvider) HasCNAME() bool {
	return false
}

func (f *fakeProvider) ValidateProviderOptions(d *config.ConfigDomain) error {
	return nil
}

func (f *fakeProvider) UpdateRecords(ctx context.Context, domain string, ttl int, targets []dns.Target) (dns.UpdateResult, error) {
	f.updateCalls++

	if f.applyThenFail > 0 {
		f.applyThenFail--
		f.apply(targets)
		return dns.UpdateResult{}, errors.New("simulated timeout after the write")
	}
	if f.failLeft > 0 {
		f.failLeft--
		return dns.UpdateResult{}, f.failWith
	}
	f.apply(targets)
	return dns.UpdateResult{Changed: true}, nil
}

func (f *fakeProvider) apply(targets []dns.Target) {
	for _, t := range targets {
		if f.breakAAAA && t.Type == "AAAA" {
			// The AAAA update fails silently, leaving the old value in place
			continue
		}
		f.records[t.Type] = t.Value
	}
}

func (f *fakeProvider) ListRecords(ctx context.Context, domain string) ([]dns.CloudflareRecord, error) {
	var out []dns.CloudflareRecord
	id := 0
	for recordType, content := range f.records {
		id++
		out = append(out, dns.CloudflareRecord{ID: fmt.Sprintf("id-%d", id), Type: recordType, Name: domain, Content: content, TTL: 60})
	}
	return out, nil
}

// fakeResolver returns canned answers per record type
type fakeResolver struct {
	answers map[string][]string
	err     error
}

func (f *fakeResolver) Lookup(ctx context.Context, resolver, recordType, name string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.answers[recordType], nil
}

func newTestDNSManager(t *testing.T, cfg *Config, provider *fakeProvider, resolver PublicResolver) *DNSManager {
	t.Helper()
	mgr, err := NewDNSManager(provider, resolver, cfg, NewMetrics())
	require.NoError(t, err)
	return mgr
}

// TestSwitchHappyPath verifies the full verified switch with public DNS results
func TestSwitchHappyPath(t *testing.T) {
	cfg := sentinelTestConfig(t)
	provider := newFakeProvider("203.0.113.10")
	resolver := &fakeResolver{answers: map[string][]string{"A": {"203.0.113.11"}}}
	mgr := newTestDNSManager(t, cfg, provider, resolver)

	rec, err := mgr.Switch(context.Background(), TargetStandby, "ru3")
	require.NoError(t, err)

	assert.Equal(t, string(TargetStandby), rec.Target)
	assert.Equal(t, "203.0.113.11", provider.records["A"])
	require.Len(t, rec.Records, 1)
	// One public DNS check per configured resolver
	require.Len(t, rec.PublicDNS, 2)
	assert.True(t, rec.PublicDNS[0].Propagated)
	assert.False(t, rec.VerifiedAt.IsZero())
}

// TestSwitchIdempotent checks a repeated switch does not treat a matching state as an error
func TestSwitchIdempotent(t *testing.T) {
	cfg := sentinelTestConfig(t)
	provider := newFakeProvider("203.0.113.10")
	mgr := newTestDNSManager(t, cfg, provider, &fakeResolver{answers: map[string][]string{"A": {"203.0.113.11"}}})

	_, err := mgr.Switch(context.Background(), TargetStandby, "ru3")
	require.NoError(t, err)
	callsAfterFirst := provider.updateCalls

	// Switching to the current target again must succeed without errors
	rec, err := mgr.Switch(context.Background(), TargetStandby, "ru3")
	require.NoError(t, err)
	assert.Equal(t, string(TargetStandby), rec.Target)
	// The provider still gets called, its idempotent diff does the work
	assert.Equal(t, callsAfterFirst+1, provider.updateCalls)
}

// TestSwitchPartialAAAA covers negative scenario 21: A switched, AAAA did not
func TestSwitchPartialAAAA(t *testing.T) {
	cfg := sentinelTestConfig(t)
	manageAAAA := true
	cfg.Cloudflare.ManageAAAA = &manageAAAA
	provider := newFakeProvider("203.0.113.10")
	provider.records["AAAA"] = "2001:db8::10"
	provider.breakAAAA = true
	mgr := newTestDNSManager(t, cfg, provider, nil)

	_, err := mgr.Switch(context.Background(), TargetStandby, "ru3")
	require.Error(t, err)

	var se *SwitchError
	require.True(t, errors.As(err, &se))
	assert.True(t, se.Partial)
	assert.Contains(t, se.Detail, "AAAA")
	// A did update while AAAA stayed on the primary
	assert.Equal(t, "203.0.113.11", provider.records["A"])
	assert.Equal(t, "2001:db8::10", provider.records["AAAA"])
}

// TestSwitchUnknownResultReconciled covers scenario H: timeout after the write
func TestSwitchUnknownResultReconciled(t *testing.T) {
	cfg := sentinelTestConfig(t)
	cfg.DNSOperation.RetryAttempts = 3
	cfg.DNSOperation.RetryBackoffSeconds = 0
	provider := newFakeProvider("203.0.113.10")
	provider.applyThenFail = 1
	mgr := newTestDNSManager(t, cfg, provider, nil)

	rec, err := mgr.Switch(context.Background(), TargetStandby, "ru3")
	require.NoError(t, err, "an applied-but-timed-out update must be detected by the reconciliation read")
	assert.Equal(t, "203.0.113.11", provider.records["A"])
	assert.Equal(t, string(TargetStandby), rec.Target)
}

// TestSwitchFailsAfterRetries covers negative scenario 12: persistent provider errors
func TestSwitchFailsAfterRetries(t *testing.T) {
	cfg := sentinelTestConfig(t)
	cfg.DNSOperation.RetryAttempts = 3
	cfg.DNSOperation.RetryBackoffSeconds = 0
	provider := newFakeProvider("203.0.113.10")
	provider.failWith = errors.New("cloudflare 500")
	provider.failLeft = 99
	mgr := newTestDNSManager(t, cfg, provider, nil)

	_, err := mgr.Switch(context.Background(), TargetStandby, "ru3")
	require.Error(t, err)
	assert.Equal(t, 3, provider.updateCalls)
}

// TestSwitchContextDeadlineIsUnknown ensures a canceled context yields an unknown result, not success
func TestSwitchContextDeadlineIsUnknown(t *testing.T) {
	cfg := sentinelTestConfig(t)
	cfg.DNSOperation.RetryAttempts = 1
	provider := newFakeProvider("203.0.113.10")
	provider.failWith = context.DeadlineExceeded
	provider.failLeft = 1
	mgr := newTestDNSManager(t, cfg, provider, nil)

	_, err := mgr.Switch(context.Background(), TargetStandby, "ru3")
	require.Error(t, err)
	var se *SwitchError
	require.True(t, errors.As(err, &se))
	assert.True(t, se.Unknown)
}

// TestDetectDrift verifies the external change detector
func TestDetectDrift(t *testing.T) {
	cfg := sentinelTestConfig(t)
	provider := newFakeProvider("203.0.113.10")
	mgr := newTestDNSManager(t, cfg, provider, nil)

	drift, _, err := mgr.DetectDrift(context.Background(), TargetPrimary)
	require.NoError(t, err)
	assert.False(t, drift)

	// Someone changed the record externally
	provider.records["A"] = "198.51.100.99"
	drift, detail, err := mgr.DetectDrift(context.Background(), TargetPrimary)
	require.NoError(t, err)
	assert.True(t, drift)
	assert.Contains(t, detail, "198.51.100.99")
}
