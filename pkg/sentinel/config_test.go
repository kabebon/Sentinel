package sentinel

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestValidateAppliesSpecificationDefaults checks the default values from the specification tables
func TestValidateAppliesSpecificationDefaults(t *testing.T) {
	cfg := &Config{
		Cluster: ClusterConfig{
			ID:            "c",
			MemberID:      "ru3",
			Role:          "watchdog",
			EtcdEndpoints: []string{"10.0.0.1:2379"},
		},
		Targets: TargetsConfig{
			Primary: TargetConfig{ID: "ru1", Hostname: "site.example.com", IP: "203.0.113.10"},
			Standby: TargetConfig{ID: "ru2", Hostname: "site.example.com", IP: "203.0.113.11"},
		},
		Cloudflare: CloudflareConfig{
			APIToken:   "tok",
			ZoneID:     "z",
			RecordName: "site.example.com",
		},
	}
	err := cfg.Validate()
	require.NoError(t, err)

	assert.Equal(t, 5, cfg.Health.IntervalSeconds)
	assert.Equal(t, 3, cfg.Health.TimeoutSeconds)
	assert.Equal(t, 3, cfg.Health.FailureThreshold)
	assert.Equal(t, 5, cfg.Health.RecoveryThreshold)
	assert.Equal(t, 15, cfg.Health.FreshnessSeconds)
	assert.Equal(t, "no_failover", cfg.Health.DisagreementPolicy)
	assert.Equal(t, 300, cfg.Failover.RecoveryStabilitySeconds)
	assert.Equal(t, 120, cfg.Failover.PostSwitchCooldownSeconds)
	assert.False(t, cfg.AutoFailbackEnabled(), "automatic failback must be disabled by default")
	assert.True(t, cfg.RequireStandbyHealthyEnabled())
	assert.Equal(t, "preserve_existing", cfg.Cloudflare.ProxyMode)
	assert.Equal(t, "alert", cfg.Cloudflare.OnDrift)
	assert.Equal(t, 60, cfg.Cloudflare.TTL)
	assert.Equal(t, []string{"1.1.1.1:53", "8.8.8.8:53"}, cfg.Cloudflare.PublicDNSResolvers)
	assert.Equal(t, "/health/ready", cfg.Targets.Primary.HealthPath)
	assert.Equal(t, 443, cfg.Targets.Primary.Port)
}

// TestValidateRejectsUnsafeValues checks the guards against unsafe configuration
func TestValidateRejectsUnsafeValues(t *testing.T) {
	base := func() *Config {
		return &Config{
			Cluster: ClusterConfig{
				ID:            "c",
				MemberID:      "ru3",
				Role:          "watchdog",
				EtcdEndpoints: []string{"10.0.0.1:2379"},
			},
			Targets: TargetsConfig{
				Primary: TargetConfig{ID: "ru1", Hostname: "site.example.com", IP: "203.0.113.10"},
				Standby: TargetConfig{ID: "ru2", Hostname: "site.example.com", IP: "203.0.113.11"},
			},
			Cloudflare: CloudflareConfig{
				APIToken:   "tok",
				ZoneID:     "z",
				RecordName: "site.example.com",
			},
		}
	}

	// Identical target IDs
	cfg := base()
	cfg.Targets.Standby.ID = "ru1"
	err := cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must differ")

	// A freshness window smaller than one check round can never be satisfied
	cfg = base()
	cfg.Health.FreshnessSeconds = 2
	cfg.Health.IntervalSeconds = 5
	err = cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "freshness_seconds")

	// Unbounded retries
	cfg = base()
	cfg.DNSOperation.RetryAttempts = 50
	err = cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "retry_attempts")

	// Unknown disagreement policy, the specification only allows no_failover
	cfg = base()
	cfg.Health.DisagreementPolicy = "force_failover"
	err = cfg.Validate()
	require.Error(t, err)

	// Invalid resolver addresses
	cfg = base()
	cfg.Cloudflare.PublicDNSResolvers = []string{"not-an-ip:53"}
	err = cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "resolver host")

	// Bad role
	cfg = base()
	cfg.Cluster.Role = "superuser"
	err = cfg.Validate()
	require.Error(t, err)
}

// TestLoadConfigExpandsEnvironment checks the ${VAR} expansion of secrets
func TestLoadConfigExpandsEnvironment(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
cluster:
  id: envtest
  member_id: ru3
  role: witness
  etcd_endpoints:
    - "127.0.0.1:2379"
targets:
  primary:
    id: ru1
    hostname: site.example.com
    ip: 203.0.113.10
  standby:
    id: ru2
    hostname: site.example.com
    ip: 203.0.113.11
cloudflare:
  api_token: ${SENTINEL_TEST_TOKEN}
  zone_id: zzz
  record_name: site.example.com
`
	err := os.WriteFile(path, []byte(content), 0600)
	require.NoError(t, err)

	t.Setenv("SENTINEL_CONFIG", path)
	t.Setenv("SENTINEL_TEST_TOKEN", "secret-value")

	cfg := &Config{}
	err = LoadConfig(cfg)
	require.NoError(t, err)
	assert.Equal(t, "secret-value", cfg.Cloudflare.APIToken)
	assert.Equal(t, "witness", cfg.Cluster.Role)

	err = cfg.Validate()
	require.NoError(t, err)
}

// TestLoadConfigRejectsUnknownFields ensures typos are caught at startup, not in production
func TestLoadConfigRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := `
cluster:
  id: envtest
  member_id: ru3
  role: witness
  etcd_endpoints:
    - "127.0.0.1:2379"
bogus_section:
  oops: true
`
	err := os.WriteFile(path, []byte(content), 0600)
	require.NoError(t, err)

	t.Setenv("SENTINEL_CONFIG", path)
	cfg := &Config{}
	err = LoadConfig(cfg)
	require.Error(t, err)
}

// TestDurationHelpers verifies the convenience conversions
func TestDurationHelpers(t *testing.T) {
	cfg := &Config{
		Health:        HealthConfig{IntervalSeconds: 5, FreshnessSeconds: 15},
		Failover:      FailoverConfig{RecoveryStabilitySeconds: 300, PostSwitchCooldownSeconds: 120},
		Cluster:       ClusterConfig{SessionTTLSeconds: 15},
		Notifications: NotificationsConfig{CooldownSeconds: 60},
	}
	assert.Equal(t, 5*time.Second, cfg.Interval())
	assert.Equal(t, 15*time.Second, cfg.Freshness())
	assert.Equal(t, 300*time.Second, cfg.RecoveryStability())
	assert.Equal(t, 120*time.Second, cfg.PostSwitchCooldown())
	assert.Equal(t, 15*time.Second, cfg.SessionTTL())
}

// TestWitnessNeedsNoCloudflareCredentials checks that a witness runs without any Cloudflare section
func TestWitnessNeedsNoCloudflareCredentials(t *testing.T) {
	cfg := &Config{
		Cluster: ClusterConfig{
			ID:            "c",
			MemberID:      "ru5",
			Role:          "witness",
			EtcdEndpoints: []string{"10.0.0.1:2379"},
		},
		Targets: TargetsConfig{
			Primary: TargetConfig{ID: "ru1", Hostname: "site.example.com", IP: "203.0.113.10"},
			Standby: TargetConfig{ID: "ru2", Hostname: "site.example.com", IP: "203.0.113.11"},
		},
	}
	err := cfg.Validate()
	require.NoError(t, err)

	// A watchdog still requires the credentials
	cfg.Cluster.Role = "watchdog"
	cfg.Cluster.MemberID = "ru3"
	err = cfg.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "api_token")
}
