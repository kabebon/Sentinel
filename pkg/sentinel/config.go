// Package sentinel implements the Sentinel DNS failover agent
// Sentinel watches the public availability of two web servers (primary and standby) from independent watchdog nodes, coordinates decisions through an etcd cluster, and switches Cloudflare DNS records only when quorum, health consensus and leadership all agree
package sentinel

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Get returns the singleton configuration
func Get() *Config {
	if cfg == nil {
		cfg = &Config{}
	}
	return cfg
}

// Set replaces the singleton configuration, used by tests
func Set(c *Config) {
	cfg = c
}

var cfg *Config

// LoadConfig loads the Sentinel configuration from a YAML file
// The path comes from the SENTINEL_CONFIG environment variable, or the standard config.yaml search paths
// Values in the form ${VAR} are expanded from the environment, which is how secrets are injected
func LoadConfig(cfg *Config) error {
	path := os.Getenv("SENTINEL_CONFIG")
	if path == "" {
		for _, dir := range []string{".", os.Getenv("HOME") + "/.sentinel", "/etc/sentinel"} {
			if dir == "" {
				continue
			}
			candidate := filepath.Join(dir, "config.yaml")
			if _, err := os.Stat(candidate); err == nil {
				path = candidate
				break
			}
		}
	}
	if path == "" {
		return errors.New("no configuration file found: set SENTINEL_CONFIG or place config.yaml in /etc/sentinel")
	}

	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return fmt.Errorf("failed to read the configuration file: %w", err)
	}

	// Expand ${VAR} references from the environment before parsing
	expanded := os.Expand(string(data), func(name string) string {
		return os.Getenv(name)
	})

	dec := yaml.NewDecoder(strings.NewReader(expanded))
	dec.KnownFields(true)
	err = dec.Decode(cfg)
	if err != nil {
		return fmt.Errorf("failed to parse %s: %w", path, err)
	}
	return nil
}

// Config is the Sentinel agent configuration
type Config struct {
	Cluster       ClusterConfig       `json:"cluster" yaml:"cluster"`
	Targets       TargetsConfig       `json:"targets" yaml:"targets"`
	Health        HealthConfig        `json:"health" yaml:"health"`
	Failover      FailoverConfig      `json:"failover" yaml:"failover"`
	Cloudflare    CloudflareConfig    `json:"cloudflare" yaml:"cloudflare"`
	DNSOperation  DNSOperationConfig  `json:"dns_operation" yaml:"dns_operation"`
	Notifications NotificationsConfig `json:"notifications" yaml:"notifications"`
	ControlAPI    ControlAPIConfig    `json:"controlapi" yaml:"controlapi"`
	Metrics       MetricsConfig       `json:"metrics" yaml:"metrics"`
	Logs          LogsConfig          `json:"logs" yaml:"logs"`
}

// ClusterConfig describes the Sentinel cluster membership and the etcd coordination backend
type ClusterConfig struct {
	// ID is the name of the Sentinel cluster, used as the etcd key prefix
	ID string `json:"id" yaml:"id"`
	// MemberID is the identity of this agent in the cluster, such as "ru3"
	MemberID string `json:"member_id" yaml:"member_id"`
	// Role is the role of this member: "watchdog" performs health checks and may lead DNS operations, "witness" only participates in the etcd consensus
	Role string `json:"role" yaml:"role"`
	// EtcdEndpoints are the addresses of the etcd cluster members
	EtcdEndpoints []string `json:"etcd_endpoints" yaml:"etcd_endpoints"`
	// EtcdTLS configures mutual TLS for the connection to etcd, optional
	EtcdTLS *EtcdTLSConfig `json:"etcd_tls" yaml:"etcd_tls"`
	// EtcdUsername and EtcdPassword enable etcd authentication, optional
	EtcdUsername string `json:"etcd_username" yaml:"etcd_username"`
	EtcdPassword string `json:"etcd_password" yaml:"etcd_password"`
	// SessionTTLSeconds is the TTL of the etcd lease backing the leader election and the published health results
	SessionTTLSeconds int `json:"session_ttl_seconds" yaml:"session_ttl_seconds"`
}

// EtcdTLSConfig holds the TLS material for the etcd client
type EtcdTLSConfig struct {
	CAFile   string `json:"ca_file" yaml:"ca_file"`
	CertFile string `json:"cert_file" yaml:"cert_file"`
	KeyFile  string `json:"key_file" yaml:"key_file"`
}

// TargetsConfig describes the primary and the standby web servers
type TargetsConfig struct {
	Primary TargetConfig `json:"primary" yaml:"primary"`
	Standby TargetConfig `json:"standby" yaml:"standby"`
}

// TargetConfig describes one web server that health checks probe and that DNS can point to
type TargetConfig struct {
	// ID is the stable identifier of the target, such as "ru1"
	ID string `json:"id" yaml:"id"`
	// Hostname is the public name of the site, used as SNI and HTTP Host and for DNS resolution checks
	Hostname string `json:"hostname" yaml:"hostname"`
	// IP is the public IPv4 address of the server, used as the connection address for probes and as the A record value
	IP string `json:"ip" yaml:"ip"`
	// IPv6 is the public IPv6 address of the server, optional, used as the AAAA record value
	IPv6 string `json:"ipv6" yaml:"ipv6"`
	// Port is the TCP port of the site, defaults to 443
	Port int `json:"port" yaml:"port"`
	// TLS enables HTTPS probes, defaults to true
	TLS *bool `json:"tls" yaml:"tls"`
	// HealthPath is the path probed for readiness, such as "/health/ready"
	HealthPath string `json:"health_path" yaml:"health_path"`
	// ExpectedStatus is the expected HTTP status, "2xx" by default
	ExpectedStatus string `json:"expected_status" yaml:"expected_status"`
	// ExpectBodyRegex is an optional regular expression the response body must match
	ExpectBodyRegex string `json:"expect_body_regex" yaml:"expect_body_regex"`
	// MaxLatencyMS is an optional upper bound for the total probe duration in milliseconds
	MaxLatencyMS int `json:"max_latency_ms" yaml:"max_latency_ms"`
	// CheckDNSResolution enables a DNS resolution check of the hostname before connecting, enabled by default
	CheckDNSResolution *bool `json:"check_dns_resolution" yaml:"check_dns_resolution"`
}

// HealthConfig tunes the probing cadence and the decision thresholds
type HealthConfig struct {
	IntervalSeconds    int    `json:"interval_seconds" yaml:"interval_seconds"`
	TimeoutSeconds     int    `json:"timeout_seconds" yaml:"timeout_seconds"`
	FailureThreshold   int    `json:"failure_threshold" yaml:"failure_threshold"`
	RecoveryThreshold  int    `json:"recovery_threshold" yaml:"recovery_threshold"`
	FreshnessSeconds   int    `json:"freshness_seconds" yaml:"freshness_seconds"`
	DisagreementPolicy string `json:"disagreement_policy" yaml:"disagreement_policy"`
}

// FailoverConfig holds the failover and failback policy
type FailoverConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	// AutoFailback enables automatic return to the primary, disabled by default
	AutoFailback *bool `json:"auto_failback" yaml:"auto_failback"`
	// RecoveryStabilitySeconds is how long the primary must stay healthy before a failback is possible
	RecoveryStabilitySeconds int `json:"recovery_stability_seconds" yaml:"recovery_stability_seconds"`
	// RequireStandbyHealthy blocks a failover unless the standby passes its readiness checks, enabled by default
	RequireStandbyHealthy *bool `json:"require_standby_healthy" yaml:"require_standby_healthy"`
	// PostSwitchCooldownSeconds is the anti-flapping window after a successful switch
	PostSwitchCooldownSeconds int `json:"post_switch_cooldown_seconds" yaml:"post_switch_cooldown_seconds"`
}

// CloudflareConfig holds the Cloudflare API settings
// The token is expected from an environment variable or a file reference, never committed to Git
type CloudflareConfig struct {
	APIToken   string `json:"api_token" yaml:"api_token"`
	ZoneID     string `json:"zone_id" yaml:"zone_id"`
	RecordName string `json:"record_name" yaml:"record_name"`
	ManageA    *bool  `json:"manage_a" yaml:"manage_a"`
	ManageAAAA *bool  `json:"manage_aaaa" yaml:"manage_aaaa"`
	ProxyMode  string `json:"proxy_mode" yaml:"proxy_mode"`
	TTL        int    `json:"ttl" yaml:"ttl"`
	OnDrift    string `json:"on_drift" yaml:"on_drift"`
	// APIBaseURL overrides the Cloudflare API endpoint, used by tests and the mock server
	APIBaseURL string `json:"api_base_url" yaml:"api_base_url"`
	// PublicDNSResolvers are queried after an update to check public resolution
	PublicDNSResolvers []string `json:"public_dns_resolvers" yaml:"public_dns_resolvers"`
	// ReconcileIntervalSeconds is the period of the background DNS drift check
	ReconcileIntervalSeconds int `json:"reconcile_interval_seconds" yaml:"reconcile_interval_seconds"`
}

// DNSOperationConfig tunes safety limits of DNS updates
type DNSOperationConfig struct {
	TimeoutSeconds      int `json:"timeout_seconds" yaml:"timeout_seconds"`
	RetryAttempts       int `json:"retry_attempts" yaml:"retry_attempts"`
	RetryBackoffSeconds int `json:"retry_backoff_seconds" yaml:"retry_backoff_seconds"`
	// LockTimeoutSeconds is how long a DNS operation waits for the cluster-wide lock
	LockTimeoutSeconds int `json:"lock_timeout_seconds" yaml:"lock_timeout_seconds"`
}

// NotificationsConfig holds webhook destinations, including the Telegram format
type NotificationsConfig struct {
	Webhooks []NotificationWebhook `json:"webhooks" yaml:"webhooks"`
	// CooldownSeconds suppresses repeated notifications with the same deduplication key
	CooldownSeconds int `json:"cooldown_seconds" yaml:"cooldown_seconds"`
}

// NotificationWebhook is one webhook destination
type NotificationWebhook struct {
	// Name identifies the destination in logs
	Name string `json:"name" yaml:"name"`
	// URL is the webhook endpoint
	URL string `json:"url" yaml:"url"`
	// Format is the payload format: plain, slack, discord, googlechat, ntfy, teams or telegram
	Format string `json:"format" yaml:"format"`
	// Token is sent as a Bearer token, optional
	Token string `json:"token" yaml:"token"`
	// Events filters the delivered events, empty means all
	Events []string `json:"events" yaml:"events"`
	// AllowPrivateDestinations allows delivery to private network addresses, disabled by default
	AllowPrivateDestinations bool `json:"allow_private_destinations" yaml:"allow_private_destinations"`
}

// ControlAPIConfig configures the management HTTP API
type ControlAPIConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	// Listen is the bind address, 127.0.0.1:7500 by default
	Listen string `json:"listen" yaml:"listen"`
	// AuthToken is the required Bearer token for all endpoints except the liveness check
	AuthToken string `json:"auth_token" yaml:"auth_token"`
	// PostRateLimitSeconds is the minimum interval between state-changing requests
	PostRateLimitSeconds int `json:"post_rate_limit_seconds" yaml:"post_rate_limit_seconds"`
}

// MetricsConfig configures the Prometheus metrics endpoint
type MetricsConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	// Listen is the bind address, 127.0.0.1:9102 by default
	Listen string `json:"listen" yaml:"listen"`
}

// LogsConfig configures logging
type LogsConfig struct {
	Level string `json:"level" yaml:"level"`
	JSON  bool   `json:"json" yaml:"json"`
}

// Validate checks the configuration for consistency and applies defaults
// It returns a list of problems, one per line
func (c *Config) Validate() error {
	var problems []string

	if c.Cluster.ID == "" {
		problems = append(problems, "cluster.id is required")
	}
	if c.Cluster.MemberID == "" {
		problems = append(problems, "cluster.member_id is required")
	}
	c.Cluster.Role = strings.ToLower(c.Cluster.Role)
	switch c.Cluster.Role {
	case "watchdog", "witness":
	default:
		problems = append(problems, "cluster.role must be one of: watchdog, witness")
	}
	if len(c.Cluster.EtcdEndpoints) == 0 {
		problems = append(problems, "cluster.etcd_endpoints is required")
	}
	for _, ep := range c.Cluster.EtcdEndpoints {
		if _, _, err := net.SplitHostPort(ep); err != nil {
			problems = append(problems, fmt.Sprintf("cluster.etcd_endpoints: invalid endpoint %q", ep))
		}
	}
	if c.Cluster.SessionTTLSeconds <= 0 {
		c.Cluster.SessionTTLSeconds = 15
	}
	if c.Cluster.SessionTTLSeconds < 5 {
		problems = append(problems, "cluster.session_ttl_seconds must be at least 5")
	}

	err := validateTarget(&c.Targets.Primary, "targets.primary")
	if err != nil {
		problems = append(problems, err.Error())
	}
	err = validateTarget(&c.Targets.Standby, "targets.standby")
	if err != nil {
		problems = append(problems, err.Error())
	}
	if c.Targets.Primary.ID == c.Targets.Standby.ID {
		problems = append(problems, "targets.primary.id and targets.standby.id must differ")
	}

	if c.Health.IntervalSeconds <= 0 {
		c.Health.IntervalSeconds = 5
	}
	if c.Health.TimeoutSeconds <= 0 {
		c.Health.TimeoutSeconds = 3
	}
	if c.Health.FailureThreshold <= 0 {
		c.Health.FailureThreshold = 3
	}
	if c.Health.RecoveryThreshold <= 0 {
		c.Health.RecoveryThreshold = 5
	}
	if c.Health.FreshnessSeconds <= 0 {
		c.Health.FreshnessSeconds = 15
	}
	// The freshness window must exceed the check interval plus one missed round, otherwise fresh results are impossible
	if c.Health.FreshnessSeconds < c.Health.IntervalSeconds+c.Health.TimeoutSeconds+1 {
		problems = append(problems, "health.freshness_seconds must exceed interval_seconds plus timeout_seconds")
	}
	c.Health.DisagreementPolicy = strings.ToLower(c.Health.DisagreementPolicy)
	if c.Health.DisagreementPolicy == "" {
		c.Health.DisagreementPolicy = "no_failover"
	}
	if c.Health.DisagreementPolicy != "no_failover" {
		problems = append(problems, "health.disagreement_policy must be no_failover")
	}

	if c.Failover.RecoveryStabilitySeconds <= 0 {
		c.Failover.RecoveryStabilitySeconds = 300
	}
	if c.Failover.PostSwitchCooldownSeconds <= 0 {
		c.Failover.PostSwitchCooldownSeconds = 120
	}
	if c.Failover.AutoFailback == nil {
		f := false
		c.Failover.AutoFailback = &f
	}
	if c.Failover.RequireStandbyHealthy == nil {
		v := true
		c.Failover.RequireStandbyHealthy = &v
	}

	// A witness never performs DNS operations, so it needs no Cloudflare credentials
	if c.Cluster.Role != "witness" {
		err = c.Cloudflare.validate()
		if err != nil {
			problems = append(problems, err.Error())
		}
	}

	if c.DNSOperation.TimeoutSeconds <= 0 {
		c.DNSOperation.TimeoutSeconds = 10
	}
	if c.DNSOperation.RetryAttempts <= 0 {
		c.DNSOperation.RetryAttempts = 3
	}
	if c.DNSOperation.RetryAttempts > 5 {
		problems = append(problems, "dns_operation.retry_attempts must be at most 5")
	}
	if c.DNSOperation.RetryBackoffSeconds <= 0 {
		c.DNSOperation.RetryBackoffSeconds = 1
	}
	if c.DNSOperation.LockTimeoutSeconds <= 0 {
		c.DNSOperation.LockTimeoutSeconds = 10
	}

	if c.Notifications.CooldownSeconds <= 0 {
		c.Notifications.CooldownSeconds = 60
	}
	for i, wh := range c.Notifications.Webhooks {
		if wh.URL == "" {
			problems = append(problems, fmt.Sprintf("notifications.webhooks[%d].url is required", i))
		}
		if wh.Format == "" {
			c.Notifications.Webhooks[i].Format = "plain"
		}
		err = validWebhookFormat(wh.Format)
		if err != nil {
			problems = append(problems, fmt.Sprintf("notifications.webhooks[%d]: %s", i, err.Error()))
		}
		for _, ev := range wh.Events {
			if !ValidEventName(ev) {
				problems = append(problems, fmt.Sprintf("notifications.webhooks[%d]: unknown event %q", i, ev))
			}
		}
	}

	if c.ControlAPI.PostRateLimitSeconds <= 0 {
		c.ControlAPI.PostRateLimitSeconds = 5
	}
	if c.ControlAPI.Enabled && c.ControlAPI.Listen == "" {
		c.ControlAPI.Listen = "127.0.0.1:7500"
	}
	if c.ControlAPI.Enabled && c.ControlAPI.Listen != "" {
		if _, _, err := net.SplitHostPort(c.ControlAPI.Listen); err != nil {
			problems = append(problems, fmt.Sprintf("controlapi.listen: invalid address %q", c.ControlAPI.Listen))
		}
	}
	if c.ControlAPI.Enabled && len(c.ControlAPI.AuthToken) > 0 && len(c.ControlAPI.AuthToken) < 16 {
		problems = append(problems, "controlapi.auth_token must be at least 16 characters")
	}

	if c.Metrics.Enabled && c.Metrics.Listen == "" {
		c.Metrics.Listen = "127.0.0.1:9102"
	}
	if c.Metrics.Enabled && c.Metrics.Listen != "" {
		if _, _, err := net.SplitHostPort(c.Metrics.Listen); err != nil {
			problems = append(problems, fmt.Sprintf("metrics.listen: invalid address %q", c.Metrics.Listen))
		}
	}

	if len(problems) > 0 {
		return errors.New("invalid configuration:\n" + strings.Join(problems, "\n"))
	}
	return nil
}

// RequireStandbyHealthyEnabled reports whether a failover requires the standby to be healthy, enabled by default
func (c *Config) RequireStandbyHealthyEnabled() bool {
	return c.Failover.RequireStandbyHealthy == nil || *c.Failover.RequireStandbyHealthy
}

func validateTarget(t *TargetConfig, prefix string) error {
	var problems []string
	if t.ID == "" {
		problems = append(problems, prefix+".id is required")
	}
	if t.Hostname == "" {
		problems = append(problems, prefix+".hostname is required")
	}
	if t.IP == "" {
		problems = append(problems, prefix+".ip is required")
	}
	ip := net.ParseIP(t.IP)
	if ip == nil || ip.To4() == nil {
		problems = append(problems, prefix+".ip must be a valid IPv4 address")
	}
	if t.IPv6 != "" {
		ip6 := net.ParseIP(t.IPv6)
		if ip6 == nil || ip6.To4() != nil {
			problems = append(problems, prefix+".ipv6 must be a valid IPv6 address")
		}
	}
	if t.Port == 0 {
		t.Port = 443
	}
	if t.Port <= 0 || t.Port > 65535 {
		problems = append(problems, prefix+".port must be between 1 and 65535")
	}
	if t.HealthPath == "" {
		t.HealthPath = "/health/ready"
	}
	if !strings.HasPrefix(t.HealthPath, "/") {
		problems = append(problems, prefix+".health_path must start with /")
	}
	if t.TLS == nil {
		v := true
		t.TLS = &v
	}
	if t.ExpectedStatus == "" {
		t.ExpectedStatus = "2xx"
	}
	_, err := parseExpectedStatus(t.ExpectedStatus)
	if err != nil {
		problems = append(problems, prefix+".expected_status: "+err.Error())
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func (c *CloudflareConfig) validate() error {
	var problems []string
	if c.APIToken == "" {
		problems = append(problems, "cloudflare.api_token is required")
	}
	if c.ZoneID == "" {
		problems = append(problems, "cloudflare.zone_id is required")
	}
	if c.RecordName == "" {
		problems = append(problems, "cloudflare.record_name is required")
	}
	if c.ManageA == nil {
		v := true
		c.ManageA = &v
	}
	if c.ManageAAAA == nil {
		v := true
		c.ManageAAAA = &v
	}
	c.ProxyMode = strings.ToLower(c.ProxyMode)
	switch c.ProxyMode {
	case "":
		c.ProxyMode = "preserve_existing"
	case "preserve_existing":
	default:
		problems = append(problems, "cloudflare.proxy_mode must be preserve_existing")
	}
	if c.TTL <= 0 {
		c.TTL = 60
	}
	if c.TTL < 30 {
		problems = append(problems, "cloudflare.ttl below 30 is not recommended for failover")
	}
	c.OnDrift = strings.ToLower(c.OnDrift)
	if c.OnDrift == "" {
		c.OnDrift = "alert"
	}
	if c.OnDrift != "alert" && c.OnDrift != "adopt" {
		problems = append(problems, "cloudflare.on_drift must be alert or adopt")
	}
	if c.ReconcileIntervalSeconds <= 0 {
		c.ReconcileIntervalSeconds = 60
	}
	if len(c.PublicDNSResolvers) == 0 {
		c.PublicDNSResolvers = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	for _, r := range c.PublicDNSResolvers {
		host, port, err := net.SplitHostPort(r)
		if err != nil {
			problems = append(problems, fmt.Sprintf("cloudflare.public_dns_resolvers: invalid resolver %q, expected host:port", r))
			continue
		}
		if net.ParseIP(host) == nil {
			problems = append(problems, fmt.Sprintf("cloudflare.public_dns_resolvers: resolver host %q is not an IP", host))
		}
		if _, err := strconv.Atoi(port); err != nil {
			problems = append(problems, fmt.Sprintf("cloudflare.public_dns_resolvers: invalid port in %q", r))
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func validWebhookFormat(f string) error {
	switch f {
	case "plain", "slack", "discord", "googlechat", "ntfy", "teams", "telegram":
		return nil
	}
	return fmt.Errorf("unsupported format %q, supported: plain, slack, discord, googlechat, ntfy, teams, telegram", f)
}

// SessionTTL returns the etcd session TTL as a duration
func (c *Config) SessionTTL() time.Duration {
	return time.Duration(c.Cluster.SessionTTLSeconds) * time.Second
}

// Interval returns the probe interval as a duration
func (c *Config) Interval() time.Duration {
	return time.Duration(c.Health.IntervalSeconds) * time.Second
}

// Freshness returns the health result freshness window as a duration
func (c *Config) Freshness() time.Duration {
	return time.Duration(c.Health.FreshnessSeconds) * time.Second
}

// RecoveryStability returns the failback stability window as a duration
func (c *Config) RecoveryStability() time.Duration {
	return time.Duration(c.Failover.RecoveryStabilitySeconds) * time.Second
}

// PostSwitchCooldown returns the anti-flapping cooldown as a duration
func (c *Config) PostSwitchCooldown() time.Duration {
	return time.Duration(c.Failover.PostSwitchCooldownSeconds) * time.Second
}

// AutoFailbackEnabled reports whether automatic failback is enabled, disabled by default
func (c *Config) AutoFailbackEnabled() bool {
	return c.Failover.AutoFailback != nil && *c.Failover.AutoFailback
}
