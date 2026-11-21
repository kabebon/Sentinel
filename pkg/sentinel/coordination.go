package sentinel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/client/v3/concurrency"
)

// keys returns the etcd key namespace of the cluster
type keys struct {
	prefix string
}

func (k keys) views(target, checker string) string {
	return path.Join(k.prefix, "health", target, checker)
}
func (k keys) viewsPrefix() string {
	return path.Join(k.prefix, "health") + "/"
}
func (k keys) state() string {
	return path.Join(k.prefix, "state")
}
func (k keys) historyPrefix() string {
	return path.Join(k.prefix, "history") + "/"
}
func (k keys) maintenance() string {
	return path.Join(k.prefix, "maintenance")
}
func (k keys) override() string {
	return path.Join(k.prefix, "override")
}
func (k keys) autofailback() string {
	return path.Join(k.prefix, "autofailback")
}
func (k keys) dnsLast() string {
	return path.Join(k.prefix, "dns", "last")
}
func (k keys) intents() string {
	return path.Join(k.prefix, "intents") + "/"
}
func (k keys) eventsPrefix() string {
	return path.Join(k.prefix, "events") + "/"
}

// Store is the coordination backend of the Sentinel cluster
// Implementations must be safe for concurrent use
type Store interface {
	// PublishView stores the latest probe verdict of this checker for a target, with a lease so the entry disappears when the checker dies
	PublishView(ctx context.Context, view CheckerView) error
	// Views returns all live views, grouped by target
	Views(ctx context.Context) (map[TargetID]map[string]CheckerView, error)
	// LoadState returns the persisted state record, or nil when none exists
	LoadState(ctx context.Context) (*StateRecord, error)
	// SaveState stores the state record
	SaveState(ctx context.Context, rec StateRecord) error
	// AppendHistory journals a transition
	AppendHistory(ctx context.Context, tr Transition) error
	// History returns up to limit recent transitions, oldest first
	History(ctx context.Context, limit int) ([]Transition, error)
	// SetMaintenance stores the maintenance state, nil clears it
	SetMaintenance(ctx context.Context, m *MaintenanceState) error
	// Maintenance returns the maintenance state, nil when inactive
	Maintenance(ctx context.Context) (*MaintenanceState, error)
	// SetOverride stores the manual override, nil clears it
	SetOverride(ctx context.Context, o *OverrideState) error
	// Override returns the manual override, nil when unset
	Override(ctx context.Context) (*OverrideState, error)
	// SetAutoFailback stores whether automatic failback is enabled
	SetAutoFailback(ctx context.Context, enabled bool, initiator string) error
	// AutoFailback reports whether automatic failback is enabled, false when unset
	AutoFailback(ctx context.Context) (bool, error)
	// SaveDNSLast records the last verified DNS state
	SaveDNSLast(ctx context.Context, rec DNSLastRecord) error
	// DNSLast returns the last verified DNS state, or nil when none exists
	DNSLast(ctx context.Context) (*DNSLastRecord, error)
	// PushIntent queues a management request for the leader
	PushIntent(ctx context.Context, i Intent) error
	// ConsumeIntents drains all queued management requests
	ConsumeIntents(ctx context.Context) ([]Intent, error)
	// AppendEvent records an event for the cluster journal
	AppendEvent(ctx context.Context, e EventRecord) error
	// Events returns up to limit recent events, oldest first
	Events(ctx context.Context, limit int) ([]EventRecord, error)
	// Campaign blocks until this member becomes the leader
	Campaign(ctx context.Context) error
	// Resign gives up leadership, when held
	Resign(ctx context.Context) error
	// IsLeader reports whether this member currently leads
	IsLeader(ctx context.Context) (bool, error)
	// LeaderID returns the identity of the current leader, empty when none
	LeaderID(ctx context.Context) (string, error)
	// QuorumOK reports whether the etcd cluster currently has a working majority
	QuorumOK(ctx context.Context) (bool, error)
	// ClusterInfo returns details about the etcd members for the status API
	ClusterInfo(ctx context.Context) (ClusterInfo, error)
	// WithDNSLock runs fn while holding the cluster-wide DNS operation lock, or returns an error when the lock cannot be acquired within the timeout
	WithDNSLock(ctx context.Context, timeout time.Duration, fn func(ctx context.Context) error) error
	// Close releases all resources
	Close() error
}

// MaintenanceState is the persisted maintenance mode
type MaintenanceState struct {
	Enabled   bool      `json:"enabled"`
	Reason    string    `json:"reason"`
	Initiator string    `json:"initiator"`
	Since     time.Time `json:"since"`
	// ExpiresAt implements the optional maintenance TTL, nil means no expiry
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// OverrideState pins DNS to one target, disabling automatic actions
type OverrideState struct {
	// Target is "primary" or "standby"
	Target    string    `json:"target"`
	Initiator string    `json:"initiator"`
	Reason    string    `json:"reason"`
	Since     time.Time `json:"since"`
	// Force records that the operator explicitly allowed an unhealthy target
	Force bool `json:"force,omitempty"`
}

// DNSLastRecord describes the last DNS configuration the system verified through the provider API
type DNSLastRecord struct {
	// Target is "primary" or "standby"
	Target string `json:"target"`
	// Records are the published records
	Records []DNSRecordInfo `json:"records"`
	// VerifiedAt is when the verification passed
	VerifiedAt time.Time `json:"verified_at"`
	// By is the member that performed the update
	By string `json:"by"`
	// PublicDNS holds the outcome of the public resolver checks
	PublicDNS []PublicDNSResult `json:"public_dns,omitempty"`
}

// DNSRecordInfo is one DNS record as returned by the provider
type DNSRecordInfo struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Proxied bool   `json:"proxied"`
	TTL     int    `json:"ttl"`
}

// PublicDNSResult is the answer of one public resolver
type PublicDNSResult struct {
	Resolver string   `json:"resolver"`
	Type     string   `json:"type"`
	Answers  []string `json:"answers"`
	// Propagated is true when the expected value is present
	Propagated bool `json:"propagated"`
	// WithinTTL is true when a stale answer may still be a resolver cache artifact
	WithinTTL bool   `json:"within_ttl"`
	Error     string `json:"error,omitempty"`
}

// IntentType enumerates the management operations the control API can request
type IntentType string

const (
	IntentMaintenanceEnable   IntentType = "maintenance_enable"
	IntentMaintenanceDisable  IntentType = "maintenance_disable"
	IntentFailover            IntentType = "failover"
	IntentFailback            IntentType = "failback"
	IntentAutoFailbackEnable  IntentType = "autofailback_enable"
	IntentAutoFailbackDisable IntentType = "autofailback_disable"
	IntentReconcile           IntentType = "reconcile"
	IntentOverrideSet         IntentType = "override_set"
	IntentOverrideClear       IntentType = "override_clear"
)

// Intent is one management request, executed only by the leader with all safety checks
type Intent struct {
	ID        string     `json:"id"`
	Type      IntentType `json:"type"`
	Initiator string     `json:"initiator"`
	Reason    string     `json:"reason,omitempty"`
	// Payload carries intent-specific options, such as the TTL of a maintenance window or the force flag
	Payload   map[string]any `json:"payload,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

// IntentForce reports whether the operator forced an unsafe operation
func (i Intent) IntentForce() bool {
	v, ok := i.Payload["force"].(bool)
	return ok && v
}

// IntentTarget returns the override target of an override intent
func (i Intent) IntentTarget() string {
	v, _ := i.Payload["target"].(string)
	return v
}

// IntentTTLSeconds returns the maintenance TTL in seconds, 0 when unset
func (i Intent) IntentTTLSeconds() int {
	switch v := i.Payload["ttl_seconds"].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return 0
}

// EventRecord is one cluster event, the unit of the event journal and of notifications
type EventRecord struct {
	ID       int64     `json:"id"`
	At       time.Time `json:"at"`
	Type     string    `json:"type"`
	Severity string    `json:"severity"`
	// Message is a short, safe human-readable summary
	Message string `json:"message"`
	// Details carries structured, secret-free context
	Details map[string]any `json:"details,omitempty"`
	By      string         `json:"by,omitempty"`
}

// ClusterInfo describes the coordination cluster for the status API
type ClusterInfo struct {
	QuorumOK bool            `json:"quorum_ok"`
	Members  []ClusterMember `json:"members"`
	Leader   string          `json:"leader"`
}

// ClusterMember is one etcd member
type ClusterMember struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Healthy  bool   `json:"healthy"`
	IsLeader bool   `json:"is_leader"`
	Err      string `json:"error,omitempty"`
}

// NewEtcdStore connects to the etcd cluster and returns a Store
func NewEtcdStore(ctx context.Context, cfg *Config) (*EtcdStore, error) {
	tlsCfg, err := buildEtcdTLS(cfg.Cluster.EtcdTLS)
	if err != nil {
		return nil, err
	}

	client, err := clientv3.New(clientv3.Config{
		Endpoints:   cfg.Cluster.EtcdEndpoints,
		DialTimeout: 5 * time.Second,
		Username:    cfg.Cluster.EtcdUsername,
		Password:    cfg.Cluster.EtcdPassword,
		TLS:         tlsCfg,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create etcd client: %w", err)
	}

	// Fail fast when the cluster is unreachable
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err = client.Status(pingCtx, cfg.Cluster.EtcdEndpoints[0])
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("etcd is unreachable at %s: %w", cfg.Cluster.EtcdEndpoints[0], err)
	}

	// The lease backs the published health views and the leader election session
	leaseTTL := cfg.Cluster.SessionTTLSeconds
	resp, err := client.Grant(ctx, int64(leaseTTL))
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("failed to grant etcd lease: %w", err)
	}

	session, err := concurrency.NewSession(client, concurrency.WithLease(resp.ID), concurrency.WithContext(ctx))
	if err != nil {
		client.Close()
		return nil, fmt.Errorf("failed to create etcd session: %w", err)
	}

	election := concurrency.NewElection(session, path.Join(keys{cfg.Cluster.ID}.prefix, "leader"))
	mutex := concurrency.NewMutex(session, path.Join(keys{cfg.Cluster.ID}.prefix, "lock", "dns-update"))

	return &EtcdStore{
		client:   client,
		session:  session,
		election: election,
		mutex:    mutex,
		k:        keys{cfg.Cluster.ID},
		memberID: cfg.Cluster.MemberID,
	}, nil
}

func buildEtcdTLS(cfg *EtcdTLSConfig) (*tls.Config, error) {
	if cfg == nil {
		return nil, nil
	}
	out := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read etcd CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("etcd CA file %s contains no certificates", cfg.CAFile)
		}
		out.RootCAs = pool
	}
	if cfg.CertFile != "" || cfg.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to load etcd client certificate: %w", err)
		}
		out.Certificates = []tls.Certificate{cert}
	}
	return out, nil
}

// EtcdStore is the etcd-backed implementation of Store
type EtcdStore struct {
	client   *clientv3.Client
	session  *concurrency.Session
	election *concurrency.Election
	mutex    *concurrency.Mutex
	k        keys
	memberID string
}

// Close releases the session and the client
func (s *EtcdStore) Close() error {
	serr := s.session.Close()
	cerr := s.client.Close()
	if serr != nil {
		return serr
	}
	return cerr
}

func (s *EtcdStore) marshal(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (s *EtcdStore) getJSON(ctx context.Context, key string, out any) (bool, error) {
	resp, err := s.client.Get(ctx, key)
	if err != nil {
		return false, err
	}
	if resp.Count == 0 {
		return false, nil
	}
	err = json.Unmarshal(resp.Kvs[0].Value, out)
	if err != nil {
		return false, fmt.Errorf("failed to decode %s: %w", key, err)
	}
	return true, nil
}

func (s *EtcdStore) putJSON(ctx context.Context, key string, v any) error {
	val, err := s.marshal(v)
	if err != nil {
		return err
	}
	_, err = s.client.Put(ctx, key, val)
	return err
}

// PublishView stores the view under a lease bound to this member session
func (s *EtcdStore) PublishView(ctx context.Context, view CheckerView) error {
	if view.CheckerID == "" {
		view.CheckerID = s.memberID
	}
	val, err := s.marshal(view)
	if err != nil {
		return err
	}
	_, err = s.client.Put(ctx, s.k.views(view.TargetID, view.CheckerID), val, clientv3.WithLease(s.session.Lease()))
	return err
}

// Views returns all live views grouped by target
func (s *EtcdStore) Views(ctx context.Context) (map[TargetID]map[string]CheckerView, error) {
	resp, err := s.client.Get(ctx, s.k.viewsPrefix(), clientv3.WithPrefix())
	if err != nil {
		return nil, err
	}
	out := make(map[TargetID]map[string]CheckerView)
	for _, kv := range resp.Kvs {
		// The key layout is <prefix>/health/<target>/<checker>
		parts := strings.Split(strings.TrimPrefix(string(kv.Key), s.k.viewsPrefix()), "/")
		if len(parts) != 2 {
			continue
		}
		var v CheckerView
		err := json.Unmarshal(kv.Value, &v)
		if err != nil {
			continue
		}
		target := TargetID(parts[0])
		if out[target] == nil {
			out[target] = make(map[string]CheckerView)
		}
		out[target][parts[1]] = v
	}
	return out, nil
}

// LoadState returns the persisted state record
func (s *EtcdStore) LoadState(ctx context.Context) (*StateRecord, error) {
	var rec StateRecord
	found, err := s.getJSON(ctx, s.k.state(), &rec)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil //nolint:nilnil
	}
	return &rec, nil
}

// SaveState stores the state record
func (s *EtcdStore) SaveState(ctx context.Context, rec StateRecord) error {
	return s.putJSON(ctx, s.k.state(), rec)
}

// AppendHistory journals a transition under a revision-stamped key
func (s *EtcdStore) AppendHistory(ctx context.Context, tr Transition) error {
	key, err := s.journalKey(ctx, "history")
	if err != nil {
		return err
	}
	return s.putJSON(ctx, key, tr)
}

// History returns up to limit recent transitions, oldest first
func (s *EtcdStore) History(ctx context.Context, limit int) ([]Transition, error) {
	return listFromEtcd[Transition](ctx, s.client, s.k.historyPrefix(), limit)
}

// SetMaintenance stores or clears the maintenance state
func (s *EtcdStore) SetMaintenance(ctx context.Context, m *MaintenanceState) error {
	if m == nil {
		_, err := s.client.Delete(ctx, s.k.maintenance())
		return err
	}
	return s.putJSON(ctx, s.k.maintenance(), m)
}

// Maintenance returns the maintenance state
func (s *EtcdStore) Maintenance(ctx context.Context) (*MaintenanceState, error) {
	var m MaintenanceState
	found, err := s.getJSON(ctx, s.k.maintenance(), &m)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil //nolint:nilnil
	}
	return &m, nil
}

// SetOverride stores or clears the manual override
func (s *EtcdStore) SetOverride(ctx context.Context, o *OverrideState) error {
	if o == nil {
		_, err := s.client.Delete(ctx, s.k.override())
		return err
	}
	return s.putJSON(ctx, s.k.override(), o)
}

// Override returns the manual override
func (s *EtcdStore) Override(ctx context.Context) (*OverrideState, error) {
	var o OverrideState
	found, err := s.getJSON(ctx, s.k.override(), &o)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil //nolint:nilnil
	}
	return &o, nil
}

// SetAutoFailback stores the failback policy with its initiator
func (s *EtcdStore) SetAutoFailback(ctx context.Context, enabled bool, initiator string) error {
	val, err := s.marshal(map[string]any{"enabled": enabled, "initiator": initiator, "at": time.Now().UTC()})
	if err != nil {
		return err
	}
	_, err = s.client.Put(ctx, s.k.autofailback(), val)
	return err
}

// AutoFailback reports whether automatic failback is enabled
func (s *EtcdStore) AutoFailback(ctx context.Context) (bool, error) {
	var m map[string]any
	found, err := s.getJSON(ctx, s.k.autofailback(), &m)
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	v, _ := m["enabled"].(bool)
	return v, nil
}

// SaveDNSLast records the last verified DNS state
func (s *EtcdStore) SaveDNSLast(ctx context.Context, rec DNSLastRecord) error {
	return s.putJSON(ctx, s.k.dnsLast(), rec)
}

// DNSLast returns the last verified DNS state
func (s *EtcdStore) DNSLast(ctx context.Context) (*DNSLastRecord, error) {
	var rec DNSLastRecord
	found, err := s.getJSON(ctx, s.k.dnsLast(), &rec)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil //nolint:nilnil
	}
	return &rec, nil
}

// PushIntent queues a management request
func (s *EtcdStore) PushIntent(ctx context.Context, i Intent) error {
	if i.CreatedAt.IsZero() {
		i.CreatedAt = time.Now().UTC()
	}
	val, err := s.marshal(i)
	if err != nil {
		return err
	}
	_, err = s.client.Put(ctx, s.k.intents()+i.ID, val)
	return err
}

// ConsumeIntents drains the queue, deleting every intent it returns
func (s *EtcdStore) ConsumeIntents(ctx context.Context) ([]Intent, error) {
	resp, err := s.client.Get(ctx, s.k.intents(), clientv3.WithPrefix())
	if err != nil {
		return nil, err
	}
	out := make([]Intent, 0, resp.Count)
	for _, kv := range resp.Kvs {
		var i Intent
		err := json.Unmarshal(kv.Value, &i)
		if err != nil {
			// Delete undecodable intents, a stuck queue must not block the leader
			_, _ = s.client.Delete(ctx, string(kv.Key))
			continue
		}
		out = append(out, i)
	}
	// Order by creation time so the operator sees actions applied in the requested order
	sort.Slice(out, func(a, b int) bool {
		return out[a].CreatedAt.Before(out[b].CreatedAt)
	})
	for _, i := range out {
		_, err := s.client.Delete(ctx, s.k.intents()+i.ID)
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// AppendEvent records a cluster event
func (s *EtcdStore) AppendEvent(ctx context.Context, e EventRecord) error {
	key, err := s.journalKey(ctx, "events")
	if err != nil {
		return err
	}
	// The numeric ID is derived from the key revision stamp
	stamp := path.Base(key)
	if n, err := strconv.ParseInt(strings.SplitN(stamp, "-", 2)[0], 10, 64); err == nil {
		e.ID = n
	}
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	return s.putJSON(ctx, key, e)
}

// Events returns up to limit recent events, oldest first
func (s *EtcdStore) Events(ctx context.Context, limit int) ([]EventRecord, error) {
	return listFromEtcd[EventRecord](ctx, s.client, s.k.eventsPrefix(), limit)
}

// journalKey builds a unique, ascending journal key from the current revision
// The member suffix prevents two writers from colliding on the same revision
func (s *EtcdStore) journalKey(ctx context.Context, kind string) (string, error) {
	resp, err := s.client.Get(ctx, path.Join(s.k.prefix, kind), clientv3.WithPrefix(), clientv3.WithLimit(1))
	if err != nil {
		return "", err
	}
	return path.Join(s.k.prefix, kind, fmt.Sprintf("%019d-%s", resp.Header.Revision, s.memberID)), nil
}

// listFromEtcd reads a journal prefix in key order and keeps only the last limit entries
func listFromEtcd[T any](ctx context.Context, client *clientv3.Client, prefix string, limit int) ([]T, error) {
	if limit <= 0 {
		limit = 100
	}
	resp, err := client.Get(ctx, prefix, clientv3.WithPrefix(), clientv3.WithSort(clientv3.SortByKey, clientv3.SortAscend))
	if err != nil {
		return nil, err
	}
	out := make([]T, 0, resp.Count)
	for _, kv := range resp.Kvs {
		var v T
		err := json.Unmarshal(kv.Value, &v)
		if err != nil {
			continue
		}
		out = append(out, v)
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

// Campaign blocks until this member holds the leader key
func (s *EtcdStore) Campaign(ctx context.Context) error {
	return s.election.Campaign(ctx, s.memberID)
}

// Resign gives up leadership when held
func (s *EtcdStore) Resign(ctx context.Context) error {
	return s.election.Resign(ctx)
}

// IsLeader reports whether this member currently holds the leader key
func (s *EtcdStore) IsLeader(ctx context.Context) (bool, error) {
	leader, err := s.LeaderID(ctx)
	if err != nil {
		return false, err
	}
	return leader == s.memberID, nil
}

// LeaderID returns the value of the leader key
func (s *EtcdStore) LeaderID(ctx context.Context) (string, error) {
	resp, err := s.election.Leader(ctx)
	if err != nil {
		if strings.Contains(err.Error(), "no leader") {
			return "", nil
		}
		return "", err
	}
	return string(resp.Kvs[0].Value), nil
}

// QuorumOK verifies that a working majority of the etcd members answers
func (s *EtcdStore) QuorumOK(ctx context.Context) (bool, error) {
	info, err := s.ClusterInfo(ctx)
	if err != nil {
		return false, err
	}
	return info.QuorumOK, nil
}

// ClusterInfo queries every endpoint for its role and health
func (s *EtcdStore) ClusterInfo(ctx context.Context) (ClusterInfo, error) {
	info := ClusterInfo{}
	statusCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	var leaderID uint64
	healthy := 0
	for _, ep := range s.client.Endpoints() {
		st, err := s.client.Status(statusCtx, ep)
		m := ClusterMember{ID: fmt.Sprintf("%x", st.Header.MemberId), Name: ep}
		if err != nil {
			m.Err = err.Error()
		} else {
			m.Healthy = true
			healthy++
			if st.Leader != 0 && st.Header.MemberId == st.Leader {
				m.IsLeader = true
				leaderID = st.Leader
			}
		}
		info.Members = append(info.Members, m)
	}
	// A majority answers, and at least one answering member reports a known leader
	quorum := healthy*2 > len(s.client.Endpoints()) && healthy > 0 && leaderID != 0
	info.QuorumOK = quorum

	if quorum {
		// Report the Sentinel-level leader, not the raw etcd raft leader
		sentinelLeader, err := s.LeaderID(ctx)
		if err == nil {
			info.Leader = sentinelLeader
		}
	}
	return info, nil
}

// WithDNSLock serializes DNS operations cluster-wide
func (s *EtcdStore) WithDNSLock(ctx context.Context, timeout time.Duration, fn func(ctx context.Context) error) error {
	lockCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	err := s.mutex.Lock(lockCtx)
	if err != nil {
		return fmt.Errorf("failed to acquire the DNS lock within %s: %w", timeout, err)
	}
	defer func() {
		// A lost session releases the lock automatically through the lease
		dctx, dcancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer dcancel()
		_ = s.mutex.Unlock(dctx)
	}()

	// The operation inherits the lock timeout as its own deadline budget
	opCtx, opCancel := context.WithTimeout(ctx, timeout)
	defer opCancel()
	return fn(opCtx)
}
