package sentinel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/italypaleale/ddup/pkg/dns"
)

// RecordLister reads the current records of a domain through the provider API
// The Cloudflare provider implements it, the fake in tests does too
type RecordLister interface {
	ListRecords(ctx context.Context, domain string) ([]dns.CloudflareRecord, error)
}

// PublicResolver queries a public DNS resolver for A or AAAA answers
type PublicResolver interface {
	// Lookup returns the answer set of the record type at the resolver
	Lookup(ctx context.Context, resolver, recordType, name string) ([]string, error)
}

// DNSManager performs verified, idempotent DNS switches through the ddup provider
type DNSManager struct {
	provider dns.Provider
	lister   RecordLister
	resolver PublicResolver
	cfg      *Config
	metrics  *Metrics
	// clock is replaceable in tests
	clock func() time.Time
}

// NewDNSManager wires the manager over a provider
// The provider must also implement RecordLister for post-update verification
func NewDNSManager(provider dns.Provider, resolver PublicResolver, cfg *Config, metrics *Metrics) (*DNSManager, error) {
	lister, ok := provider.(RecordLister)
	if !ok {
		return nil, errors.New("DNS provider does not implement record listing, post-update verification is mandatory and cannot be skipped")
	}
	return &DNSManager{
		provider: provider,
		lister:   lister,
		resolver: resolver,
		cfg:      cfg,
		metrics:  metrics,
		clock:    func() time.Time { return time.Now().UTC() },
	}, nil
}

// SwitchError distinguishes the outcomes of a switch
type SwitchError struct {
	// Partial is true when some records updated and others did not, such as A switched but AAAA did not
	Partial bool
	// Unknown is true when the result of the provider call is not determined, such as after a timeout
	Unknown bool
	Detail  string
}

// Error implements error
func (e *SwitchError) Error() string {
	switch {
	case e.Partial:
		return "partial DNS switch: " + e.Detail
	case e.Unknown:
		return "DNS switch result unknown: " + e.Detail
	}
	return "DNS switch failed: " + e.Detail
}

// desiredTargets builds the target record set for a target server
func (m *DNSManager) desiredTargets(t TargetID) ([]dns.Target, error) {
	tc, err := m.targetConfig(t)
	if err != nil {
		return nil, err
	}
	var out []dns.Target
	if *m.cfg.Cloudflare.ManageA {
		out = append(out, dns.Target{Type: "A", Value: tc.IP})
	}
	if *m.cfg.Cloudflare.ManageAAAA && tc.IPv6 != "" {
		out = append(out, dns.Target{Type: "AAAA", Value: tc.IPv6})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no records to manage for target %s", t)
	}
	return out, nil
}

func (m *DNSManager) targetConfig(t TargetID) (*TargetConfig, error) {
	switch t {
	case TargetPrimary:
		return &m.cfg.Targets.Primary, nil
	case TargetStandby:
		return &m.cfg.Targets.Standby, nil
	}
	return nil, fmt.Errorf("unknown target %q", t)
}

// Switch points the record name at the target and verifies the outcome through the provider API and public resolvers
// The operation is idempotent: an already-correct configuration is detected and confirmed without changes
// Every retry is preceded by a reconciliation read, so an update that actually applied is never blindly repeated
func (m *DNSManager) Switch(ctx context.Context, t TargetID, by string) (DNSLastRecord, error) {
	targets, err := m.desiredTargets(t)
	if err != nil {
		return DNSLastRecord{}, err
	}

	attempts := m.cfg.DNSOperation.RetryAttempts
	backoff := time.Duration(m.cfg.DNSOperation.RetryBackoffSeconds) * time.Second

	var switchErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		_, switchErr = m.provider.UpdateRecords(ctx, m.cfg.Cloudflare.RecordName, m.cfg.Cloudflare.TTL, targets)
		if switchErr == nil {
			break
		}

		// Reconcile before any retry: the failed call may have applied the change after all
		applied, aerr := m.recordsMatch(ctx, targets)
		if aerr == nil && applied {
			switchErr = nil
			break
		}
		if aerr != nil {
			switchErr = fmt.Errorf("update failed (%v) and verification also failed: %w", switchErr, aerr)
			break
		}

		if attempt < attempts {
			wait := timerOrContext(ctx, backoff)
			if wait == nil {
				switchErr = ctx.Err()
				break
			}
		}
	}

	m.metrics.RecordDNSUpdate(switchErr)
	if switchErr != nil {
		return DNSLastRecord{}, wrapSwitchError(switchErr, targets)
	}

	// Verify the final state through the provider API
	match, records, err := m.verifyRecords(ctx, targets)
	if err != nil {
		return DNSLastRecord{}, &SwitchError{Unknown: true, Detail: fmt.Sprintf("post-update verification failed: %v", err)}
	}
	if !match {
		partial := m.isPartialMatch(targets, records)
		return DNSLastRecord{}, &SwitchError{Partial: partial, Detail: m.mismatchDetail(targets, records)}
	}

	// Check public resolution, stale caches within the TTL are expected and documented
	public := m.checkPublicDNS(ctx, targets)

	rec := DNSLastRecord{
		Target:     string(t),
		Records:    toRecordInfos(records),
		VerifiedAt: m.clock(),
		By:         by,
		PublicDNS:  public,
	}
	return rec, nil
}

// timerOrContext waits for the backoff, returning nil when the context ends first
func timerOrContext(ctx context.Context, d time.Duration) <-chan time.Time {
	timer := time.NewTimer(d)
	select {
	case <-ctx.Done():
		timer.Stop()
		return nil
	case <-timer.C:
		return timer.C
	}
}

// Current returns the records currently published at the provider
func (m *DNSManager) Current(ctx context.Context) ([]DNSRecordInfo, error) {
	records, err := m.lister.ListRecords(ctx, m.cfg.Cloudflare.RecordName)
	if err != nil {
		return nil, err
	}
	return toRecordInfos(records), nil
}

// DetectDrift compares the actual provider state with the expected target
// It returns true with a detail string when the provider state does not match
func (m *DNSManager) DetectDrift(ctx context.Context, t TargetID) (bool, string, error) {
	if t == "" {
		return false, "", nil
	}
	targets, err := m.desiredTargets(TargetID(t))
	if err != nil {
		return false, "", err
	}
	match, records, err := m.verifyRecords(ctx, targets)
	if err != nil {
		return false, "", err
	}
	if match {
		return false, "", nil
	}
	return true, m.mismatchDetail(targets, records), nil
}

// recordsMatch reports whether the provider currently publishes exactly the desired records
func (m *DNSManager) recordsMatch(ctx context.Context, targets []dns.Target) (bool, error) {
	match, _, err := m.verifyRecords(ctx, targets)
	return match, err
}

// verifyRecords returns whether the provider state matches, together with the actual records
func (m *DNSManager) verifyRecords(ctx context.Context, targets []dns.Target) (bool, []dns.CloudflareRecord, error) {
	records, err := m.lister.ListRecords(ctx, m.cfg.Cloudflare.RecordName)
	if err != nil {
		return false, nil, err
	}

	var wantA, wantAAAA []string
	for _, t := range targets {
		switch t.Type {
		case "A":
			wantA = append(wantA, t.Value)
		case "AAAA":
			wantAAAA = append(wantAAAA, t.Value)
		}
	}

	gotA := contentsOfType(records, "A")
	gotAAAA := contentsOfType(records, "AAAA")

	sort.Strings(wantA)
	sort.Strings(wantAAAA)
	sort.Strings(gotA)
	sort.Strings(gotAAAA)

	match := equalStrings(wantA, gotA) && equalStrings(wantAAAA, gotAAAA)
	return match, records, nil
}

// isPartialMatch reports whether at least one desired record type matches while another does not
func (m *DNSManager) isPartialMatch(targets []dns.Target, records []dns.CloudflareRecord) bool {
	var wantA, wantAAAA, gotA, gotAAAA []string
	for _, t := range targets {
		if t.Type == "A" {
			wantA = append(wantA, t.Value)
		}
		if t.Type == "AAAA" {
			wantAAAA = append(wantAAAA, t.Value)
		}
	}
	gotA = contentsOfType(records, "A")
	gotAAAA = contentsOfType(records, "AAAA")

	aOK := equalStrings(sortCopy(wantA), sortCopy(gotA))
	aaaaOK := equalStrings(sortCopy(wantAAAA), sortCopy(gotAAAA))
	return aOK != aaaaOK
}

// mismatchDetail renders the expected versus actual difference
func (m *DNSManager) mismatchDetail(targets []dns.Target, records []dns.CloudflareRecord) string {
	var want []string
	for _, t := range targets {
		want = append(want, t.Type+"="+t.Value)
	}
	var got []string
	for _, r := range records {
		got = append(got, r.Type+"="+r.Content)
	}
	return fmt.Sprintf("expected [%s], actual [%s]", strings.Join(want, ", "), strings.Join(got, ", "))
}

// checkPublicDNS queries the configured public resolvers for the desired answers
func (m *DNSManager) checkPublicDNS(ctx context.Context, targets []dns.Target) []PublicDNSResult {
	if m.resolver == nil || len(m.cfg.Cloudflare.PublicDNSResolvers) == 0 {
		return nil
	}
	var out []PublicDNSResult
	for _, resolver := range m.cfg.Cloudflare.PublicDNSResolvers {
		for _, t := range targets {
			pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			answers, err := m.resolver.Lookup(pctx, resolver, t.Type, m.cfg.Cloudflare.RecordName)
			cancel()
			result := PublicDNSResult{
				Resolver: resolver,
				Type:     t.Type,
				Answers:  answers,
			}
			if err != nil {
				result.Error = err.Error()
			} else {
				for _, a := range answers {
					if a == t.Value {
						result.Propagated = true
						break
					}
				}
				// A stale answer is expected while resolvers honor the old TTL
				result.WithinTTL = !result.Propagated
			}
			out = append(out, result)
		}
	}
	return out
}

// wrapSwitchError classifies a provider failure for the caller
func wrapSwitchError(err error, targets []dns.Target) error {
	if err == nil {
		return nil
	}
	var se *SwitchError
	if errors.As(err, &se) {
		return se
	}
	// Context deadlines leave the result undetermined: the provider may have applied some changes
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return &SwitchError{Unknown: true, Detail: err.Error()}
	}
	return &SwitchError{Detail: err.Error()}
}

// toRecordInfos maps provider records to the persisted representation
func toRecordInfos(records []dns.CloudflareRecord) []DNSRecordInfo {
	out := make([]DNSRecordInfo, 0, len(records))
	for _, r := range records {
		out = append(out, DNSRecordInfo{
			ID:      r.ID,
			Type:    r.Type,
			Content: r.Content,
			Proxied: r.Proxied,
			TTL:     r.TTL,
		})
	}
	return out
}

func contentsOfType(records []dns.CloudflareRecord, recordType string) []string {
	var out []string
	for _, r := range records {
		if r.Type == recordType {
			out = append(out, r.Content)
		}
	}
	return out
}

func sortCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ParseDNSLast renders a DNSLastRecord from its JSON form, used by the control API
func ParseDNSLast(data []byte) (*DNSLastRecord, error) {
	var rec DNSLastRecord
	err := json.Unmarshal(data, &rec)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}
