package sentinel

import (
	"fmt"
	"strings"
	"time"
)

// Sentinel event types, covering the notification matrix of the technical specification
const (
	EventPrimaryDegraded       = "primary_degraded"
	EventPrimaryDown           = "primary_down"
	EventStandbyDown           = "standby_down"
	EventFailoverStarted       = "failover_started"
	EventFailoverCompleted     = "failover_completed"
	EventFailoverFailed        = "failover_failed"
	EventAAAAMismatch          = "aaaa_mismatch"
	EventPrimaryRecovered      = "primary_recovered"
	EventRecoveryPeriodStarted = "recovery_period_started"
	EventFailbackCompleted     = "failback_completed"
	EventMaintenanceEnabled    = "maintenance_enabled"
	EventMaintenanceDisabled   = "maintenance_disabled"
	EventQuorumLost            = "quorum_lost"
	EventLeaderChanged         = "leader_changed"
	EventNonLeaderDNSAttempt   = "non_leader_dns_attempt"
	EventExternalDrift         = "external_drift"
	EventBothUnhealthy         = "both_unhealthy"
	EventManualOverrideSet     = "manual_override_set"
	EventManualOverrideCleared = "manual_override_cleared"
	EventManualFailover        = "manual_failover"
	EventManualFailback        = "manual_failback"
	EventAutoFailbackChanged   = "autofailback_changed"
	EventDisagreement          = "checker_disagreement"
)

// severity levels of events
const (
	SeverityInfo     = "info"
	SeverityWarning  = "warning"
	SeverityCritical = "critical"
)

// eventMeta describes an event type
type eventMeta struct {
	severity string
	// critical marks events that bypass the notification cooldown
	critical bool
}

// eventCatalog holds the severity of every event type
var eventCatalog = map[string]eventMeta{
	EventPrimaryDegraded:       {severity: SeverityWarning},
	EventPrimaryDown:           {severity: SeverityCritical},
	EventStandbyDown:           {severity: SeverityCritical},
	EventFailoverStarted:       {severity: SeverityWarning},
	EventFailoverCompleted:     {severity: SeverityInfo},
	EventFailoverFailed:        {severity: SeverityCritical},
	EventAAAAMismatch:          {severity: SeverityCritical, critical: true},
	EventPrimaryRecovered:      {severity: SeverityInfo},
	EventRecoveryPeriodStarted: {severity: SeverityInfo},
	EventFailbackCompleted:     {severity: SeverityInfo},
	EventMaintenanceEnabled:    {severity: SeverityInfo},
	EventMaintenanceDisabled:   {severity: SeverityInfo},
	EventQuorumLost:            {severity: SeverityCritical, critical: true},
	EventLeaderChanged:         {severity: SeverityInfo},
	EventNonLeaderDNSAttempt:   {severity: SeverityCritical, critical: true},
	EventExternalDrift:         {severity: SeverityWarning},
	EventBothUnhealthy:         {severity: SeverityCritical, critical: true},
	EventManualOverrideSet:     {severity: SeverityWarning},
	EventManualOverrideCleared: {severity: SeverityInfo},
	EventManualFailover:        {severity: SeverityWarning},
	EventManualFailback:        {severity: SeverityWarning},
	EventAutoFailbackChanged:   {severity: SeverityInfo},
	EventDisagreement:          {severity: SeverityWarning},
}

// Severity returns the severity of an event type, unknown types are warnings
func Severity(eventType string) string {
	if m, ok := eventCatalog[eventType]; ok {
		return m.severity
	}
	return SeverityWarning
}

// BypassesCooldown reports whether repeated notifications of this type are never suppressed
func BypassesCooldown(eventType string) bool {
	if m, ok := eventCatalog[eventType]; ok {
		return m.critical
	}
	return false
}

// ValidEventName reports whether the event name is known to the catalog
func ValidEventName(name string) bool {
	_, ok := eventCatalog[name]
	return ok
}

// NotificationContext carries the cluster snapshot rendered into every message
type NotificationContext struct {
	Time         time.Time `json:"time"`
	Event        string    `json:"event"`
	State        string    `json:"state"`
	PrimaryState string    `json:"primary_state"`
	StandbyState string    `json:"standby_state"`
	CurrentDNS   string    `json:"current_dns"`
	Leader       string    `json:"leader"`
	Member       string    `json:"member"`
	Reason       string    `json:"reason,omitempty"`
	Result       string    `json:"result,omitempty"`
}

// RenderMessage builds the plain-text notification body
func (n NotificationContext) RenderMessage() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Sentinel %s\n", n.Event)
	fmt.Fprintf(&b, "Time: %s\n", n.Time.UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "State: %s\n", n.State)
	fmt.Fprintf(&b, "Primary (%s)\n", n.PrimaryState)
	fmt.Fprintf(&b, "Standby (%s)\n", n.StandbyState)
	fmt.Fprintf(&b, "DNS: %s\n", n.CurrentDNS)
	fmt.Fprintf(&b, "Leader: %s\n", n.Leader)
	if n.Reason != "" {
		fmt.Fprintf(&b, "Reason: %s\n", n.Reason)
	}
	if n.Result != "" {
		fmt.Fprintf(&b, "Result: %s\n", n.Result)
	}
	return strings.TrimRight(b.String(), "\n")
}

// RenderTitle builds the short notification title
func (n NotificationContext) RenderTitle() string {
	t := "Sentinel: " + n.Event
	if n.Reason != "" {
		trimmed := n.Reason
		if len(trimmed) > 80 {
			trimmed = trimmed[:80]
		}
		t += " - " + trimmed
	}
	return t
}
