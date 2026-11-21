package sentinel

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/italypaleale/go-kit/webhook"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// webhookMessageProvider aliases the message interface of the webhook library
type webhookMessageProvider = webhook.MessageProvider

// discardLogger returns a logger that throws everything away
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(discardWriter{}, &slog.HandlerOptions{Level: slog.LevelError + 1}))
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) {
	return len(p), nil
}

// notifierTestConfig builds webhook destinations with injectable senders
func notifierTestConfig(name string, events ...string) NotificationsConfig {
	cooldown := 60
	return NotificationsConfig{
		CooldownSeconds: cooldown,
		Webhooks: []NotificationWebhook{
			{
				Name:   name,
				URL:    "http://127.0.0.1:1/hook",
				Format: "plain",
				Events: events,
			},
		},
	}
}

// TestNotifierDedupSuppressesRepeats checks the cooldown window for non-critical events
func TestNotifierDedupSuppressesRepeats(t *testing.T) {
	ncfg := notifierTestConfig("ops")
	notif, err := NewNotifier(&ncfg, discardLogger())
	require.NoError(t, err)
	require.NotNil(t, notif)

	sent := make(chan string, 8)
	notif.webhooks[0].send = func(ctx context.Context, msg webhookMessageProvider) error {
		sent <- "delivered"
		return nil
	}

	ctx := context.Background()
	nctx := NotificationContext{Time: time.Now().UTC(), Event: EventPrimaryDegraded, Reason: "first"}

	notif.dispatch(ctx, nctx, "degraded")
	select {
	case <-sent:
	case <-time.After(time.Second):
		t.Fatal("first notification was not delivered")
	}

	// A repeat within the cooldown is suppressed
	notif.dispatch(ctx, nctx, "degraded")
	select {
	case <-sent:
		t.Fatal("duplicate notification was delivered")
	case <-time.After(50 * time.Millisecond):
	}
}

// TestNotifierCriticalBypassesCooldown ensures critical events are never suppressed
func TestNotifierCriticalBypassesCooldown(t *testing.T) {
	ncfg := notifierTestConfig("ops")
	notif, err := NewNotifier(&ncfg, discardLogger())
	require.NoError(t, err)

	sent := make(chan string, 8)
	notif.webhooks[0].send = func(ctx context.Context, msg webhookMessageProvider) error {
		sent <- "delivered"
		return nil
	}

	ctx := context.Background()
	nctx := NotificationContext{Time: time.Now().UTC(), Event: EventQuorumLost, Reason: "partition"}

	notif.dispatch(ctx, nctx, "quorum")
	notif.dispatch(ctx, nctx, "quorum")

	count := 0
	deadline := time.After(time.Second)
	for count < 2 {
		select {
		case <-sent:
			count++
		case <-deadline:
			t.Fatalf("expected 2 deliveries, got %d", count)
		}
	}
}

// TestNotifierEventFilter checks the per-destination event filter
func TestNotifierEventFilter(t *testing.T) {
	ncfg := notifierTestConfig("ops", EventFailoverCompleted)
	notif, err := NewNotifier(&ncfg, discardLogger())
	require.NoError(t, err)

	sent := make(chan string, 8)
	notif.webhooks[0].send = func(ctx context.Context, msg webhookMessageProvider) error {
		sent <- "delivered"
		return nil
	}

	ctx := context.Background()
	notif.dispatch(ctx, NotificationContext{Time: time.Now().UTC(), Event: EventPrimaryDegraded}, "")
	notif.dispatch(ctx, NotificationContext{Time: time.Now().UTC(), Event: EventFailoverCompleted}, "")

	got := 0
	deadline := time.After(time.Second)
	for {
		select {
		case <-sent:
			got++
		case <-deadline:
			assert.Equal(t, 1, got, "only the subscribed event must be delivered")
			return
		}
	}
}

// TestNotifierMessageRendering checks the message body carries the required context
func TestNotifierMessageRendering(t *testing.T) {
	nctx := NotificationContext{
		Time:         time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC),
		Event:        EventFailoverCompleted,
		State:        string(StateStandbyActive),
		PrimaryState: "down",
		StandbyState: "serving",
		CurrentDNS:   "points to standby",
		Leader:       "ru3",
		Reason:       "confirmed outage",
	}
	title := nctx.RenderTitle()
	body := nctx.RenderMessage()
	assert.Contains(t, title, EventFailoverCompleted)
	assert.Contains(t, body, "State: STANDBY_ACTIVE")
	assert.Contains(t, body, "Leader: ru3")
	assert.Contains(t, body, "Reason: confirmed outage")
	assert.Contains(t, body, "DNS: points to standby")

	// The adapter must implement the webhook message interfaces
	msg := notificationMessage{ctx: nctx}
	plain, err := msg.GetPlainMessage()
	require.NoError(t, err)
	assert.Contains(t, plain, title)
	tg, err := msg.GetTelegramMessage()
	require.NoError(t, err)
	assert.Contains(t, tg.Text, body)
}

// TestEventCatalog verifies severities and the bypass list
func TestEventCatalog(t *testing.T) {
	assert.Equal(t, SeverityCritical, Severity(EventPrimaryDown))
	assert.Equal(t, SeverityInfo, Severity(EventFailoverCompleted))
	assert.True(t, BypassesCooldown(EventBothUnhealthy))
	assert.False(t, BypassesCooldown(EventPrimaryDegraded))
	assert.True(t, ValidEventName(EventQuorumLost))
	assert.False(t, ValidEventName("made_up_event"))
}
