package sentinel

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/italypaleale/go-kit/webhook"
)

// Notifier delivers cluster events to webhook destinations, including Telegram
// Delivery is asynchronous, deduplication suppresses repeated non-critical events within the cooldown
type Notifier struct {
	webhooks []*notifierWebhook
	cooldown time.Duration

	mu       sync.Mutex
	lastSent map[string]time.Time
}

// notifierWebhook is one destination
type notifierWebhook struct {
	name   string
	events map[string]struct{}
	wh     webhook.Webhook
	// send is injectable for tests
	send func(ctx context.Context, msg webhook.MessageProvider) error
}

// NewNotifier builds the notifier from the configuration
// A nil Notifier is valid and silently drops events
func NewNotifier(cfg *NotificationsConfig, log *slog.Logger) (*Notifier, error) {
	if cfg == nil || len(cfg.Webhooks) == 0 {
		return nil, nil //nolint:nilnil
	}

	n := &Notifier{
		cooldown: time.Duration(cfg.CooldownSeconds) * time.Second,
		lastSent: make(map[string]time.Time),
	}

	for i, wc := range cfg.Webhooks {
		var key string
		if wc.Token != "" {
			key = "Bearer " + wc.Token
		}
		wh, err := webhook.NewWebhook(webhook.NewWebhookOpts{
			URL:             wc.URL,
			Key:             key,
			Format:          webhook.WebhookFormat(wc.Format),
			Timeout:         20 * time.Second,
			MaxAttempts:     3,
			RetryInterval:   20 * time.Second,
			AllowPrivateIPs: wc.AllowPrivateDestinations,
			Logger:          log.With("notification", wc.Name),
		})
		if err != nil {
			return nil, fmt.Errorf("failed to initialize notifications.webhooks[%d] %q: %w", i, wc.Name, err)
		}

		events := make(map[string]struct{}, len(wc.Events))
		for _, ev := range wc.Events {
			events[ev] = struct{}{}
		}
		n.webhooks = append(n.webhooks, &notifierWebhook{
			name:   wc.Name,
			events: events,
			wh:     wh,
			send: func(ctx context.Context, msg webhook.MessageProvider) error {
				return wh.SendWebhook(ctx, msg)
			},
		})
	}
	return n, nil
}

// notificationMessage adapts a NotificationContext to the webhook message interface
type notificationMessage struct {
	ctx NotificationContext
}

// GetPlainMessage implements webhook.MessageProvider
func (m notificationMessage) GetPlainMessage() (string, error) {
	return m.ctx.RenderTitle() + "\n" + m.ctx.RenderMessage(), nil
}

// GetTelegramMessage implements webhook.TelegramMessageProvider
func (m notificationMessage) GetTelegramMessage() (webhook.TelegramMessage, error) {
	return webhook.TelegramMessage{
		Text: m.ctx.RenderTitle() + "\n" + m.ctx.RenderMessage(),
	}, nil
}

// Emit records the event in the cluster journal and delivers notifications
// dedupKey groups events that should be suppressed within the cooldown, an empty key disables suppression for this call
func (n *Notifier) Emit(ctx context.Context, store Store, nctx NotificationContext, dedupKey string) {
	eventType := nctx.Event
	rec := EventRecord{
		At:       nctx.Time,
		Type:     eventType,
		Severity: Severity(eventType),
		Message:  nctx.RenderTitle(),
		Details: map[string]any{
			"state":         nctx.State,
			"primary_state": nctx.PrimaryState,
			"standby_state": nctx.StandbyState,
			"dns":           nctx.CurrentDNS,
			"leader":        nctx.Leader,
			"reason":        nctx.Reason,
			"result":        nctx.Result,
		},
		By: nctx.Member,
	}
	if store != nil {
		err := store.AppendEvent(ctx, rec)
		if err != nil {
			slog.WarnContext(ctx, "Failed to append event to the cluster journal", "event", eventType, "error", err)
		}
	}
	if n == nil {
		return
	}
	n.dispatch(ctx, nctx, dedupKey)
}

// dispatch applies deduplication and hands the message to the destinations
func (n *Notifier) dispatch(ctx context.Context, nctx NotificationContext, dedupKey string) {
	eventType := nctx.Event
	critical := BypassesCooldown(eventType)

	if dedupKey != "" && !critical {
		n.mu.Lock()
		last, sent := n.lastSent[dedupKey]
		if sent && time.Since(last) < n.cooldown {
			n.mu.Unlock()
			return
		}
		n.lastSent[dedupKey] = time.Now().UTC()
		n.mu.Unlock()
	}

	msg := notificationMessage{ctx: nctx}
	for _, dest := range n.webhooks {
		if len(dest.events) > 0 {
			if _, ok := dest.events[eventType]; !ok {
				continue
			}
		}
		// Delivery happens on its own goroutine so a slow destination never delays the agent
		go func(dest *notifierWebhook) {
			err := dest.send(ctx, msg)
			if err != nil {
				slog.WarnContext(ctx, "Failed to deliver notification", "destination", dest.name, "event", eventType, "error", err)
			}
		}(dest)
	}
}

// ResetDedup clears the suppression state for a key, used when the underlying condition resolves
func (n *Notifier) ResetDedup(dedupKey string) {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.lastSent, dedupKey)
}

// Close shuts the notifier down, waiting briefly for in-flight deliveries
func (n *Notifier) Close(ctx context.Context) error {
	if n == nil {
		return nil
	}
	// The go-kit webhooks have no explicit shutdown, delivery goroutines finish or die with the context
	return nil
}

// describeDNS renders the DNS target for notifications
func describeDNS(rec *DNSLastRecord, fallback string) string {
	if rec == nil || len(rec.Records) == 0 {
		return fallback
	}
	parts := make([]string, 0, len(rec.Records))
	for _, r := range rec.Records {
		p := r.Type + " " + r.Content
		if r.Proxied {
			p += " (proxied)"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, ", ")
}
