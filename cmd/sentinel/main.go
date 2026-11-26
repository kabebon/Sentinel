package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/italypaleale/go-kit/signals"

	"github.com/italypaleale/ddup/pkg/config"
	"github.com/italypaleale/ddup/pkg/dns"
	"github.com/italypaleale/ddup/pkg/sentinel"
)

func main() {
	initLogger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	// Load the configuration
	cfg := sentinel.Get()
	err := sentinel.LoadConfig(cfg)
	if err != nil {
		initLogger.Error("Failed to load configuration", "error", err)
		os.Exit(1)
	}

	err = cfg.Validate()
	if err != nil {
		initLogger.Error("Invalid configuration", "error", err)
		os.Exit(1)
	}

	// Build the application logger
	log := newLogger(cfg.Logs)
	slog.SetDefault(log)

	log.Info("Starting Sentinel", "member", cfg.Cluster.MemberID, "role", cfg.Cluster.Role, "cluster", cfg.Cluster.ID)

	ctx := signals.SignalContext(context.Background())

	// Connect to the coordination cluster
	store, err := sentinel.NewEtcdStore(ctx, cfg)
	if err != nil {
		log.Error("Failed to connect to the coordination cluster", "error", err)
		os.Exit(1)
	}
	defer store.Close()

	// Restore or create the state machine
	fsm, err := newStateMachine(ctx, cfg, store)
	if err != nil {
		log.Error("Failed to initialize the state machine", "error", err)
		os.Exit(1)
	}

	// Build the DNS manager over the Cloudflare provider
	// A witness performs no DNS operations and may run without any Cloudflare credentials
	var dnsMgr *sentinel.DNSManager
	if cfg.Cluster.Role != "witness" {
		dnsMgr, err = newDNSManager(cfg)
		if err != nil {
			log.Error("Failed to initialize the DNS manager", "error", err)
			os.Exit(1)
		}
	}

	// Notifications
	notif, err := sentinel.NewNotifier(&cfg.Notifications, log)
	if err != nil {
		log.Error("Failed to initialize notifications", "error", err)
		os.Exit(1)
	}

	metrics := sentinel.NewMetrics()

	agent := sentinel.NewAgent(cfg, store, fsm, dnsMgr, notif, metrics, log)

	// The control API runs alongside the agent
	if cfg.ControlAPI.Enabled {
		go func() {
			api := sentinel.NewControlAPI(cfg, store, fsm, dnsMgr, metrics, log)
			err := api.Start(ctx)
			if err != nil {
				log.Error("Control API stopped", "error", err)
			}
		}()
	}

	// The metrics endpoint runs alongside the agent
	if cfg.Metrics.Enabled {
		go func() {
			err := sentinel.ServeMetrics(ctx, cfg.Metrics.Listen, metrics)
			if err != nil {
				log.Error("Metrics endpoint stopped", "error", err)
			}
		}()
	}

	err = agent.Run(ctx)
	if err != nil && ctx.Err() == nil {
		log.Error("Agent stopped", "error", err)
		os.Exit(1)
	}
	log.Info("Sentinel stopped")
}

// newStateMachine restores the persisted state or starts a fresh machine
func newStateMachine(ctx context.Context, cfg *sentinel.Config, store sentinel.Store) (*sentinel.Machine, error) {
	persist := func(rec sentinel.StateRecord) error {
		return store.SaveState(ctx, rec)
	}
	history := func(tr sentinel.Transition) error {
		return store.AppendHistory(ctx, tr)
	}
	fsm, err := sentinel.NewMachine(sentinel.StatePrimaryActive, cfg.PostSwitchCooldown(), persist, history)
	if err != nil {
		return nil, err
	}
	rec, err := store.LoadState(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load the persisted state: %w", err)
	}
	if rec != nil {
		err = fsm.Restore(*rec)
		if err != nil {
			return nil, err
		}
	}
	return fsm, nil
}

// newDNSManager builds the Cloudflare-backed DNS manager
func newDNSManager(cfg *sentinel.Config) (*sentinel.DNSManager, error) {
	providerCfg := &config.CloudflareConfig{
		APIToken:   cfg.Cloudflare.APIToken,
		ZoneID:     cfg.Cloudflare.ZoneID,
		APIBaseURL: cfg.Cloudflare.APIBaseURL,
	}
	provider, err := dns.NewCloudflareProvider("sentinel", providerCfg, nil)
	if err != nil {
		return nil, err
	}
	resolver := sentinel.NewNetResolver(cfg.Cloudflare.PublicDNSResolvers)
	return sentinel.NewDNSManager(provider, resolver, cfg, nil)
}

// newLogger builds the application logger from the configuration
func newLogger(cfg sentinel.LogsConfig) *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(cfg.Level) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	var handler slog.Handler = slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	if cfg.JSON {
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: level})
	}
	return slog.New(handler)
}
