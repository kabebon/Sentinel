package sentinel

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// ControlAPI is the management HTTP API of the Sentinel agent
// It exposes the cluster status everywhere and accepts management intents that only the leader executes
// Every state-changing request requires a Bearer token, and the API fails closed when no token is configured
type ControlAPI struct {
	cfg     *Config
	store   Store
	fsm     *Machine
	dnsMgr  *DNSManager
	metrics *Metrics
	log     *slog.Logger

	srv *http.Server

	mu       sync.Mutex
	lastPost map[string]time.Time
}

// NewControlAPI builds the API server
func NewControlAPI(cfg *Config, store Store, fsm *Machine, dnsMgr *DNSManager, metrics *Metrics, log *slog.Logger) *ControlAPI {
	return &ControlAPI{
		cfg:      cfg,
		store:    store,
		fsm:      fsm,
		dnsMgr:   dnsMgr,
		metrics:  metrics,
		log:      log.With("component", "controlapi"),
		lastPost: make(map[string]time.Time),
	}
}

// Start runs the HTTP server, blocking until the context is canceled
func (c *ControlAPI) Start(ctx context.Context) error {
	mux := http.NewServeMux()

	// The embedded dashboard is static and needs no secrets
	dashboard := webuiHandler()
	mux.HandleFunc("GET /{$}", dashboard)
	mux.HandleFunc("GET /ui", dashboard)
	mux.HandleFunc("GET /ui/", dashboard)

	// Liveness is the only unauthenticated API endpoint and reveals no configuration
	mux.HandleFunc("GET /api/health", c.handleHealth)

	// Read endpoints
	mux.HandleFunc("GET /api/status", c.auth(c.handleStatus))
	mux.HandleFunc("GET /api/cluster", c.auth(c.handleCluster))
	mux.HandleFunc("GET /api/events", c.auth(c.handleEvents))
	mux.HandleFunc("GET /api/dns", c.auth(c.handleDNS))

	// Management endpoints, they queue intents for the leader
	mux.HandleFunc("POST /api/maintenance/enable", c.auth(c.rateLimit(c.handleMaintenanceEnable)))
	mux.HandleFunc("POST /api/maintenance/disable", c.auth(c.rateLimit(c.handleMaintenanceDisable)))
	mux.HandleFunc("POST /api/failover", c.auth(c.rateLimit(c.handleFailover)))
	mux.HandleFunc("POST /api/failback", c.auth(c.rateLimit(c.handleFailback)))
	mux.HandleFunc("POST /api/auto-failback/enable", c.auth(c.rateLimit(c.handleAutoFailbackEnable)))
	mux.HandleFunc("POST /api/auto-failback/disable", c.auth(c.rateLimit(c.handleAutoFailbackDisable)))
	mux.HandleFunc("POST /api/override", c.auth(c.rateLimit(c.handleOverrideSet)))
	mux.HandleFunc("POST /api/override/clear", c.auth(c.rateLimit(c.handleOverrideClear)))
	mux.HandleFunc("POST /api/reconcile", c.auth(c.rateLimit(c.handleReconcile)))

	c.srv = &http.Server{
		Addr:              c.cfg.ControlAPI.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		err := c.srv.ListenAndServe()
		if err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	c.log.Info("Control API listening", "address", c.cfg.ControlAPI.Listen)

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return c.srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}

// auth requires a valid Bearer token on every endpoint except the liveness check
func (c *ControlAPI) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := c.cfg.ControlAPI.AuthToken
		if token == "" {
			// Fail closed: without a configured token the management API is unusable
			c.writeError(w, http.StatusServiceUnavailable, "management API is disabled because no auth token is configured")
			return
		}
		got := r.Header.Get("Authorization")
		const prefix = "Bearer "
		if len(got) <= len(prefix) || got[:len(prefix)] != prefix {
			c.writeError(w, http.StatusUnauthorized, "missing or malformed Authorization header")
			return
		}
		if subtle.ConstantTimeCompare([]byte(got[len(prefix):]), []byte(token)) != 1 {
			c.writeError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		next(w, r)
	}
}

// rateLimit enforces the minimum interval between state-changing requests per path and client
func (c *ControlAPI) rateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		minInterval := time.Duration(c.cfg.ControlAPI.PostRateLimitSeconds) * time.Second
		key := r.RemoteAddr + "|" + r.URL.Path
		client, _, err := net.SplitHostPort(r.RemoteAddr)
		if err == nil {
			key = client + "|" + r.URL.Path
		}

		c.mu.Lock()
		last, ok := c.lastPost[key]
		now := time.Now()
		if ok && now.Sub(last) < minInterval {
			c.mu.Unlock()
			c.writeError(w, http.StatusTooManyRequests, "rate limit exceeded, retry later")
			return
		}
		c.lastPost[key] = now
		c.mu.Unlock()

		next(w, r)
	}
}

// audit records a management request in the cluster journal
func (c *ControlAPI) audit(ctx context.Context, action, initiator, reason string) {
	c.log.Info("Management request", "action", action, "initiator", initiator)
	if c.store == nil {
		return
	}
	err := c.store.AppendEvent(ctx, EventRecord{
		At:       time.Now().UTC(),
		Type:     "audit",
		Severity: SeverityInfo,
		Message:  action + " requested by " + initiator,
		Details:  map[string]any{"action": action, "reason": reason},
	})
	if err != nil {
		c.log.WarnContext(ctx, "Failed to write the audit entry", "error", err)
	}
}

func (c *ControlAPI) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (c *ControlAPI) writeError(w http.ResponseWriter, status int, msg string) {
	c.writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func (c *ControlAPI) writeOK(w http.ResponseWriter, v map[string]any) {
	v["ok"] = true
	c.writeJSON(w, http.StatusOK, v)
}

// readBody decodes a small JSON body, an empty body is allowed
func (c *ControlAPI) readBody(r *http.Request) (map[string]any, error) {
	r.Body = http.MaxBytesReader(nil, r.Body, 4096)
	var out map[string]any
	err := json.NewDecoder(r.Body).Decode(&out)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return map[string]any{}, nil
		}
		return nil, err
	}
	return out, nil
}

func (c *ControlAPI) initiator(r *http.Request, body map[string]any) string {
	if v, ok := body["initiator"].(string); ok && v != "" {
		return v
	}
	client, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return client
}

// handleHealth reports liveness and quorum, no configuration details
func (c *ControlAPI) handleHealth(w http.ResponseWriter, r *http.Request) {
	quorum := false
	if c.store != nil {
		q, err := c.store.QuorumOK(r.Context())
		quorum = err == nil && q
	}
	if quorum {
		c.writeJSON(w, http.StatusOK, map[string]any{"ok": true, "quorum": true})
		return
	}
	// The agent itself is alive even without quorum
	c.writeJSON(w, http.StatusOK, map[string]any{"ok": true, "quorum": false})
}

// handleStatus renders the full cluster status
func (c *ControlAPI) handleStatus(w http.ResponseWriter, r *http.Request) {
	rec := c.fsm.Record()
	quorum := false
	if c.store != nil {
		q, err := c.store.QuorumOK(r.Context())
		quorum = err == nil && q
	}

	out := map[string]any{
		"state":         rec.State,
		"since":         rec.Since,
		"active_target": rec.ActiveTarget,
		"drift_pending": rec.DriftPending,
		"quorum":        quorum,
	}

	if c.store != nil {
		leader, err := c.store.LeaderID(r.Context())
		if err == nil {
			out["leader"] = leader
		}
		maint, err := c.store.Maintenance(r.Context())
		if err == nil {
			out["maintenance"] = maint
		}
		override, err := c.store.Override(r.Context())
		if err == nil {
			out["override"] = override
		}
		autoFB, err := c.store.AutoFailback(r.Context())
		if err == nil {
			out["auto_failback"] = autoFB
		}
		views, err := c.store.Views(r.Context())
		if err == nil {
			out["targets"] = renderTargets(c.cfg, views)
		}
		dnsLast, err := c.store.DNSLast(r.Context())
		if err == nil {
			out["dns"] = dnsLast
		}
	}
	c.writeOK(w, out)
}

// renderTargets summarizes the target views for the status output
func renderTargets(cfg *Config, views map[TargetID]map[string]CheckerView) map[string]any {
	out := make(map[string]any)
	for _, t := range []TargetID{TargetPrimary, TargetStandby} {
		tc := cfg.Targets.Primary
		if t == TargetStandby {
			tc = cfg.Targets.Standby
		}
		entry := map[string]any{
			"id":       tc.ID,
			"hostname": tc.Hostname,
			"ip":       tc.IP,
			"ipv6":     tc.IPv6,
		}
		perChecker := make(map[string]any)
		for id, v := range views[t] {
			perChecker[id] = v
		}
		entry["views"] = perChecker
		out[string(t)] = entry
	}
	return out
}

// handleCluster renders the coordination cluster details
func (c *ControlAPI) handleCluster(w http.ResponseWriter, r *http.Request) {
	info, err := c.store.ClusterInfo(r.Context())
	if err != nil {
		c.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	c.writeOK(w, map[string]any{"cluster": info})
}

// handleEvents returns the recent cluster events
func (c *ControlAPI) handleEvents(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		parsed, err := strconv.Atoi(v)
		if err == nil && parsed > 0 && parsed <= 500 {
			limit = parsed
		}
	}
	events, err := c.store.Events(r.Context(), limit)
	if err != nil {
		c.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	c.writeOK(w, map[string]any{"events": events})
}

// handleDNS returns the last verified DNS state, with an optional live check by the leader
func (c *ControlAPI) handleDNS(w http.ResponseWriter, r *http.Request) {
	rec, err := c.store.DNSLast(r.Context())
	if err != nil {
		c.writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := map[string]any{"dns_last": rec}

	if r.URL.Query().Get("live") == "true" && c.dnsMgr != nil {
		isLeader, err := c.store.IsLeader(r.Context())
		if err != nil {
			c.writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if isLeader {
			current, err := c.dnsMgr.Current(r.Context())
			if err != nil {
				c.writeError(w, http.StatusBadGateway, "live DNS check failed: "+err.Error())
				return
			}
			out["dns_live"] = current
		} else {
			out["dns_live_error"] = "live DNS checks are only available on the leader"
		}
	}
	c.writeOK(w, out)
}

// intentBody builds an intent from the request
func (c *ControlAPI) intentBody(r *http.Request, t IntentType) (Intent, error) {
	body, err := c.readBody(r)
	if err != nil {
		return Intent{}, fmt.Errorf("invalid request body: %w", err)
	}
	initiator := c.initiator(r, body)
	reason, _ := body["reason"].(string)

	payload := map[string]any{}
	if v, ok := body["force"].(bool); ok && v {
		payload["force"] = true
	}
	if v, ok := body["ttl_seconds"].(float64); ok {
		payload["ttl_seconds"] = v
	}
	if v, ok := body["target"].(string); ok {
		payload["target"] = v
	}

	intent := Intent{
		ID:        strconv.FormatInt(time.Now().UnixNano(), 36),
		Type:      t,
		Initiator: initiator,
		Reason:    reason,
		Payload:   payload,
		CreatedAt: time.Now().UTC(),
	}

	// The audit entry is written immediately, the execution result lands in the event journal later
	c.audit(r.Context(), string(t), initiator, reason)
	return intent, nil
}

func (c *ControlAPI) pushIntent(w http.ResponseWriter, r *http.Request, t IntentType) {
	intent, err := c.intentBody(r, t)
	if err != nil {
		c.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	err = c.store.PushIntent(r.Context(), intent)
	if err != nil {
		c.writeError(w, http.StatusServiceUnavailable, "failed to queue the request, check the cluster quorum: "+err.Error())
		return
	}
	c.writeOK(w, map[string]any{"intent_id": intent.ID, "queued": true})
}

func (c *ControlAPI) handleMaintenanceEnable(w http.ResponseWriter, r *http.Request) {
	c.pushIntent(w, r, IntentMaintenanceEnable)
}

func (c *ControlAPI) handleMaintenanceDisable(w http.ResponseWriter, r *http.Request) {
	c.pushIntent(w, r, IntentMaintenanceDisable)
}

func (c *ControlAPI) handleFailover(w http.ResponseWriter, r *http.Request) {
	c.pushIntent(w, r, IntentFailover)
}

func (c *ControlAPI) handleFailback(w http.ResponseWriter, r *http.Request) {
	c.pushIntent(w, r, IntentFailback)
}

func (c *ControlAPI) handleAutoFailbackEnable(w http.ResponseWriter, r *http.Request) {
	c.pushIntent(w, r, IntentAutoFailbackEnable)
}

func (c *ControlAPI) handleAutoFailbackDisable(w http.ResponseWriter, r *http.Request) {
	c.pushIntent(w, r, IntentAutoFailbackDisable)
}

func (c *ControlAPI) handleOverrideSet(w http.ResponseWriter, r *http.Request) {
	body, err := c.readBody(r)
	if err != nil {
		c.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	target, _ := body["target"].(string)
	if target != string(TargetPrimary) && target != string(TargetStandby) {
		c.writeError(w, http.StatusBadRequest, "body must contain target: \"primary\" or \"standby\"")
		return
	}
	c.pushIntent(w, r, IntentOverrideSet)
}

func (c *ControlAPI) handleOverrideClear(w http.ResponseWriter, r *http.Request) {
	c.pushIntent(w, r, IntentOverrideClear)
}

func (c *ControlAPI) handleReconcile(w http.ResponseWriter, r *http.Request) {
	c.pushIntent(w, r, IntentReconcile)
}
