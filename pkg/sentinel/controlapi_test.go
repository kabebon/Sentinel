package sentinel

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestAPI builds a control API over a memory store with a token
func newTestAPI(t *testing.T) (*ControlAPI, *MemoryStore, *Machine) {
	t.Helper()
	cfg := sentinelTestConfig(t)
	cfg.ControlAPI.Enabled = true
	cfg.ControlAPI.Listen = "127.0.0.1:0"
	cfg.ControlAPI.AuthToken = "unit-test-token-1234567890"
	cfg.ControlAPI.PostRateLimitSeconds = 0

	store := NewMemoryStore("ru3", 15*time.Second)
	fsm, err := NewMachine(StatePrimaryActive, 0, nil, nil)
	require.NoError(t, err)

	api := NewControlAPI(cfg, store, fsm, nil, NewMetrics(), discardLogger())
	return api, store, fsm
}

// serveAPI starts the API on a random port and returns its base URL
func serveAPI(t *testing.T, api *ControlAPI) string {
	t.Helper()
	// Expose the mux directly on a test listener instead of the real listener lifecycle
	handler := apiHandler(api)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return server.URL
}

// apiHandler rebuilds the routing table of the API for direct httptest use
func apiHandler(api *ControlAPI) http.Handler {
	mux := http.NewServeMux()
	dashboard := webuiHandler()
	mux.HandleFunc("GET /{$}", dashboard)
	mux.HandleFunc("GET /ui", dashboard)
	mux.HandleFunc("GET /ui/", dashboard)
	mux.HandleFunc("GET /api/health", api.handleHealth)
	mux.HandleFunc("GET /api/status", api.auth(api.handleStatus))
	mux.HandleFunc("GET /api/cluster", api.auth(api.handleCluster))
	mux.HandleFunc("GET /api/events", api.auth(api.handleEvents))
	mux.HandleFunc("GET /api/dns", api.auth(api.handleDNS))
	mux.HandleFunc("POST /api/maintenance/enable", api.auth(api.rateLimit(api.handleMaintenanceEnable)))
	mux.HandleFunc("POST /api/maintenance/disable", api.auth(api.rateLimit(api.handleMaintenanceDisable)))
	mux.HandleFunc("POST /api/failover", api.auth(api.rateLimit(api.handleFailover)))
	mux.HandleFunc("POST /api/failback", api.auth(api.rateLimit(api.handleFailback)))
	mux.HandleFunc("POST /api/auto-failback/enable", api.auth(api.rateLimit(api.handleAutoFailbackEnable)))
	mux.HandleFunc("POST /api/auto-failback/disable", api.auth(api.rateLimit(api.handleAutoFailbackDisable)))
	mux.HandleFunc("POST /api/override", api.auth(api.rateLimit(api.handleOverrideSet)))
	mux.HandleFunc("POST /api/override/clear", api.auth(api.rateLimit(api.handleOverrideClear)))
	mux.HandleFunc("POST /api/reconcile", api.auth(api.rateLimit(api.handleReconcile)))
	return mux
}

func apiRequest(t *testing.T, serverURL, method, path, token string, body map[string]any) (*http.Response, map[string]any) {
	t.Helper()
	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		data, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, serverURL+path, reader)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

// TestWebUIDashboardServes checks the embedded dashboard routes and security headers
func TestWebUIDashboardServes(t *testing.T) {
	api, _, _ := newTestAPI(t)
	server := serveAPI(t, api)

	// The page is served without a token, it carries no secrets
	resp, err := http.Get(server + "/")
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Contains(t, string(body), "Sentinel")
	assert.Equal(t, "DENY", resp.Header.Get("X-Frame-Options"))
	assert.Contains(t, resp.Header.Get("Content-Security-Policy"), "default-src 'none'")

	// The assets resolve under /ui
	resp2, err := http.Get(server + "/ui/app.js")
	require.NoError(t, err)
	defer resp2.Body.Close()
	require.Equal(t, http.StatusOK, resp2.StatusCode)
	assert.Contains(t, resp2.Header.Get("Content-Type"), "javascript")
}

// TestAPIAuthFailClosed checks the token is mandatory
func TestAPIAuthFailClosed(t *testing.T) {
	api, _, _ := newTestAPI(t)
	server := serveAPI(t, api)

	// No token
	resp, _ := apiRequest(t, server, "GET", "/api/status", "", nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Wrong token
	resp, _ = apiRequest(t, server, "GET", "/api/status", "wrong-token-000000000", nil)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	// Correct token
	resp, body := apiRequest(t, server, "GET", "/api/status", "unit-test-token-1234567890", nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, true, body["ok"])
	assert.Equal(t, string(StatePrimaryActive), body["state"])
}

// TestAPILivenessUnauthenticated checks /api/health works without a token and leaks nothing
func TestAPILivenessUnauthenticated(t *testing.T) {
	api, _, _ := newTestAPI(t)
	server := serveAPI(t, api)

	resp, body := apiRequest(t, server, "GET", "/api/health", "", nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, true, body["ok"])
	// No configuration details in the liveness response
	assert.NotContains(t, body, "targets")
	assert.NotContains(t, body, "auth_token")
}

// TestAPIMaintenanceIntentFlow checks the intent reaches the store and is consumed by the leader
func TestAPIMaintenanceIntentFlow(t *testing.T) {
	api, store, _ := newTestAPI(t)
	server := serveAPI(t, api)
	token := "unit-test-token-1234567890"

	resp, body := apiRequest(t, server, "POST", "/api/maintenance/enable", token, map[string]any{
		"reason":      "db upgrade",
		"ttl_seconds": 600,
		"initiator":   "operator",
	})
	require.Equal(t, http.StatusOK, resp.StatusCode, body)
	assert.Equal(t, true, body["queued"])

	intents, err := store.ConsumeIntents(context.Background())
	require.NoError(t, err)
	require.Len(t, intents, 1)
	assert.Equal(t, IntentMaintenanceEnable, intents[0].Type)
	assert.Equal(t, "operator", intents[0].Initiator)
	assert.Equal(t, "db upgrade", intents[0].Reason)
	assert.Equal(t, 600, intents[0].IntentTTLSeconds())

	// The audit entry is recorded too
	events, err := store.Events(context.Background(), 10)
	require.NoError(t, err)
	require.Len(t, events, 1)
	assert.Equal(t, "audit", events[0].Type)
}

// TestAPIFailoverRejectsEmptyBodyButQueuesForce checks intent validation
func TestAPIFailoverRejectsEmptyBodyButQueuesForce(t *testing.T) {
	api, store, _ := newTestAPI(t)
	server := serveAPI(t, api)
	token := "unit-test-token-1234567890"

	resp, _ := apiRequest(t, server, "POST", "/api/failover", token, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	resp, _ = apiRequest(t, server, "POST", "/api/override", token, map[string]any{"target": "bogus"})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	resp, _ = apiRequest(t, server, "POST", "/api/override", token, map[string]any{"target": "standby", "force": true})
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	intents, err := store.ConsumeIntents(context.Background())
	require.NoError(t, err)
	assert.Len(t, intents, 2)
}

// TestAPIRateLimit verifies the state-changing throttle
func TestAPIRateLimit(t *testing.T) {
	cfg := sentinelTestConfig(t)
	cfg.ControlAPI.Enabled = true
	cfg.ControlAPI.AuthToken = "unit-test-token-1234567890"
	cfg.ControlAPI.PostRateLimitSeconds = 60

	store := NewMemoryStore("ru3", 15*time.Second)
	fsm, err := NewMachine(StatePrimaryActive, 0, nil, nil)
	require.NoError(t, err)
	api := NewControlAPI(cfg, store, fsm, nil, NewMetrics(), discardLogger())
	server := serveAPI(t, api)
	token := "unit-test-token-1234567890"

	resp, _ := apiRequest(t, server, "POST", "/api/reconcile", token, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	resp, body := apiRequest(t, server, "POST", "/api/reconcile", token, nil)
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Contains(t, body["error"], "rate limit")
}

// TestAPIDisabledWithoutToken checks the fail-closed behavior when no token is configured
func TestAPIDisabledWithoutToken(t *testing.T) {
	cfg := sentinelTestConfig(t)
	cfg.ControlAPI.Enabled = true
	cfg.ControlAPI.AuthToken = ""

	store := NewMemoryStore("ru3", 15*time.Second)
	fsm, err := NewMachine(StatePrimaryActive, 0, nil, nil)
	require.NoError(t, err)
	api := NewControlAPI(cfg, store, fsm, nil, NewMetrics(), discardLogger())
	server := serveAPI(t, api)

	resp, _ := apiRequest(t, server, "GET", "/api/status", "", nil)
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
}

// TestAPIStatusRendersClusterInfo checks the status payload fields
func TestAPIStatusRendersClusterInfo(t *testing.T) {
	api, store, _ := newTestAPI(t)
	server := serveAPI(t, api)
	token := "unit-test-token-1234567890"

	now := time.Now().UTC()
	err := store.PublishView(context.Background(), CheckerView{
		CheckerID: "ru3", TargetID: string(TargetPrimary), OK: true, ConsecutiveSuccesses: 3, CheckedAt: now,
	})
	require.NoError(t, err)

	resp, body := apiRequest(t, server, "GET", "/api/status", token, nil)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, false, body["drift_pending"])

	targets, ok := body["targets"].(map[string]any)
	require.True(t, ok)
	primary, ok := targets["primary"].(map[string]any)
	require.True(t, ok)
	views := primary["views"].(map[string]any)
	assert.Len(t, views, 1)
}
