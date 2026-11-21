package sentinel

import (
	"context"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds the Prometheus instruments of the Sentinel agent
type Metrics struct {
	registry *prometheus.Registry

	healthCheckTotal     *prometheus.CounterVec
	healthCheckSuccess   *prometheus.CounterVec
	healthCheckDuration  *prometheus.HistogramVec
	targetHealthy        *prometheus.GaugeVec
	clusterQuorum        prometheus.Gauge
	leaderInfo           *prometheus.GaugeVec
	dnsUpdateTotal       prometheus.Counter
	dnsUpdateErrorsTotal prometheus.Counter
	currentState         *prometheus.GaugeVec
	maintenanceMode      prometheus.Gauge
	lastDNSUpdateTS      prometheus.Gauge
}

// NewMetrics builds the metric set with its own registry
func NewMetrics() *Metrics {
	reg := prometheus.NewRegistry()

	m := &Metrics{
		registry: reg,
		healthCheckTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "failover_health_check_total",
			Help: "Total number of health checks performed by this checker",
		}, []string{"checker", "target"}),
		healthCheckSuccess: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "failover_health_check_success",
			Help: "Number of successful health checks performed by this checker",
		}, []string{"checker", "target"}),
		healthCheckDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "failover_health_check_duration_seconds",
			Help:    "Duration of health checks",
			Buckets: []float64{0.05, 0.1, 0.25, 0.5, 1, 2, 3, 5, 10},
		}, []string{"checker", "target"}),
		targetHealthy: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "failover_target_healthy",
			Help: "Whether the target is considered healthy by this checker, 1 or 0",
		}, []string{"target"}),
		clusterQuorum: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "failover_cluster_quorum",
			Help: "Whether the coordination cluster currently has quorum, 1 or 0",
		}),
		leaderInfo: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "failover_leader",
			Help: "The current leader member, always 1 with a leader label",
		}, []string{"leader"}),
		dnsUpdateTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "failover_dns_update_total",
			Help: "Total number of DNS update operations initiated",
		}),
		dnsUpdateErrorsTotal: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "failover_dns_update_errors_total",
			Help: "Number of DNS update operations that ended in an error",
		}),
		currentState: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "failover_current_state",
			Help: "The current state of the failover machine, 1 on the active state label",
		}, []string{"state"}),
		maintenanceMode: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "failover_maintenance_mode",
			Help: "Whether maintenance mode is enabled, 1 or 0",
		}),
		lastDNSUpdateTS: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "failover_last_successful_dns_update_timestamp",
			Help: "Unix timestamp of the last successful and verified DNS update",
		}),
	}

	reg.MustRegister(
		m.healthCheckTotal,
		m.healthCheckSuccess,
		m.healthCheckDuration,
		m.targetHealthy,
		m.clusterQuorum,
		m.leaderInfo,
		m.dnsUpdateTotal,
		m.dnsUpdateErrorsTotal,
		m.currentState,
		m.maintenanceMode,
		m.lastDNSUpdateTS,
	)
	return m
}

// RecordHealthCheck counts one probe outcome
func (m *Metrics) RecordHealthCheck(checker, target string, ok bool, latency time.Duration) {
	if m == nil {
		return
	}
	m.healthCheckTotal.WithLabelValues(checker, target).Inc()
	if ok {
		m.healthCheckSuccess.WithLabelValues(checker, target).Inc()
	}
	m.healthCheckDuration.WithLabelValues(checker, target).Observe(latency.Seconds())
	if ok {
		m.targetHealthy.WithLabelValues(target).Set(1)
	} else {
		m.targetHealthy.WithLabelValues(target).Set(0)
	}
}

// SetQuorum updates the quorum gauge
func (m *Metrics) SetQuorum(ok bool) {
	if m == nil {
		return
	}
	if ok {
		m.clusterQuorum.Set(1)
	} else {
		m.clusterQuorum.Set(0)
	}
}

// SetLeader updates the leader info gauge
func (m *Metrics) SetLeader(leader string) {
	if m == nil {
		return
	}
	m.leaderInfo.Reset()
	if leader != "" {
		m.leaderInfo.WithLabelValues(leader).Set(1)
	}
}

// RecordDNSUpdate counts a DNS update attempt
func (m *Metrics) RecordDNSUpdate(err error) {
	if m == nil {
		return
	}
	m.dnsUpdateTotal.Inc()
	if err != nil {
		m.dnsUpdateErrorsTotal.Inc()
	}
}

// SetState updates the state gauge, resetting previous labels
func (m *Metrics) SetState(state State) {
	if m == nil {
		return
	}
	m.currentState.Reset()
	m.currentState.WithLabelValues(string(state)).Set(1)
}

// SetMaintenance updates the maintenance gauge
func (m *Metrics) SetMaintenance(on bool) {
	if m == nil {
		return
	}
	if on {
		m.maintenanceMode.Set(1)
	} else {
		m.maintenanceMode.Set(0)
	}
}

// SetLastDNSUpdate stamps the last successful DNS update
func (m *Metrics) SetLastDNSUpdate(t time.Time) {
	if m == nil {
		return
	}
	if t.IsZero() {
		m.lastDNSUpdateTS.Set(0)
		return
	}
	m.lastDNSUpdateTS.Set(float64(t.Unix()))
}

// Handler returns the Prometheus HTTP handler
func (m *Metrics) Handler() http.Handler {
	if m == nil {
		return http.NotFoundHandler()
	}
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// ServeMetrics runs the metrics HTTP endpoint until the context is canceled
func ServeMetrics(ctx context.Context, listen string, m *Metrics) error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", m.Handler().ServeHTTP)

	srv := &http.Server{
		Addr:              listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		err := srv.ListenAndServe()
		if err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	case err := <-errCh:
		return err
	}
}
