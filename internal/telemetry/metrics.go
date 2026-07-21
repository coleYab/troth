package telemetry

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const metricsNamespace = "troth"

type Metrics struct {
	RequestLatency    *prometheus.HistogramVec
	RequestErrors     *prometheus.CounterVec
	EsignetLatency    *prometheus.HistogramVec
	EsignetErrors     *prometheus.CounterVec
	ActiveSessions    prometheus.Gauge
	TokenIssued       prometheus.Counter
	TokenRevoked      prometheus.Counter
	NotificationDepth prometheus.Gauge
}

func NewMetrics(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}

	f := promauto.With(reg)

	return &Metrics{
		RequestLatency: f.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: metricsNamespace,
			Name:      "request_duration_seconds",
			Help:      "Request latency in seconds per route and status",
			Buckets:   []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0},
		}, []string{"method", "path", "status_code"}),

		RequestErrors: f.NewCounterVec(prometheus.CounterOpts{
			Namespace: metricsNamespace,
			Name:      "request_errors_total",
			Help:      "Total number of HTTP errors by route and status code",
		}, []string{"method", "path", "status_code"}),

		EsignetLatency: f.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: metricsNamespace,
			Name:      "esignet_call_duration_seconds",
			Help:      "Latency of upstream Fayda eSignet calls",
			Buckets:   []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0},
		}, []string{"operation", "status"}),

		EsignetErrors: f.NewCounterVec(prometheus.CounterOpts{
			Namespace: metricsNamespace,
			Name:      "esignet_call_errors_total",
			Help:      "Total number of failed upstream Fayda eSignet calls",
		}, []string{"operation"}),

		ActiveSessions: f.NewGauge(prometheus.GaugeOpts{
			Namespace: metricsNamespace,
			Name:      "active_sessions",
			Help:      "Current number of active user sessions",
		}),

		TokenIssued: f.NewCounter(prometheus.CounterOpts{
			Namespace: metricsNamespace,
			Name:      "tokens_issued_total",
			Help:      "Total number of access tokens issued",
		}),

		TokenRevoked: f.NewCounter(prometheus.CounterOpts{
			Namespace: metricsNamespace,
			Name:      "tokens_revoked_total",
			Help:      "Total number of access tokens revoked",
		}),

		NotificationDepth: f.NewGauge(prometheus.GaugeOpts{
			Namespace: metricsNamespace,
			Name:      "notification_queue_depth",
			Help:      "Current number of pending notification jobs",
		}),
	}
}
