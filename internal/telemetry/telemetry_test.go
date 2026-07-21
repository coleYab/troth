package telemetry

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func TestNewMetrics_CorrectLabels(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)

	m.RequestLatency.WithLabelValues("GET", "/test", "200").Observe(0.1)
	m.RequestErrors.WithLabelValues("POST", "/fail", "500").Inc()
	m.EsignetLatency.WithLabelValues("exchange_code", "ok").Observe(0.2)
	m.EsignetErrors.WithLabelValues("fetch_jwks").Inc()
	m.ActiveSessions.Set(5)
	m.TokenIssued.Inc()
	m.TokenRevoked.Inc()
	m.NotificationDepth.Set(10)
}

func TestNewMetrics_DefaultRegisterer(t *testing.T) {
	m := NewMetrics(nil)
	if m == nil {
		t.Fatal("expected non-nil metrics")
	}
	m.ActiveSessions.Set(1)
}

func TestMetricsMiddleware_RecordsLatency(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	handler := MetricsMiddleware(m, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/oauth/token", nil)
	handler.ServeHTTP(w, r)

	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range families {
		if f.GetName() == "troth_request_duration_seconds" && len(f.GetMetric()) > 0 {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected request_duration_seconds metric with data")
	}
}

func TestMetricsMiddleware_RecordsErrors(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)
	handler := MetricsMiddleware(m, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/oauth/token", nil))

	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range families {
		if f.GetName() == "troth_request_errors_total" && len(f.GetMetric()) > 0 {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected request_errors_total metric with data")
	}
}

func TestNormalizePath(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"/oauth/token", "/oauth/token"},
		{"/admin/merchants/123/approve", "/admin/merchants/{id}/approve"},
		{"/developer/apps/dev_123", "/developer/apps/{id}"},
		{"/dashboard/apps/merchant-1/revoke", "/dashboard/apps/merchant-1/revoke"},
		{"/healthz", "/healthz"},
		{"/user/usr_abc/sessions", "/user/{id}/sessions"},
	}

	for _, tt := range tests {
		got := normalizePath(tt.input)
		if got != tt.expected {
			t.Errorf("normalizePath(%q) = %q, want %q", tt.input, got, tt.expected)
		}
	}
}

func TestLogScrubHandler_RedactsPII(t *testing.T) {
	var buf strings.Builder
	base := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})
	handler := NewLogScrubHandler(base)
	logger := slog.New(handler)

	logger.Info("test",
		"dob", "1990-01-01",
		"fin", "S1234567A",
		"user_id", "usr_1",
		"ssn", "123-45-6789",
	)

	output := buf.String()
	if !strings.Contains(output, "[REDACTED]") {
		t.Error("expected DOB to be redacted")
	}
	if !strings.Contains(output, "usr_1") {
		t.Error("expected user_id to remain visible")
	}
	if strings.Contains(output, "1990-01-01") {
		t.Error("expected DOB value to be redacted, got raw value")
	}
	if strings.Contains(output, "S1234567A") {
		t.Error("expected FIN to be redacted")
	}
}

func TestLogScrubHandler_AllowsNonPII(t *testing.T) {
	var buf strings.Builder
	base := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})
	handler := NewLogScrubHandler(base)
	logger := slog.New(handler)

	logger.Info("test",
		"request_id", "req-123",
		"client_id", "merchant-1",
		"status", "200",
	)

	output := buf.String()
	if !strings.Contains(output, "req-123") {
		t.Error("expected request_id to remain visible")
	}
	if !strings.Contains(output, "merchant-1") {
		t.Error("expected client_id to remain visible")
	}
}

func TestScrubLogAttrs(t *testing.T) {
	attrs := []slog.Attr{
		slog.String("dob", "1990-01-01"),
		slog.String("user_id", "usr_1"),
		slog.String("fin", "FIN123"),
	}
	scrubbed := ScrubLogAttrs(attrs...)

	for _, a := range scrubbed {
		if a.Key == "dob" || a.Key == "fin" {
			if a.Value.String() != "[REDACTED]" {
				t.Errorf("expected %s to be redacted, got %s", a.Key, a.Value)
			}
		}
		if a.Key == "user_id" {
			if a.Value.String() != "usr_1" {
				t.Errorf("expected user_id to be unchanged, got %s", a.Value)
			}
		}
	}
}

func TestScrubLogAttrs_StructRedacted(t *testing.T) {
	type temp struct{ Field string }
	attrs := []slog.Attr{
		slog.String("name", "alice"),
		slog.Any("payload", temp{Field: "secret"}),
	}
	scrubbed := ScrubLogAttrs(attrs...)

	for _, a := range scrubbed {
		if a.Key == "payload" {
			if a.Value.String() != "[REDACTED_STRUCT]" {
				t.Errorf("expected struct to be redacted, got %s", a.Value)
			}
		}
		if a.Key == "name" {
			if a.Value.String() != "alice" {
				t.Errorf("expected name to be unchanged, got %s", a.Value)
			}
		}
	}
}

func TestHealthDetailService_Probe(t *testing.T) {
	svc := NewHealthDetailService(
		&mockPinger{},
		&mockEsignetProbe{},
		&mockQueueCounter{depth: 5},
	)

	detail, err := svc.Probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if detail.QueueDepth != 5 {
		t.Errorf("expected queue depth 5, got %d", detail.QueueDepth)
	}
	if detail.DBLatency <= 0 {
		t.Error("expected positive db latency")
	}
	if detail.EsignetLatency <= 0 {
		t.Error("expected positive esignet latency")
	}
}

func TestHealthDetailService_EsignetFailure(t *testing.T) {
	svc := NewHealthDetailService(
		&mockPinger{},
		&mockEsignetProbe{fail: true},
		&mockQueueCounter{depth: 0},
	)

	detail, err := svc.Probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if detail.LastEsignetFail == nil {
		t.Error("expected last esignet failure time to be recorded")
	}
}

func TestHealthDetailService_NoQueueCounter(t *testing.T) {
	svc := NewHealthDetailService(
		&mockPinger{},
		&mockEsignetProbe{},
		nil,
	)

	detail, err := svc.Probe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if detail.QueueDepth != 0 {
		t.Errorf("expected 0 queue depth when no counter, got %d", detail.QueueDepth)
	}
}

func TestMetricsHTTPHandler_Scrape(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)

	m.TokenIssued.Inc()
	m.ActiveSessions.Set(3)
	m.RequestLatency.WithLabelValues("GET", "/test", "200").Observe(0.05)

	handler := promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
	server := httptest.NewServer(handler)
	defer server.Close()

	resp, err := http.Get(server.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	content := string(body)
	if !strings.Contains(content, "troth_tokens_issued_total 1") {
		t.Error("expected troth_tokens_issued_total metric")
	}
	if !strings.Contains(content, "troth_active_sessions 3") {
		t.Error("expected troth_active_sessions metric")
	}
	if !strings.Contains(content, "troth_request_duration_seconds") {
		t.Error("expected troth_request_duration_seconds metric")
	}
}

type mockPinger struct{}

func (m *mockPinger) Ping(_ context.Context) error {
	return nil
}

type mockEsignetProbe struct {
	fail bool
}

func (m *mockEsignetProbe) Ping(_ context.Context) (time.Duration, error) {
	if m.fail {
		return 10 * time.Millisecond, assertAnError("esignet unavailable")
	}
	return 5 * time.Millisecond, nil
}

func assertAnError(s string) error {
	return &simpleError{s}
}

type simpleError struct{ msg string }

func (e *simpleError) Error() string { return e.msg }

type mockQueueCounter struct {
	depth int
}

func (m *mockQueueCounter) CountPending(_ context.Context) (int, error) {
	return m.depth, nil
}
