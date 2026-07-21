package telemetry

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func normalizePath(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i, p := range parts {
		if len(p) > 0 && (p[0] >= '0' && p[0] <= '9') || isUUID(p) || isSandboxID(p) {
			parts[i] = "{id}"
		}
	}
	return "/" + strings.Join(parts, "/")
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-') {
			return false
		}
	}
	return true
}

func isSandboxID(s string) bool {
	return strings.HasPrefix(s, "dev_") || strings.HasPrefix(s, "usr_") || strings.HasPrefix(s, "job_")
}

func MetricsMiddleware(m *Metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sr := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sr, r)

		duration := time.Since(start).Seconds()
		path := normalizePath(r.URL.Path)
		statusStr := strconv.Itoa(sr.status)

		m.RequestLatency.WithLabelValues(r.Method, path, statusStr).Observe(duration)

		if sr.status >= 400 {
			m.RequestErrors.WithLabelValues(r.Method, path, statusStr).Inc()
		}
	})
}

func EsignetDuration(op string, status string, d time.Duration) string {
	return fmt.Sprintf("%s_%s_%.3f", op, status, d.Seconds())
}
