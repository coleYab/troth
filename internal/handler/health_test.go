package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/coleYab/troth/internal/domain"
)

type mockPingChecker struct {
	pingErr error
}

func (m *mockPingChecker) Ping(ctx context.Context) error {
	return m.pingErr
}

func TestHealthz_Success(t *testing.T) {
	h := NewHealthHandler(&mockPingChecker{})

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/healthz", nil)
	h.Healthz(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var resp domain.HealthStatus
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "ok" {
		t.Errorf("expected status ok, got %s", resp.Status)
	}
}

func TestHealthz_MethodNotRelevant(t *testing.T) {
	h := NewHealthHandler(&mockPingChecker{})

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/healthz", nil)
	h.Healthz(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for healthz regardless of method, got %d", w.Code)
	}
}

func TestReadyz_Success(t *testing.T) {
	h := NewHealthHandler(&mockPingChecker{})

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/readyz", nil)
	h.Readyz(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}

	var resp domain.HealthStatus
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "ok" {
		t.Errorf("expected status ok, got %s", resp.Status)
	}
}

func TestReadyz_DBFailure(t *testing.T) {
	h := NewHealthHandler(&mockPingChecker{pingErr: context.DeadlineExceeded})

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/readyz", nil)
	h.Readyz(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503, got %d", w.Code)
	}

	var resp domain.HealthStatus
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "unavailable" {
		t.Errorf("expected status unavailable, got %s", resp.Status)
	}
	if resp.Error == "" {
		t.Error("expected error message")
	}
}

func TestReadyz_EdgeCase_ExpiredContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	h := NewHealthHandler(&mockPingChecker{pingErr: ctx.Err()})

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/readyz", nil)
	h.Readyz(w, r)

	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503, got %d", w.Code)
	}
}
