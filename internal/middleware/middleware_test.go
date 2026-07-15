package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRequestID_Existing(t *testing.T) {
	var gotID string
	handler := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotID = GetRequestID(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/test", nil)
	r.Header.Set("X-Request-ID", "client-provided-id")
	handler.ServeHTTP(w, r)

	if gotID != "client-provided-id" {
		t.Errorf("expected client-provided-id, got %s", gotID)
	}
	if w.Header().Get("X-Request-ID") != "client-provided-id" {
		t.Errorf("expected X-Request-ID header to be set")
	}
}

func TestRequestID_Generated(t *testing.T) {
	var gotID string
	handler := RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotID = GetRequestID(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/test", nil)
	handler.ServeHTTP(w, r)

	if gotID == "" {
		t.Error("expected a generated request ID")
	}
	if w.Header().Get("X-Request-ID") == "" {
		t.Error("expected X-Request-ID header to be set")
	}
}

func TestRecovery(t *testing.T) {
	handler := Recovery(RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("test panic")
	})))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/panic", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "internal server error") {
		t.Errorf("expected error message in body")
	}
}

func TestNoPII(t *testing.T) {
	handler := NoPII(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-DOB") != "" {
			t.Error("expected X-DOB to be stripped")
		}
		if r.Header.Get("X-Fayda-FIN") != "" {
			t.Error("expected X-Fayda-FIN to be stripped")
		}
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/test", nil)
	r.Header.Set("X-DOB", "1990-01-01")
	r.Header.Set("X-Fayda-FIN", "123456789")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

func TestGetRequestID_Empty(t *testing.T) {
	id := GetRequestID(context.Background())
	if id != "" {
		t.Errorf("expected empty, got %s", id)
	}
}

func TestStructuredLogger_NoPanic(t *testing.T) {
	handler := StructuredLogger(RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/ok", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
}

type mockRateLimiter struct {
	allow       bool
	retryAfter  time.Duration
	lastClientID string
}

func (m *mockRateLimiter) Allow(_ context.Context, clientID string) (bool, time.Duration) {
	m.lastClientID = clientID
	return m.allow, m.retryAfter
}

func TestAdminAuth_ValidToken(t *testing.T) {
	handler := AdminAuth(AdminAuthConfig{APIKey: "secret123"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/admin/merchants", nil)
	r.Header.Set("Authorization", "Bearer secret123")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for valid token, got %d", w.Code)
	}
}

func TestAdminAuth_InvalidToken(t *testing.T) {
	handler := AdminAuth(AdminAuthConfig{APIKey: "secret123"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/admin/merchants", nil)
	r.Header.Set("Authorization", "Bearer wrong-token")
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for invalid token, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "unauthorized") {
		t.Error("expected unauthorized error message")
	}
}

func TestAdminAuth_MissingToken(t *testing.T) {
	handler := AdminAuth(AdminAuthConfig{APIKey: "secret123"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/admin/merchants", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for missing token, got %d", w.Code)
	}
}

func TestAdminAuth_NonAdminPathSkips(t *testing.T) {
	handler := AdminAuth(AdminAuthConfig{APIKey: "secret123"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/healthz", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for non-admin path without token, got %d", w.Code)
	}
}

func TestRateLimit_Allowed(t *testing.T) {
	ml := &mockRateLimiter{allow: true}
	mw := RateLimit(ml, ClientIDFromQuery)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/oauth/token?client_id=m1", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if ml.lastClientID != "m1" {
		t.Errorf("expected client_id m1, got %s", ml.lastClientID)
	}
}

func TestRateLimit_NonOAuthPathSkips(t *testing.T) {
	ml := &mockRateLimiter{}
	mw := RateLimit(ml, ClientIDFromQuery)
	var called bool
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/healthz?client_id=m1", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	if !called {
		t.Error("expected handler to be called")
	}
	if ml.lastClientID != "" {
		t.Errorf("expected rate limiter not to be called, but got client_id %s", ml.lastClientID)
	}
}

func TestRateLimit_Throttled(t *testing.T) {
	ml := &mockRateLimiter{allow: false, retryAfter: 5 * time.Second}
	mw := RateLimit(ml, ClientIDFromQuery)
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/oauth/token?client_id=m1", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusTooManyRequests {
		t.Errorf("expected 429, got %d", w.Code)
	}
	if w.Header().Get("Retry-After") != "5" {
		t.Errorf("expected Retry-After 5, got %s", w.Header().Get("Retry-After"))
	}
	if !strings.Contains(w.Body.String(), "rate limit exceeded") {
		t.Error("expected rate limit error message")
	}
}

func TestRateLimit_EmptyClientID(t *testing.T) {
	ml := &mockRateLimiter{}
	mw := RateLimit(ml, ClientIDFromQuery)
	var called bool
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/oauth/token", nil)
	handler.ServeHTTP(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200 for empty client_id, got %d", w.Code)
	}
	if !called {
		t.Error("expected handler to be called for empty client_id")
	}
}

func TestClientIDFromForm(t *testing.T) {
	r, _ := http.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("client_id=m1&grant_type=authorization_code"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	id := ClientIDFromForm(r)
	if id != "m1" {
		t.Errorf("expected m1, got %s", id)
	}
}

func TestExtractClientID_QueryFirst(t *testing.T) {
	r, _ := http.NewRequest(http.MethodGet, "/oauth/authorize?client_id=m1", nil)
	id := ExtractClientID(r)
	if id != "m1" {
		t.Errorf("expected m1, got %s", id)
	}
}

func TestExtractClientID_FormFallback(t *testing.T) {
	r, _ := http.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader("client_id=m2"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	id := ExtractClientID(r)
	if id != "m2" {
		t.Errorf("expected m2, got %s", id)
	}
}

func TestNoopRateLimiter(t *testing.T) {
	n := &noopRateLimiter{}
	allowed, _ := n.Allow(context.Background(), "anything")
	if !allowed {
		t.Error("expected noop limiter to always allow")
	}
}
