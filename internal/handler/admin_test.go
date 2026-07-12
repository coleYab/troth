package handler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coleYab/troth/internal/repository"
)

func setupAdminTest(t *testing.T) (*AdminHandler, *repository.Repositories) {
	t.Helper()
	repos := repository.NewMockRepositories()
	h := NewAdminHandler(repos)
	return h, repos
}

func addPendingMerchant(t *testing.T, repos *repository.Repositories, id, name string) {
	t.Helper()
	_, err := repos.Merchants.Create(context.Background(), id, "hash", name, []string{"https://example.com/cb"}, "standard")
	if err != nil {
		t.Fatal(err)
	}
}

func addTokenForMerchant(t *testing.T, repos *repository.Repositories, jti, merchantID, userID string) {
	t.Helper()
	_, err := repos.Tokens.Create(context.Background(), jti, merchantID, userID, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
}

func TestAdminListMerchants_ByStatus(t *testing.T) {
	h, repos := setupAdminTest(t)
	addPendingMerchant(t, repos, "m1", "Merchant One")
	addPendingMerchant(t, repos, "m2", "Merchant Two")
	repos.Merchants.UpdateStatus(context.Background(), "m1", "approved")

	req := httptest.NewRequest(http.MethodGet, "/admin/merchants?status=pending", nil)
	w := httptest.NewRecorder()
	h.ListMerchants(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var resp []*merchantResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if len(resp) != 1 {
		t.Fatalf("expected 1 pending merchant, got %d", len(resp))
	}
	if resp[0].ClientID != "m2" {
		t.Errorf("expected m2, got %s", resp[0].ClientID)
	}
}

func TestAdminListMerchants_All(t *testing.T) {
	h, repos := setupAdminTest(t)
	addPendingMerchant(t, repos, "m1", "Merchant One")
	addPendingMerchant(t, repos, "m2", "Merchant Two")

	req := httptest.NewRequest(http.MethodGet, "/admin/merchants", nil)
	w := httptest.NewRecorder()
	h.ListMerchants(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}

	var resp []*merchantResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if len(resp) != 2 {
		t.Fatalf("expected 2 merchants, got %d", len(resp))
	}
}

func TestAdminApproveMerchant_Success(t *testing.T) {
	h, repos := setupAdminTest(t)
	addPendingMerchant(t, repos, "m1", "Merchant One")

	req := httptest.NewRequest(http.MethodPost, "/admin/merchants/m1/approve", nil)
	req.SetPathValue("id", "m1")
	w := httptest.NewRecorder()
	h.ApproveMerchant(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	merchant, err := repos.Merchants.Get(context.Background(), "m1")
	if err != nil {
		t.Fatal(err)
	}
	if merchant.Status != "approved" {
		t.Errorf("expected status approved, got %s", merchant.Status)
	}
}

func TestAdminApproveMerchant_AlreadyApproved(t *testing.T) {
	h, repos := setupAdminTest(t)
	addPendingMerchant(t, repos, "m1", "Merchant One")
	repos.Merchants.UpdateStatus(context.Background(), "m1", "approved")

	req := httptest.NewRequest(http.MethodPost, "/admin/merchants/m1/approve", nil)
	req.SetPathValue("id", "m1")
	w := httptest.NewRecorder()
	h.ApproveMerchant(w, req)

	if w.Code != http.StatusConflict {
		t.Errorf("expected 409 for already approved merchant, got %d", w.Code)
	}
}

func TestAdminApproveMerchant_NotFound(t *testing.T) {
	h, _ := setupAdminTest(t)
	req := httptest.NewRequest(http.MethodPost, "/admin/merchants/nonexistent/approve", nil)
	req.SetPathValue("id", "nonexistent")
	w := httptest.NewRecorder()
	h.ApproveMerchant(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
}

func TestAdminSuspendMerchant_Success(t *testing.T) {
	h, repos := setupAdminTest(t)
	addPendingMerchant(t, repos, "m1", "Merchant One")
	repos.Merchants.UpdateStatus(context.Background(), "m1", "approved")
	addTokenForMerchant(t, repos, "jti-1", "m1", "user-1")
	addTokenForMerchant(t, repos, "jti-2", "m1", "user-2")

	req := httptest.NewRequest(http.MethodPost, "/admin/merchants/m1/suspend", nil)
	req.SetPathValue("id", "m1")
	w := httptest.NewRecorder()
	h.SuspendMerchant(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	merchant, _ := repos.Merchants.Get(context.Background(), "m1")
	if merchant.Status != "suspended" {
		t.Errorf("expected status suspended, got %s", merchant.Status)
	}

	tok1, _ := repos.Tokens.GetByJTI(context.Background(), "jti-1")
	if tok1.RevokedAt == nil {
		t.Error("expected token jti-1 to be revoked")
	}
	tok2, _ := repos.Tokens.GetByJTI(context.Background(), "jti-2")
	if tok2.RevokedAt == nil {
		t.Error("expected token jti-2 to be revoked")
	}
}

func TestAdminSuspendMerchant_AlreadySuspended(t *testing.T) {
	h, repos := setupAdminTest(t)
	addPendingMerchant(t, repos, "m1", "Merchant One")
	repos.Merchants.UpdateStatus(context.Background(), "m1", "suspended")

	req := httptest.NewRequest(http.MethodPost, "/admin/merchants/m1/suspend", nil)
	req.SetPathValue("id", "m1")
	w := httptest.NewRecorder()
	h.SuspendMerchant(w, req)

	if w.Code != http.StatusConflict {
		t.Errorf("expected 409 for already suspended, got %d", w.Code)
	}
}

func TestAdminSuspendMerchant_NotFound(t *testing.T) {
	h, _ := setupAdminTest(t)
	req := httptest.NewRequest(http.MethodPost, "/admin/merchants/nonexistent/suspend", nil)
	req.SetPathValue("id", "nonexistent")
	w := httptest.NewRecorder()
	h.SuspendMerchant(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
}

func TestAdminSetRateLimit_Success(t *testing.T) {
	h, repos := setupAdminTest(t)
	addPendingMerchant(t, repos, "m1", "Merchant One")

	body := `{"tier":"premium"}`
	req := httptest.NewRequest(http.MethodPost, "/admin/merchants/m1/rate-limit", strings.NewReader(body))
	req.SetPathValue("id", "m1")
	w := httptest.NewRecorder()
	h.SetRateLimit(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}

	merchant, _ := repos.Merchants.Get(context.Background(), "m1")
	if merchant.RateLimitTier != "premium" {
		t.Errorf("expected tier premium, got %s", merchant.RateLimitTier)
	}
}

func TestAdminSetRateLimit_InvalidTier(t *testing.T) {
	h, repos := setupAdminTest(t)
	addPendingMerchant(t, repos, "m1", "Merchant One")

	body := `{"tier":"ultra"}`
	req := httptest.NewRequest(http.MethodPost, "/admin/merchants/m1/rate-limit", strings.NewReader(body))
	req.SetPathValue("id", "m1")
	w := httptest.NewRecorder()
	h.SetRateLimit(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for invalid tier, got %d", w.Code)
	}
}

func TestAdminSetRateLimit_EmptyTier(t *testing.T) {
	h, repos := setupAdminTest(t)
	addPendingMerchant(t, repos, "m1", "Merchant One")

	body := `{"tier":""}`
	req := httptest.NewRequest(http.MethodPost, "/admin/merchants/m1/rate-limit", strings.NewReader(body))
	req.SetPathValue("id", "m1")
	w := httptest.NewRecorder()
	h.SetRateLimit(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for empty tier, got %d", w.Code)
	}
}

func TestAdminSetRateLimit_NotFound(t *testing.T) {
	h, _ := setupAdminTest(t)
	body := `{"tier":"premium"}`
	req := httptest.NewRequest(http.MethodPost, "/admin/merchants/nonexistent/rate-limit", strings.NewReader(body))
	req.SetPathValue("id", "nonexistent")
	w := httptest.NewRecorder()
	h.SetRateLimit(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
}
