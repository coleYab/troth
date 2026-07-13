package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coleYab/troth/internal/repository"
	consentsvc "github.com/coleYab/troth/internal/service/consent"
)

func setupConsentTest(t *testing.T) (*ConsentHandler, *repository.Repositories) {
	t.Helper()
	repos := repository.NewMockRepositories()
	svc := consentsvc.NewService(repos)
	handler := NewConsentHandler(svc)

	_, err := repos.Merchants.Create(context.Background(), "merchant-1", "hash", "Test Merchant", []string{"https://example.com/cb"}, "standard")
	if err != nil {
		t.Fatal(err)
	}

	return handler, repos
}

func TestConsentPreview_GET_Success(t *testing.T) {
	h, _ := setupConsentTest(t)

	req := httptest.NewRequest(http.MethodGet, "/consent/preview?merchant_id=merchant-1&scope=openid+profile", nil)
	w := httptest.NewRecorder()
	h.Preview(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()

	if body["merchant_name"] != "Test Merchant" {
		t.Errorf("expected 'Test Merchant', got '%v'", body["merchant_name"])
	}
	if body["dob_not_included"] != true {
		t.Error("expected dob_not_included true")
	}
	if body["fin_not_included"] != true {
		t.Error("expected fin_not_included true")
	}
	scopes, ok := body["requested_scopes"].([]interface{})
	if !ok || len(scopes) != 2 {
		t.Errorf("expected 2 scopes, got %v", body["requested_scopes"])
	}
}

func TestConsentPreview_GET_NoMerchantID(t *testing.T) {
	h, _ := setupConsentTest(t)

	req := httptest.NewRequest(http.MethodGet, "/consent/preview", nil)
	w := httptest.NewRecorder()
	h.Preview(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestConsentPreview_GET_MerchantNotFound(t *testing.T) {
	h, _ := setupConsentTest(t)

	req := httptest.NewRequest(http.MethodGet, "/consent/preview?merchant_id=nonexistent", nil)
	w := httptest.NewRecorder()
	h.Preview(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestConsentPreview_GET_NoScopes(t *testing.T) {
	h, _ := setupConsentTest(t)

	req := httptest.NewRequest(http.MethodGet, "/consent/preview?merchant_id=merchant-1", nil)
	w := httptest.NewRecorder()
	h.Preview(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()

	if scopes, ok := body["requested_scopes"]; !ok || scopes != nil {
		t.Errorf("expected nil scopes, got %v", scopes)
	}
}

func TestConsentApprove_POST_Success(t *testing.T) {
	h, _ := setupConsentTest(t)

	reqBody := `{"user_id":"user-1","merchant_id":"merchant-1","scopes":["openid","profile"]}`
	req := httptest.NewRequest(http.MethodPost, "/consent/approve", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Approve(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()

	if body["success"] != true {
		t.Error("expected success true")
	}
	if body["consent_id"] == "" {
		t.Error("expected non-empty consent_id")
	}
}

func TestConsentApprove_POST_MissingFields(t *testing.T) {
	h, _ := setupConsentTest(t)

	tests := []struct {
		name string
		body string
	}{
		{"missing both", `{}`},
		{"missing user_id", `{"merchant_id":"merchant-1"}`},
		{"missing merchant_id", `{"user_id":"user-1"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/consent/approve", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.Approve(w, req)

			resp := w.Result()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("expected 400, got %d", resp.StatusCode)
			}
		})
	}
}

func TestConsentApprove_POST_MerchantNotFound(t *testing.T) {
	h, _ := setupConsentTest(t)

	reqBody := `{"user_id":"user-1","merchant_id":"nonexistent","scopes":["openid"]}`
	req := httptest.NewRequest(http.MethodPost, "/consent/approve", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Approve(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestConsentApprove_POST_InvalidJSON(t *testing.T) {
	h, _ := setupConsentTest(t)

	req := httptest.NewRequest(http.MethodPost, "/consent/approve", strings.NewReader(`{invalid json}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Approve(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestConsentDeny_POST_Success(t *testing.T) {
	h, repos := setupConsentTest(t)

	reqBody := `{"user_id":"user-1","merchant_id":"merchant-1"}`
	req := httptest.NewRequest(http.MethodPost, "/consent/deny", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Deny(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()

	if body["success"] != true {
		t.Error("expected success true")
	}

	logs, err := repos.AuditLogs.ListByActor(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 {
		t.Errorf("expected 1 audit log, got %d", len(logs))
	}
}

func TestConsentDeny_POST_MissingFields(t *testing.T) {
	h, _ := setupConsentTest(t)

	tests := []struct {
		name string
		body string
	}{
		{"missing both", `{}`},
		{"missing user_id", `{"merchant_id":"merchant-1"}`},
		{"missing merchant_id", `{"user_id":"user-1"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/consent/deny", strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.Deny(w, req)

			resp := w.Result()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("expected 400, got %d", resp.StatusCode)
			}
		})
	}
}

func TestConsentDeny_POST_MerchantNotFound(t *testing.T) {
	h, _ := setupConsentTest(t)

	reqBody := `{"user_id":"user-1","merchant_id":"nonexistent"}`
	req := httptest.NewRequest(http.MethodPost, "/consent/deny", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Deny(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expected 404, got %d", resp.StatusCode)
	}
}

func TestConsentDeny_POST_InvalidJSON(t *testing.T) {
	h, _ := setupConsentTest(t)

	req := httptest.NewRequest(http.MethodPost, "/consent/deny", strings.NewReader(`{invalid}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Deny(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestParseScopes(t *testing.T) {
	tests := []struct {
		input string
		count int
	}{
		{"", 0},
		{"openid", 1},
		{"openid profile", 2},
		{"openid profile email", 3},
		{"  spaced  ", 1},
	}
	for _, tt := range tests {
		result := parseScopes(tt.input)
		if len(result) != tt.count {
			t.Errorf("parseScopes(%q) = %d, want %d", tt.input, len(result), tt.count)
		}
	}
}

func TestConsentPreview_GET_EmptyBody(t *testing.T) {
	h, _ := setupConsentTest(t)

	req := httptest.NewRequest(http.MethodGet, "/consent/preview?merchant_id=merchant-1", nil)
	w := httptest.NewRecorder()
	h.Preview(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}
}

func TestConsentPreview_GET_ResponseStructure(t *testing.T) {
	h, _ := setupConsentTest(t)

	req := httptest.NewRequest(http.MethodGet, "/consent/preview?merchant_id=merchant-1&scope=openid", nil)
	w := httptest.NewRecorder()
	h.Preview(w, req)

	var resp consentPreviewResponse
	json.NewDecoder(w.Result().Body).Decode(&resp)
	w.Result().Body.Close()

	if resp.MerchantName != "Test Merchant" {
		t.Errorf("expected 'Test Merchant', got '%s'", resp.MerchantName)
	}
	if !resp.DOBNotIncluded {
		t.Error("expected DOBNotIncluded true")
	}
	if !resp.FINNotIncluded {
		t.Error("expected FINNotIncluded true")
	}
}

func TestConsentApprove_POST_ResponseStructure(t *testing.T) {
	h, _ := setupConsentTest(t)

	body := bytes.NewReader([]byte(`{"user_id":"user-1","merchant_id":"merchant-1","scopes":["openid"]}`))
	req := httptest.NewRequest(http.MethodPost, "/consent/approve", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Approve(w, req)

	var resp consentActionResponse
	json.NewDecoder(w.Result().Body).Decode(&resp)
	w.Result().Body.Close()

	if !resp.Success {
		t.Fatal("expected success")
	}
	if resp.ConsentID == "" {
		t.Error("expected consent_id")
	}
}

func TestConsentDeny_POST_ResponseStructure(t *testing.T) {
	h, _ := setupConsentTest(t)

	body := bytes.NewReader([]byte(`{"user_id":"user-1","merchant_id":"merchant-1"}`))
	req := httptest.NewRequest(http.MethodPost, "/consent/deny", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Deny(w, req)

	var resp consentActionResponse
	json.NewDecoder(w.Result().Body).Decode(&resp)
	w.Result().Body.Close()

	if !resp.Success {
		t.Fatal("expected success")
	}
}

func TestConsentHandler_Routes(t *testing.T) {
	h, _ := setupConsentTest(t)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /consent/preview", h.Preview)
	mux.HandleFunc("POST /consent/approve", h.Approve)
	mux.HandleFunc("POST /consent/deny", h.Deny)

	tests := []struct {
		method string
		path   string
		body   string
		status int
	}{
		{"GET", "/consent/preview?merchant_id=merchant-1&scope=openid", "", 200},
		{"POST", "/consent/approve", `{"user_id":"user-1","merchant_id":"merchant-1","scopes":["openid"]}`, 200},
		{"POST", "/consent/deny", `{"user_id":"user-1","merchant_id":"merchant-1"}`, 200},
	}
	for _, tt := range tests {
		var req *http.Request
		if tt.body != "" {
			req = httptest.NewRequest(tt.method, tt.path, strings.NewReader(tt.body))
			req.Header.Set("Content-Type", "application/json")
		} else {
			req = httptest.NewRequest(tt.method, tt.path, nil)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Result().StatusCode != tt.status {
			t.Errorf("%s %s: expected %d, got %d", tt.method, tt.path, tt.status, w.Result().StatusCode)
		}
	}
}

func TestConsentApprove_POST_CreateFails(t *testing.T) {
	h, repos := setupConsentTest(t)

	repository.MockCreateConsentError(repos, fmt.Errorf("consent repo failure"))
	t.Cleanup(func() { repository.MockCreateConsentError(repos, nil) })

	reqBody := `{"user_id":"user-1","merchant_id":"merchant-1","scopes":["openid"]}`
	req := httptest.NewRequest(http.MethodPost, "/consent/approve", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Approve(w, req)

	resp := w.Result()
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", resp.StatusCode)
	}
}

func TestConsentDeny_POST_CreateAuditFails(t *testing.T) {
	h, repos := setupConsentTest(t)

	repository.MockCreateAuditError(repos, fmt.Errorf("audit repo failure"))
	t.Cleanup(func() { repository.MockCreateAuditError(repos, nil) })

	reqBody := `{"user_id":"user-1","merchant_id":"merchant-1"}`
	req := httptest.NewRequest(http.MethodPost, "/consent/deny", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.Deny(w, req)

	resp := w.Result()
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", resp.StatusCode)
	}
}
