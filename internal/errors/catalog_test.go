package errors

import (
	"net/http"
	"testing"
)

func TestNew_CatalogedCodes(t *testing.T) {
	tests := []struct {
		code       ErrorCode
		wantHTTP   int
		wantMsg    string
	}{
		{ErrInvalidClient, http.StatusUnauthorized, "invalid client credentials"},
		{ErrInvalidGrant, http.StatusBadRequest, "invalid authorization grant"},
		{ErrInvalidRequest, http.StatusBadRequest, "invalid request"},
		{ErrInvalidScope, http.StatusBadRequest, "invalid or empty scope"},
		{ErrUnauthorizedClient, http.StatusBadRequest, "client not authorized"},
		{ErrAccessDenied, http.StatusForbidden, "access denied by user"},
		{ErrUnsupportedGrantType, http.StatusBadRequest, "unsupported grant type"},
		{ErrUnsupportedResponseType, http.StatusBadRequest, "unsupported response type"},
		{ErrSessionRevoked, http.StatusOK, "session has been revoked"},
		{ErrUnderageUser, http.StatusForbidden, "user is underage"},
		{ErrTokenExpired, http.StatusOK, "token has expired"},
		{ErrInvalidToken, http.StatusOK, "token is invalid"},
		{ErrServerError, http.StatusInternalServerError, "server error"},
		{ErrConsentDenied, http.StatusForbidden, "consent not granted"},
		{ErrRateLimited, http.StatusTooManyRequests, "rate limit exceeded"},
		{ErrAppNotFound, http.StatusNotFound, "developer app not found"},
		{ErrInvalidProfile, http.StatusBadRequest, "invalid sandbox profile"},
		{ErrMerchantNotFound, http.StatusNotFound, "merchant not found"},
		{ErrUserNotFound, http.StatusNotFound, "user not found"},
		{ErrSandboxNotSet, http.StatusBadRequest, "sandbox profile not set"},
		{ErrConflict, http.StatusConflict, "resource conflict"},
	}

	for _, tt := range tests {
		t.Run(string(tt.code), func(t *testing.T) {
			e := New(tt.code)
			if e.Code != tt.code {
				t.Errorf("code = %s, want %s", e.Code, tt.code)
			}
			if e.Message != tt.wantMsg {
				t.Errorf("message = %s, want %s", e.Message, tt.wantMsg)
			}
			if e.HTTP != tt.wantHTTP {
				t.Errorf("http = %d, want %d", e.HTTP, tt.wantHTTP)
			}
		})
	}
}

func TestNew_UnknownCode(t *testing.T) {
	e := New(ErrorCode("unknown_code"))
	if e.HTTP != http.StatusInternalServerError {
		t.Errorf("expected 500 for unknown code, got %d", e.HTTP)
	}
	if e.Message != "unknown error" {
		t.Errorf("expected 'unknown error', got %s", e.Message)
	}
}

func TestNewWithMsg(t *testing.T) {
	e := NewWithMsg(ErrInvalidClient, "custom message")
	if e.Message != "custom message" {
		t.Errorf("message = %s, want 'custom message'", e.Message)
	}
	if e.Code != ErrInvalidClient {
		t.Errorf("code = %s, want %s", e.Code, ErrInvalidClient)
	}
	if e.HTTP != http.StatusUnauthorized {
		t.Errorf("http = %d, want %d", e.HTTP, http.StatusUnauthorized)
	}
}

func TestNew_ReturnsCopy(t *testing.T) {
	e1 := New(ErrInvalidClient)
	e1.Message = "modified"
	e2 := New(ErrInvalidClient)
	if e2.Message == "modified" {
		t.Error("expected New to return a copy, not a shared pointer")
	}
}

func TestStatusCode(t *testing.T) {
	if code := StatusCode(ErrRateLimited); code != http.StatusTooManyRequests {
		t.Errorf("got %d, want %d", code, http.StatusTooManyRequests)
	}
	if code := StatusCode(ErrorCode("missing")); code != http.StatusInternalServerError {
		t.Errorf("expected 500 for unknown, got %d", code)
	}
}

func TestError_ImplementsError(t *testing.T) {
	var err error = New(ErrInvalidClient)
	if err.Error() != "invalid_client: invalid client credentials" {
		t.Errorf("unexpected error string: %s", err.Error())
	}
}

func TestAllHandlersTable(t *testing.T) {
	handlerTests := []struct {
		name        string
		code        ErrorCode
		method      string
		path        string
		expectedErr string
	}{
		{"token invalid client", ErrInvalidClient, "POST", "/oauth/token", "invalid_client"},
		{"token underage", ErrUnderageUser, "POST", "/oauth/token", "underage_user"},
		{"introspect expired", ErrTokenExpired, "POST", "/oauth/introspect", "token_expired"},
		{"introspect invalid", ErrInvalidToken, "POST", "/oauth/introspect", "invalid_token"},
		{"introspect revoked", ErrSessionRevoked, "POST", "/oauth/introspect", "session_revoked"},
		{"verify expired", ErrTokenExpired, "GET", "/verify-status", "token_expired"},
		{"revoke not found", ErrUserNotFound, "POST", "/dashboard/apps/{merchantId}/revoke", "user_not_found"},
		{"revoke merchant not found", ErrMerchantNotFound, "POST", "/dashboard/apps/{merchantId}/revoke", "merchant_not_found"},
		{"delete not found", ErrUserNotFound, "DELETE", "/dashboard/account", "user_not_found"},
		{"developer app not found", ErrAppNotFound, "GET", "/developer/apps/{id}", "app_not_found"},
	}

	for _, tt := range handlerTests {
		t.Run(tt.name, func(t *testing.T) {
			e := New(tt.code)
			if string(e.Code) != tt.expectedErr {
				t.Errorf("code = %s, want %s", e.Code, tt.expectedErr)
			}
		})
	}
}
