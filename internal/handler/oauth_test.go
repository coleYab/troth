package handler

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coleYab/troth/internal/repository"
	oauthsvc "github.com/coleYab/troth/internal/service/oauth"
)

func setupOAuthTest(t *testing.T) (*OAuthHandler, *repository.Repositories) {
	t.Helper()
	repos := repository.NewMockRepositories()
	svc := oauthsvc.NewService(repos)
	h := NewOAuthHandler(svc)

	_, err := repos.Merchants.Create(context.Background(), "merchant-1", "", "Test Merchant", []string{"https://example.com/cb"}, "standard")
	if err != nil {
		t.Fatal(err)
	}
	repos.Merchants.UpdateStatus(context.Background(), "merchant-1", "approved")

	_, err = repos.Consents.Create(context.Background(), "user-1", "merchant-1", []string{"openid", "profile"})
	if err != nil {
		t.Fatal(err)
	}

	return h, repos
}

func setupOAuthTestWithSigner(t *testing.T) (*OAuthHandler, *repository.Repositories, string) {
	t.Helper()
	repos := repository.NewMockRepositories()
	svc := oauthsvc.NewService(repos)
	if err := svc.InitSigner(); err != nil {
		t.Fatal(err)
	}
	h := NewOAuthHandler(svc)

	_, err := repos.Merchants.Create(context.Background(), "merchant-1", "", "Test Merchant", []string{"https://example.com/cb"}, "standard")
	if err != nil {
		t.Fatal(err)
	}
	repos.Merchants.UpdateStatus(context.Background(), "merchant-1", "approved")

	user, err := repos.Users.Create(context.Background(), "pairwise-user-1", "esignet-ref-1", nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = repos.Consents.Create(context.Background(), user.ID, "merchant-1", []string{"openid", "profile"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = repos.AgeAssertions.Create(context.Background(), user.ID, true, "esignet-claim", time.Now().Add(365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	return h, repos, user.ID
}

func pkceChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func buildAuthorizeURL(base string, params map[string]string) string {
	v := url.Values{}
	for k, val := range params {
		v.Set(k, val)
	}
	return base + "?" + v.Encode()
}

func TestOAuthAuthorize_HappyPath(t *testing.T) {
	h, _ := setupOAuthTest(t)

	challenge := pkceChallenge("verifier-123")
	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "merchant-1",
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "code",
		"scope":                 "openid profile",
		"state":                 "state-xyz",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
		"user_id":               "user-1",
	})

	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("expected 302, got %d", resp.StatusCode)
	}

	location := resp.Header.Get("Location")
	if !strings.HasPrefix(location, "https://example.com/cb?code=") {
		t.Errorf("expected redirect to callback with code, got %s", location)
	}
	if !strings.Contains(location, "&state=state-xyz") {
		t.Errorf("expected state in redirect, got %s", location)
	}
}

func TestOAuthAuthorize_MissingClientID(t *testing.T) {
	h, _ := setupOAuthTest(t)

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "code",
		"code_challenge":        pkceChallenge("verifier"),
		"code_challenge_method": "S256",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("expected 302 redirect with error, got %d", resp.StatusCode)
	}
	location := resp.Header.Get("Location")
	if !strings.Contains(location, "error=invalid_request") {
		t.Errorf("expected invalid_request in redirect, got %s", location)
	}
}

func TestOAuthAuthorize_MissingRedirectURI(t *testing.T) {
	h, _ := setupOAuthTest(t)

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "merchant-1",
		"response_type":         "code",
		"code_challenge":        pkceChallenge("verifier"),
		"code_challenge_method": "S256",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}
}

func TestOAuthAuthorize_UnknownClientRedirect(t *testing.T) {
	h, _ := setupOAuthTest(t)

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "nonexistent",
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "code",
		"scope":                 "openid",
		"state":                 "state-1",
		"code_challenge":        pkceChallenge("verifier"),
		"code_challenge_method": "S256",
		"user_id":               "user-1",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("expected 302 redirect, got %d", resp.StatusCode)
	}

	location := resp.Header.Get("Location")
	if !strings.Contains(location, "error=unauthorized_client") {
		t.Errorf("expected unauthorized_client error, got %s", location)
	}
	if !strings.Contains(location, "state=state-1") {
		t.Errorf("expected state preserved in error redirect, got %s", location)
	}
}

func TestOAuthAuthorize_RedirectURIMismatch(t *testing.T) {
	h, _ := setupOAuthTest(t)

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "merchant-1",
		"redirect_uri":          "https://evil.com/cb",
		"response_type":         "code",
		"scope":                 "openid",
		"state":                 "state-1",
		"code_challenge":        pkceChallenge("verifier"),
		"code_challenge_method": "S256",
		"user_id":               "user-1",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("expected 302 redirect, got %d", resp.StatusCode)
	}
	location := resp.Header.Get("Location")
	if !strings.Contains(location, "error=invalid_request") {
		t.Errorf("expected invalid_request error, got %s", location)
	}
}

func TestOAuthAuthorize_UnsupportedResponseType(t *testing.T) {
	h, _ := setupOAuthTest(t)

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "merchant-1",
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "token",
		"scope":                 "openid",
		"state":                 "state-1",
		"code_challenge":        pkceChallenge("verifier"),
		"code_challenge_method": "S256",
		"user_id":               "user-1",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	location := resp.Header.Get("Location")
	if !strings.Contains(location, "error=unsupported_response_type") {
		t.Errorf("expected unsupported_response_type error, got %s", location)
	}
}

func TestOAuthAuthorize_MissingPKCE(t *testing.T) {
	h, _ := setupOAuthTest(t)

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "merchant-1",
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "code",
		"scope":                 "openid",
		"state":                 "state-1",
		"code_challenge_method": "S256",
		"user_id":               "user-1",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	location := resp.Header.Get("Location")
	if !strings.Contains(location, "error=invalid_request") {
		t.Errorf("expected invalid_request error for missing challenge, got %s", location)
	}
}

func TestOAuthAuthorize_InvalidPKCEMethod(t *testing.T) {
	h, _ := setupOAuthTest(t)

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "merchant-1",
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "code",
		"scope":                 "openid",
		"state":                 "state-1",
		"code_challenge":        "challenge",
		"code_challenge_method": "plain",
		"user_id":               "user-1",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	location := resp.Header.Get("Location")
	if !strings.Contains(location, "error=invalid_request") {
		t.Errorf("expected invalid_request error for wrong method, got %s", location)
	}
}

func TestOAuthAuthorize_EmptyScope(t *testing.T) {
	h, _ := setupOAuthTest(t)

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "merchant-1",
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "code",
		"code_challenge":        pkceChallenge("verifier"),
		"code_challenge_method": "S256",
		"user_id":               "user-1",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	location := resp.Header.Get("Location")
	if !strings.Contains(location, "error=invalid_scope") {
		t.Errorf("expected invalid_scope error, got %s", location)
	}
}

func TestOAuthAuthorize_ConsentDenied(t *testing.T) {
	h, repos := setupOAuthTest(t)
	repos.Consents.Create(context.Background(), "user-2", "merchant-1", []string{"email"})

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "merchant-1",
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "code",
		"scope":                 "openid",
		"state":                 "state-1",
		"code_challenge":        pkceChallenge("verifier"),
		"code_challenge_method": "S256",
		"user_id":               "user-2",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()

	h.Authorize(w, req)
	resp := w.Result()
	location := resp.Header.Get("Location")
	if !strings.Contains(location, "error=access_denied") {
		t.Errorf("expected access_denied error, got %s", location)
	}
}

func TestOAuthAuthorize_ConsentScopeMismatch(t *testing.T) {
	h, _ := setupOAuthTest(t)

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "merchant-1",
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "code",
		"scope":                 "openid email",
		"state":                 "state-1",
		"code_challenge":        pkceChallenge("verifier"),
		"code_challenge_method": "S256",
		"user_id":               "user-1",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	location := resp.Header.Get("Location")
	if !strings.Contains(location, "error=access_denied") {
		t.Errorf("expected access_denied error, got %s", location)
	}
}

func TestOAuthAuthorize_NoConsentAtAll(t *testing.T) {
	h, repos := setupOAuthTest(t)
	repos.Consents.Create(context.Background(), "user-2", "merchant-1", []string{"openid"})
	_ = h

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "merchant-1",
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "code",
		"scope":                 "openid",
		"state":                 "state-1",
		"code_challenge":        pkceChallenge("verifier"),
		"code_challenge_method": "S256",
		"user_id":               "user-3",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	location := resp.Header.Get("Location")
	if !strings.Contains(location, "error=access_denied") {
		t.Errorf("expected access_denied error for no consent, got %s", location)
	}
}

func TestOAuthAuthorize_UnapprovedClient(t *testing.T) {
	h, repos := setupOAuthTest(t)
	repos.Merchants.Create(context.Background(), "pending-client", "hash", "Pending", []string{"https://example.com/cb"}, "standard")
	_ = h

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "pending-client",
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "code",
		"scope":                 "openid",
		"state":                 "state-1",
		"code_challenge":        pkceChallenge("verifier"),
		"code_challenge_method": "S256",
		"user_id":               "user-1",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	location := resp.Header.Get("Location")
	if !strings.Contains(location, "error=unauthorized_client") {
		t.Errorf("expected unauthorized_client error for unapproved client, got %s", location)
	}
}

func TestOAuthAuthorize_ServerErrorHidesDetails(t *testing.T) {
	h, _ := setupOAuthTest(t)

	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "merchant-1",
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "code",
		"scope":                 "openid",
		"state":                 "state-1",
		"code_challenge":        pkceChallenge("verifier"),
		"code_challenge_method": "S256",
		"user_id":               "user-999",
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)

	resp := w.Result()
	location := resp.Header.Get("Location")
	if !strings.Contains(location, "error=access_denied") {
		t.Errorf("expected access_denied for missing consent, got %s", location)
	}
}

func performAuthorizeWithUser(t *testing.T, h *OAuthHandler, userID string) string {
	t.Helper()
	challenge := pkceChallenge("test-verifier-123")
	rawURL := buildAuthorizeURL("/oauth/authorize", map[string]string{
		"client_id":             "merchant-1",
		"redirect_uri":          "https://example.com/cb",
		"response_type":         "code",
		"scope":                 "openid",
		"state":                 "state-1",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
		"user_id":               userID,
	})
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	w := httptest.NewRecorder()
	h.Authorize(w, req)
	resp := w.Result()
	location := resp.Header.Get("Location")
	if !strings.HasPrefix(location, "https://example.com/cb?code=") {
		t.Fatalf("expected redirect with code, got %s", location)
	}
	u, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse location: %v", err)
	}
	return u.Query().Get("code")
}

func performAuthorize(t *testing.T, h *OAuthHandler) string {
	t.Helper()
	return performAuthorizeWithUser(t, h, "user-1")
}

func TestOAuthToken_HappyPath(t *testing.T) {
	h, _, userID := setupOAuthTestWithSigner(t)
	code := performAuthorizeWithUser(t, h, userID)

	body := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"merchant-1"},
		"code":          {code},
		"redirect_uri":  {"https://example.com/cb"},
		"code_verifier": {"test-verifier-123"},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Token(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var result map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&result)
	resp.Body.Close()

	if result["access_token"] == nil || result["access_token"] == "" {
		t.Error("expected non-empty access_token")
	}
	if result["token_type"] != "Bearer" {
		t.Errorf("expected Bearer, got %v", result["token_type"])
	}
	if result["expires_in"] == nil {
		t.Error("expected expires_in")
	}
}

func TestOAuthToken_InvalidGrantType(t *testing.T) {
	h, _, _ := setupOAuthTestWithSigner(t)

	body := url.Values{
		"grant_type": {"client_credentials"},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Token(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}

	var result map[string]string
	json.NewDecoder(resp.Body).Decode(&result)
	resp.Body.Close()
	if result["error"] != "unsupported_grant_type" {
		t.Errorf("expected unsupported_grant_type, got %s", result["error"])
	}
}

func TestOAuthToken_InvalidClient(t *testing.T) {
	h, _, userID := setupOAuthTestWithSigner(t)
	code := performAuthorizeWithUser(t, h, userID)

	body := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"nonexistent"},
		"code":          {code},
		"redirect_uri":  {"https://example.com/cb"},
		"code_verifier": {"test-verifier-123"},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Token(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", resp.StatusCode)
	}

	var result map[string]string
	json.NewDecoder(resp.Body).Decode(&result)
	resp.Body.Close()
	if result["error"] != "invalid_client" {
		t.Errorf("expected invalid_client, got %s", result["error"])
	}
}

func TestOAuthToken_InvalidGrant(t *testing.T) {
	h, _, _ := setupOAuthTestWithSigner(t)

	body := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"merchant-1"},
		"code":          {"bogus-code"},
		"redirect_uri":  {"https://example.com/cb"},
		"code_verifier": {"test-verifier-123"},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Token(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", resp.StatusCode)
	}

	var result map[string]string
	json.NewDecoder(resp.Body).Decode(&result)
	resp.Body.Close()
	if result["error"] != "invalid_grant" {
		t.Errorf("expected invalid_grant, got %s", result["error"])
	}
}

func TestOAuthJWKS(t *testing.T) {
	h, _, _ := setupOAuthTestWithSigner(t)

	req := httptest.NewRequest(http.MethodGet, "/.well-known/jwks.json", nil)
	w := httptest.NewRecorder()
	h.JWKS(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var result map[string][]map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&result)
	resp.Body.Close()

	keys := result["keys"]
	if len(keys) == 0 {
		t.Fatal("expected at least one JWK key")
	}

	hasRSA := false
	hasEC := false
	for _, k := range keys {
		switch k["alg"] {
		case "RS256":
			hasRSA = true
		case "ES256":
			hasEC = true
		}
	}
	if !hasRSA {
		t.Error("expected RS256 key in JWKS")
	}
	if !hasEC {
		t.Error("expected ES256 key in JWKS")
	}
}

func TestOAuthIntrospect_ActiveToken(t *testing.T) {
	h, _, userID := setupOAuthTestWithSigner(t)
	code := performAuthorizeWithUser(t, h, userID)

	body := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"merchant-1"},
		"code":          {code},
		"redirect_uri":  {"https://example.com/cb"},
		"code_verifier": {"test-verifier-123"},
	}
	tokenReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenW := httptest.NewRecorder()
	h.Token(tokenW, tokenReq)
	tokenResp := tokenW.Result()
	var tokenBody map[string]interface{}
	json.NewDecoder(tokenResp.Body).Decode(&tokenBody)
	tokenResp.Body.Close()

	accessToken := tokenBody["access_token"].(string)

	introBody := url.Values{"token": {accessToken}}
	introReq := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(introBody.Encode()))
	introReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	introW := httptest.NewRecorder()
	h.Introspect(introW, introReq)

	var introResult map[string]interface{}
	json.NewDecoder(introW.Result().Body).Decode(&introResult)
	introW.Result().Body.Close()

	if introResult["active"] != true {
		t.Errorf("expected active=true, got %v", introResult["active"])
	}
}

func TestOAuthIntrospect_InvalidToken(t *testing.T) {
	h, _, _ := setupOAuthTestWithSigner(t)

	introBody := url.Values{"token": {"bogus-token"}}
	introReq := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(introBody.Encode()))
	introReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	introW := httptest.NewRecorder()
	h.Introspect(introW, introReq)

	var introResult map[string]interface{}
	json.NewDecoder(introW.Result().Body).Decode(&introResult)
	introW.Result().Body.Close()

	if introResult["active"] != false {
		t.Errorf("expected active=false, got %v", introResult["active"])
	}
}

func TestOAuthVerifyStatus_ValidToken(t *testing.T) {
	h, _, userID := setupOAuthTestWithSigner(t)
	code := performAuthorizeWithUser(t, h, userID)

	body := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"merchant-1"},
		"code":          {code},
		"redirect_uri":  {"https://example.com/cb"},
		"code_verifier": {"test-verifier-123"},
	}
	tokenReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenW := httptest.NewRecorder()
	h.Token(tokenW, tokenReq)
	tokenResp := tokenW.Result()
	var tokenBody map[string]interface{}
	json.NewDecoder(tokenResp.Body).Decode(&tokenBody)
	tokenResp.Body.Close()

	accessToken := tokenBody["access_token"].(string)

	verifyReq := httptest.NewRequest(http.MethodGet, "/verify-status?token="+accessToken, nil)
	verifyW := httptest.NewRecorder()
	h.VerifyStatus(verifyW, verifyReq)

	var verifyResult map[string]interface{}
	json.NewDecoder(verifyW.Result().Body).Decode(&verifyResult)
	verifyW.Result().Body.Close()

	if verifyResult["valid"] != true {
		t.Errorf("expected valid=true, got %v", verifyResult["valid"])
	}
	if verifyResult["is_18_plus"] != true {
		t.Errorf("expected is_18_plus=true, got %v", verifyResult["is_18_plus"])
	}
}

func TestOAuthVerifyStatus_InvalidToken(t *testing.T) {
	h, _, _ := setupOAuthTestWithSigner(t)

	verifyReq := httptest.NewRequest(http.MethodGet, "/verify-status?token=bogus", nil)
	verifyW := httptest.NewRecorder()
	h.VerifyStatus(verifyW, verifyReq)

	var verifyResult map[string]interface{}
	json.NewDecoder(verifyW.Result().Body).Decode(&verifyResult)
	verifyW.Result().Body.Close()

	if verifyResult["valid"] != false {
		t.Errorf("expected valid=false, got %v", verifyResult["valid"])
	}
}

func TestOAuthVerifyStatus_NoToken(t *testing.T) {
	h, _, _ := setupOAuthTestWithSigner(t)

	verifyReq := httptest.NewRequest(http.MethodGet, "/verify-status", nil)
	verifyW := httptest.NewRecorder()
	h.VerifyStatus(verifyW, verifyReq)

	if verifyW.Result().StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", verifyW.Result().StatusCode)
	}
}

func TestOAuthIntrospect_MissingToken(t *testing.T) {
	h, _, _ := setupOAuthTestWithSigner(t)

	introReq := httptest.NewRequest(http.MethodPost, "/oauth/introspect", nil)
	introReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	introW := httptest.NewRecorder()
	h.Introspect(introW, introReq)

	if introW.Result().StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", introW.Result().StatusCode)
	}
}

func TestOAuthToken_InvalidForm(t *testing.T) {
	h, _, _ := setupOAuthTestWithSigner(t)

	req := httptest.NewRequest(http.MethodPost, "/oauth/token", nil)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	h.Token(w, req)

	if w.Result().StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Result().StatusCode)
	}
}

func TestOAuthToken_ClientSecretMismatch(t *testing.T) {
	h, repos, _ := setupOAuthTestWithSigner(t)
	repos.Merchants.Create(context.Background(), "merchant-secure", hashClientSecret("correct-secret"), "Secure Merchant", []string{"https://example.com/cb"}, "standard")
	repos.Merchants.UpdateStatus(context.Background(), "merchant-secure", "approved")

	_ = h

	t.Run("wrong secret rejected", func(t *testing.T) {
		body := url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {"merchant-secure"},
			"client_secret": {"wrong-secret"},
			"code":          {"bogus"},
			"redirect_uri":  {"https://example.com/cb"},
			"code_verifier": {"verifier"},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(body.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.Token(w, req)
		if w.Result().StatusCode != http.StatusUnauthorized {
			t.Errorf("expected 401 for wrong secret, got %d", w.Result().StatusCode)
		}
	})
}

func hashClientSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
