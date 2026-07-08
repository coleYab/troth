package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	esignet "github.com/coleYab/troth/internal/mock/esignet"
	"github.com/coleYab/troth/internal/repository"
)

func startMockIdP(t *testing.T, profile esignet.Profile) string {
	t.Helper()
	mockServer, err := esignet.NewMockServer("http://localhost:0", profile)
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(mockServer.Handler())
	t.Cleanup(srv.Close)

	baseURL := srv.URL
	mockServer, err = esignet.NewMockServer(baseURL, profile)
	if err != nil {
		t.Fatal(err)
	}

	srv.Config.Handler = mockServer.Handler()

	return baseURL
}

func setupHandlerTest(t *testing.T, profile esignet.Profile) (*AuthHandler, *repository.Repositories, string) {
	t.Helper()
	baseURL := startMockIdP(t, profile)

	repos := repository.NewMockRepositories()

	oidcCfg := OIDCConfig{
		Issuer:       baseURL,
		ClientID:     "troth-client",
		ClientSecret: "mock-secret",
		RedirectURI:  "http://localhost:8080/auth/esignet/callback",
		Scopes:       []string{"openid", "age"},
		HTTPClient:   http.DefaultClient,
		Leeway:       30 * time.Second,
	}
	oidc := NewOIDCClient(oidcCfg)

	authCfg := &Config{
		EsignetIssuer:       baseURL,
		EsignetClientID:     "troth-client",
		EsignetClientSecret: "mock-secret",
		EsignetRedirectURI:  "http://localhost:8080/auth/esignet/callback",
		EsignetScopes:       "openid age",
		Sandbox:             true,
	}

	store := NewStore(5 * time.Minute)
	handler := NewAuthHandler(authCfg, oidc, store, repos)

	return handler, repos, baseURL
}

func noRedirectGet(url string) (*http.Response, error) {
	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client.Get(url)
}

func getCodeFromAuthorize(t *testing.T, baseURL, state, nonce string) (code, stateParam string) {
	t.Helper()
	authURL := fmt.Sprintf("%s/authorize?response_type=code&client_id=troth-client&redirect_uri=http://localhost:8080/auth/esignet/callback&scope=openid+age&state=%s&nonce=%s",
		baseURL, state, nonce)

	authResp, err := noRedirectGet(authURL)
	if err != nil {
		t.Fatal(err)
	}
	defer authResp.Body.Close()

	if authResp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from authorize, got %d", authResp.StatusCode)
	}

	callbackURL := authResp.Header.Get("Location")
	if callbackURL == "" {
		t.Fatal("missing Location header from authorize")
	}

	parsedURL, _ := urlParse(callbackURL)
	code = parsedURL.query["code"]
	stateParam = parsedURL.query["state"]

	if code == "" {
		t.Fatal("missing code in callback URL")
	}
	return
}

func TestHandler_LoginRedirects(t *testing.T) {
	handler, _, _ := setupHandlerTest(t, esignet.ProfileAdult)

	req := httptest.NewRequest(http.MethodGet, "/auth/esignet/login", nil)
	w := httptest.NewRecorder()

	handler.Login(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("expected 302, got %d", resp.StatusCode)
	}

	location := resp.Header.Get("Location")
	if !strings.Contains(location, "response_type=code") {
		t.Error("expected response_type=code in redirect")
	}
	if !strings.Contains(location, "client_id=troth-client") {
		t.Error("expected client_id in redirect")
	}
	if !strings.Contains(location, "state=") {
		t.Error("expected state in redirect")
	}
	if !strings.Contains(location, "nonce=") {
		t.Error("expected nonce in redirect")
	}
}

func TestHandler_Callback_AdultVerified(t *testing.T) {
	handler, repos, baseURL := setupHandlerTest(t, esignet.ProfileAdult)

	state, nonce := handler.store.GenerateState()
	code, stateParam := getCodeFromAuthorize(t, baseURL, state, nonce)

	req := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?code="+code+"&state="+stateParam, nil)
	w := httptest.NewRecorder()
	handler.Callback(w, req)

	resp := w.Result()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var cr CallbackResponse
	json.NewDecoder(resp.Body).Decode(&cr)
	resp.Body.Close()

	if !cr.Success {
		t.Fatalf("expected success, got error: %s", cr.Error)
	}
	if cr.Is18Plus == nil || !*cr.Is18Plus {
		t.Error("expected is_18_plus true")
	}
	if cr.UserID == "" {
		t.Error("expected user_id")
	}
	if cr.AgeAssertion == "" {
		t.Error("expected age_assertion_id")
	}

	user, err := repos.Users.Get(context.Background(), cr.UserID)
	if err != nil {
		t.Fatal(err)
	}
	_ = user

	assertions, err := repos.AgeAssertions.ListByUser(context.Background(), cr.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if len(assertions) == 0 {
		t.Error("expected at least one age assertion")
	}
}

func TestHandler_Callback_Underage(t *testing.T) {
	handler, _, baseURL := setupHandlerTest(t, esignet.ProfileUnderage)

	state, nonce := handler.store.GenerateState()
	code, stateParam := getCodeFromAuthorize(t, baseURL, state, nonce)

	req := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?code="+code+"&state="+stateParam, nil)
	w := httptest.NewRecorder()
	handler.Callback(w, req)

	var cr CallbackResponse
	json.NewDecoder(w.Result().Body).Decode(&cr)
	w.Result().Body.Close()

	if !cr.Success {
		t.Fatalf("expected success, got error: %s", cr.Error)
	}
	if cr.Is18Plus == nil || *cr.Is18Plus {
		t.Error("expected is_18_plus false")
	}
}

func TestHandler_Callback_ClaimMissing(t *testing.T) {
	handler, _, baseURL := setupHandlerTest(t, esignet.ProfileClaimMissing)

	state, nonce := handler.store.GenerateState()
	code, stateParam := getCodeFromAuthorize(t, baseURL, state, nonce)

	req := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?code="+code+"&state="+stateParam, nil)
	w := httptest.NewRecorder()
	handler.Callback(w, req)

	var cr CallbackResponse
	json.NewDecoder(w.Result().Body).Decode(&cr)
	w.Result().Body.Close()

	if !cr.Success {
		t.Fatalf("expected success, got error: %s", cr.Error)
	}
	if cr.Is18Plus != nil {
		t.Error("expected nil is_18_plus for missing claim")
	}
}

func TestHandler_Callback_InvalidState(t *testing.T) {
	handler, _, _ := setupHandlerTest(t, esignet.ProfileAdult)

	req := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?code=some-code&state=invalid-state", nil)
	w := httptest.NewRecorder()
	handler.Callback(w, req)

	var cr CallbackResponse
	json.NewDecoder(w.Result().Body).Decode(&cr)
	w.Result().Body.Close()

	if cr.Success {
		t.Fatal("expected failure for invalid state")
	}
	if !strings.Contains(cr.Error, "state") {
		t.Errorf("expected state-related error, got: %s", cr.Error)
	}
}

func TestHandler_Callback_MissingCode(t *testing.T) {
	handler, _, _ := setupHandlerTest(t, esignet.ProfileAdult)

	req := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?state=some-state", nil)
	w := httptest.NewRecorder()
	handler.Callback(w, req)

	var cr CallbackResponse
	json.NewDecoder(w.Result().Body).Decode(&cr)
	w.Result().Body.Close()

	if cr.Success {
		t.Fatal("expected failure for missing code")
	}
}

func TestHandler_Callback_ErrorParam(t *testing.T) {
	handler, _, _ := setupHandlerTest(t, esignet.ProfileAdult)

	req := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?error=access_denied&error_description=user+cancelled", nil)
	w := httptest.NewRecorder()
	handler.Callback(w, req)

	var cr CallbackResponse
	json.NewDecoder(w.Result().Body).Decode(&cr)
	w.Result().Body.Close()

	if cr.Success {
		t.Fatal("expected failure for error param")
	}
	if !strings.Contains(cr.Error, "access_denied") {
		t.Errorf("expected access_denied in error, got: %s", cr.Error)
	}
}

func TestHandler_Callback_ExpiredCode(t *testing.T) {
	handler, _, baseURL := setupHandlerTest(t, esignet.ProfileAdult)

	state, nonce := handler.store.GenerateState()
	code, stateParam := getCodeFromAuthorize(t, baseURL, state, nonce)

	// First use should succeed
	req1 := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?code="+code+"&state="+stateParam, nil)
	w1 := httptest.NewRecorder()
	handler.Callback(w1, req1)

	var cr1 CallbackResponse
	json.NewDecoder(w1.Result().Body).Decode(&cr1)
	w1.Result().Body.Close()
	if !cr1.Success {
		t.Fatalf("first use should succeed: %s", cr1.Error)
	}

	// Second use should fail (code already consumed by mock server)
	req2 := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?code="+code+"&state="+stateParam, nil)
	w2 := httptest.NewRecorder()
	handler.Callback(w2, req2)

	var cr2 CallbackResponse
	json.NewDecoder(w2.Result().Body).Decode(&cr2)
	w2.Result().Body.Close()
	if cr2.Success {
		t.Fatal("expected failure for reusing code")
	}
}

type parsedURL struct {
	query map[string]string
}

func urlParse(rawurl string) (*parsedURL, error) {
	parts := strings.SplitN(rawurl, "?", 2)
	if len(parts) != 2 {
		return &parsedURL{query: make(map[string]string)}, nil
	}
	query := make(map[string]string)
	for _, pair := range strings.Split(parts[1], "&") {
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) == 2 {
			query[kv[0]] = kv[1]
		}
	}
	return &parsedURL{query: query}, nil
}

func TestHandler_Callback_UserCreationFails(t *testing.T) {
	handler, repos, baseURL := setupHandlerTest(t, esignet.ProfileAdult)

	repository.MockCreateUserError(repos, fmt.Errorf("db unavailable"))
	t.Cleanup(func() { repository.MockCreateUserError(repos, nil) })

	state, nonce := handler.store.GenerateState()
	code, stateParam := getCodeFromAuthorize(t, baseURL, state, nonce)

	req := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?code="+code+"&state="+stateParam, nil)
	w := httptest.NewRecorder()
	handler.Callback(w, req)

	var cr CallbackResponse
	json.NewDecoder(w.Result().Body).Decode(&cr)
	w.Result().Body.Close()

	if cr.Success {
		t.Fatal("expected failure when user creation fails")
	}
}

func TestHandler_Callback_AgeAssertionCreationFails(t *testing.T) {
	handler, repos, baseURL := setupHandlerTest(t, esignet.ProfileAdult)

	repository.MockCreateAgeAssertionError(repos, fmt.Errorf("db unavailable"))
	t.Cleanup(func() { repository.MockCreateAgeAssertionError(repos, nil) })

	state, nonce := handler.store.GenerateState()
	code, stateParam := getCodeFromAuthorize(t, baseURL, state, nonce)

	req := httptest.NewRequest(http.MethodGet, "/auth/esignet/callback?code="+code+"&state="+stateParam, nil)
	w := httptest.NewRecorder()
	handler.Callback(w, req)

	var cr CallbackResponse
	json.NewDecoder(w.Result().Body).Decode(&cr)
	w.Result().Body.Close()

	if cr.Success {
		t.Fatal("expected failure when age assertion creation fails")
	}
}
