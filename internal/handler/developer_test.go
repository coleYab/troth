package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coleYab/troth/internal/repository"
	devsvc "github.com/coleYab/troth/internal/service/developer"
	oauthsvc "github.com/coleYab/troth/internal/service/oauth"
)

func setupDeveloperTest(t *testing.T) (*DeveloperHandler, *repository.Repositories) {
	t.Helper()
	repos := repository.NewMockRepositories()
	devSvc := devsvc.NewService(repos)
	oauthSvc := oauthsvc.NewService(repos)
	oauthSvc.InitSigner()
	h := NewDeveloperHandler(devSvc, oauthSvc)
	return h, repos
}

func TestRegisterApp_HappyPath(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	body := `{"name":"My App","redirect_uris":["https://example.com/cb"]}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	h.RegisterApp(w, r)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", w.Code, w.Body.String())
	}

	var resp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&resp)

	if resp["client_id"] == "" {
		t.Error("expected non-empty client_id")
	}
	if resp["client_secret"] == "" {
		t.Error("expected non-empty client_secret")
	}
}

func TestRegisterApp_InvalidBody(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps", strings.NewReader("not json"))
	r.Header.Set("Content-Type", "application/json")
	h.RegisterApp(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestRegisterApp_EmptyName(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	body := `{"name":"","redirect_uris":["https://example.com/cb"]}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	h.RegisterApp(w, r)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w.Code)
	}
}

func TestGetApp_HappyPath(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	regBody := `{"name":"Get Test","redirect_uris":["https://example.com/cb"]}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps", strings.NewReader(regBody))
	r.Header.Set("Content-Type", "application/json")
	h.RegisterApp(w, r)

	var regResp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&regResp)
	app := regResp["app"].(map[string]interface{})
	appID := app["id"].(string)

	w2 := httptest.NewRecorder()
	r2, _ := http.NewRequest(http.MethodGet, "/developer/apps/"+appID, nil)
	r2.SetPathValue("id", appID)
	h.GetApp(w2, r2)

	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w2.Code, w2.Body.String())
	}

	var getResp map[string]interface{}
	json.NewDecoder(w2.Body).Decode(&getResp)
	if getResp["name"] != "Get Test" {
		t.Errorf("expected 'Get Test', got %s", getResp["name"])
	}
}

func TestGetApp_NotFound(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/developer/apps/nonexistent", nil)
	r.SetPathValue("id", "nonexistent")
	h.GetApp(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
}

func TestUpdateApp_HappyPath(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	regBody := `{"name":"Original","redirect_uris":["https://example.com/cb"]}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps", strings.NewReader(regBody))
	r.Header.Set("Content-Type", "application/json")
	h.RegisterApp(w, r)

	var regResp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&regResp)
	app := regResp["app"].(map[string]interface{})
	appID := app["id"].(string)

	updateBody := `{"name":"Updated","redirect_uris":["https://updated.com/cb"]}`
	w2 := httptest.NewRecorder()
	r2, _ := http.NewRequest(http.MethodPut, "/developer/apps/"+appID, strings.NewReader(updateBody))
	r2.Header.Set("Content-Type", "application/json")
	r2.SetPathValue("id", appID)
	h.UpdateApp(w2, r2)

	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w2.Code, w2.Body.String())
	}

	w3 := httptest.NewRecorder()
	r3, _ := http.NewRequest(http.MethodGet, "/developer/apps/"+appID, nil)
	r3.SetPathValue("id", appID)
	h.GetApp(w3, r3)

	var getResp map[string]interface{}
	json.NewDecoder(w3.Body).Decode(&getResp)
	if getResp["name"] != "Updated" {
		t.Errorf("expected 'Updated', got %s", getResp["name"])
	}
}

func TestUpdateApp_NotFound(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	body := `{"name":"New","redirect_uris":["https://example.com/cb"]}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPut, "/developer/apps/nonexistent", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("id", "nonexistent")
	h.UpdateApp(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
}

func TestSetSandboxProfile_HappyPath(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	regBody := `{"name":"Sandbox App","redirect_uris":["https://example.com/cb"]}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps", strings.NewReader(regBody))
	r.Header.Set("Content-Type", "application/json")
	h.RegisterApp(w, r)

	var regResp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&regResp)
	app := regResp["app"].(map[string]interface{})
	appID := app["id"].(string)

	profileBody := `{"profile":"adult"}`
	w2 := httptest.NewRecorder()
	r2, _ := http.NewRequest(http.MethodPost, "/developer/apps/"+appID+"/sandbox-profile", strings.NewReader(profileBody))
	r2.Header.Set("Content-Type", "application/json")
	r2.SetPathValue("id", appID)
	h.SetSandboxProfile(w2, r2)

	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w2.Code, w2.Body.String())
	}

	var profileResp map[string]interface{}
	json.NewDecoder(w2.Body).Decode(&profileResp)
	if profileResp["profile"] != "adult" {
		t.Errorf("expected 'adult', got %s", profileResp["profile"])
	}
}

func TestSetSandboxProfile_Invalid(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	regBody := `{"name":"Bad Profile","redirect_uris":["https://example.com/cb"]}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps", strings.NewReader(regBody))
	r.Header.Set("Content-Type", "application/json")
	h.RegisterApp(w, r)

	var regResp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&regResp)
	app := regResp["app"].(map[string]interface{})
	appID := app["id"].(string)

	profileBody := `{"profile":"bogus"}`
	w2 := httptest.NewRecorder()
	r2, _ := http.NewRequest(http.MethodPost, "/developer/apps/"+appID+"/sandbox-profile", strings.NewReader(profileBody))
	r2.Header.Set("Content-Type", "application/json")
	r2.SetPathValue("id", appID)
	h.SetSandboxProfile(w2, r2)

	if w2.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", w2.Code)
	}
}

func TestSetSandboxProfile_NotFound(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	profileBody := `{"profile":"adult"}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps/nonexistent/sandbox-profile", strings.NewReader(profileBody))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("id", "nonexistent")
	h.SetSandboxProfile(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
}

func TestSandboxLogin_NoProfile(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	regBody := `{"name":"No Profile","redirect_uris":["https://example.com/cb"]}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps", strings.NewReader(regBody))
	r.Header.Set("Content-Type", "application/json")
	h.RegisterApp(w, r)

	var regResp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&regResp)
	app := regResp["app"].(map[string]interface{})
	appID := app["id"].(string)

	loginBody := `{"redirect_uri":"https://example.com/cb"}`
	w2 := httptest.NewRecorder()
	r2, _ := http.NewRequest(http.MethodPost, "/developer/apps/"+appID+"/sandbox-login", strings.NewReader(loginBody))
	r2.Header.Set("Content-Type", "application/json")
	r2.SetPathValue("id", appID)
	h.SandboxLogin(w2, r2)

	if w2.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d: %s", w2.Code, w2.Body.String())
	}
}

func TestSandboxLogin_HappyPath(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	regBody := `{"name":"Sandbox Login App","redirect_uris":["https://example.com/cb"]}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps", strings.NewReader(regBody))
	r.Header.Set("Content-Type", "application/json")
	h.RegisterApp(w, r)

	var regResp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&regResp)
	app := regResp["app"].(map[string]interface{})
	appID := app["id"].(string)

	profileBody := `{"profile":"adult"}`
	w2 := httptest.NewRecorder()
	r2, _ := http.NewRequest(http.MethodPost, "/developer/apps/"+appID+"/sandbox-profile", strings.NewReader(profileBody))
	r2.Header.Set("Content-Type", "application/json")
	r2.SetPathValue("id", appID)
	h.SetSandboxProfile(w2, r2)

	if w2.Code != http.StatusOK {
		t.Fatalf("expected 200 setting profile, got %d", w2.Code)
	}

	loginBody := `{"redirect_uri":"https://example.com/cb","scope":"openid"}`
	w3 := httptest.NewRecorder()
	r3, _ := http.NewRequest(http.MethodPost, "/developer/apps/"+appID+"/sandbox-login", strings.NewReader(loginBody))
	r3.Header.Set("Content-Type", "application/json")
	r3.SetPathValue("id", appID)
	h.SandboxLogin(w3, r3)

	if w3.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w3.Code, w3.Body.String())
	}

	var loginResp map[string]interface{}
	json.NewDecoder(w3.Body).Decode(&loginResp)
	if loginResp["code"] == "" {
		t.Error("expected non-empty authorization code")
	}
}

func TestSandboxLogin_AppNotFound(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	loginBody := `{"redirect_uri":"https://example.com/cb"}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps/nonexistent/sandbox-login", strings.NewReader(loginBody))
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("id", "nonexistent")
	h.SandboxLogin(w, r)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}
}

func TestSDKHandler_ServesJS(t *testing.T) {
	sdk := NewSDKHandler()
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodGet, "/sdk/verify-button.js", nil)
	sdk.VerifyButtonJS(w, r)

	if w.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", w.Code)
	}
	ct := w.Header().Get("Content-Type")
	if ct != "application/javascript" {
		t.Errorf("expected application/javascript, got %s", ct)
	}
	if w.Body.Len() == 0 {
		t.Error("expected non-empty JS response")
	}
}

func TestSandboxLogin_ThenTokenExchange(t *testing.T) {
	h, repos := setupDeveloperTest(t)

	regBody := `{"name":"E2E App","redirect_uris":["https://example.com/cb"]}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps", strings.NewReader(regBody))
	r.Header.Set("Content-Type", "application/json")
	h.RegisterApp(w, r)

	var regResp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&regResp)
	clientSecret := regResp["client_secret"].(string)
	app := regResp["app"].(map[string]interface{})
	clientID := app["client_id"].(string)
	appID := app["id"].(string)

	profileBody := `{"profile":"adult"}`
	w2 := httptest.NewRecorder()
	r2, _ := http.NewRequest(http.MethodPost, "/developer/apps/"+appID+"/sandbox-profile", strings.NewReader(profileBody))
	r2.Header.Set("Content-Type", "application/json")
	r2.SetPathValue("id", appID)
	h.SetSandboxProfile(w2, r2)

	loginBody := `{"redirect_uri":"https://example.com/cb","scope":"openid"}`
	w3 := httptest.NewRecorder()
	r3, _ := http.NewRequest(http.MethodPost, "/developer/apps/"+appID+"/sandbox-login", strings.NewReader(loginBody))
	r3.Header.Set("Content-Type", "application/json")
	r3.SetPathValue("id", appID)
	h.SandboxLogin(w3, r3)

	var loginResp map[string]interface{}
	json.NewDecoder(w3.Body).Decode(&loginResp)
	code := loginResp["code"].(string)
	codeVerifier := loginResp["code_verifier"].(string)

	tokenResult, err := h.oauthSvc.Token(r.Context(), &oauthsvc.TokenParams{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Code:         code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: codeVerifier,
	})
	if err != nil {
		t.Fatalf("token exchange failed: %v", err)
	}
	if tokenResult.AccessToken == "" {
		t.Error("expected non-empty access token")
	}
	if tokenResult.TokenType != "Bearer" {
		t.Errorf("expected Bearer, got %s", tokenResult.TokenType)
	}

	introResult, err := h.oauthSvc.Introspect(r.Context(), &oauthsvc.IntrospectParams{
		Token:    tokenResult.AccessToken,
		ClientID: clientID,
	})
	if err != nil {
		t.Fatalf("introspect failed: %v", err)
	}
	if !introResult.Active {
		t.Fatal("expected active token after sandbox flow")
	}
	if introResult.Is18Plus == nil || !*introResult.Is18Plus {
		t.Error("expected is_18_plus from adult sandbox profile")
	}
	_ = repos
}

func TestSandboxLogin_UnderageTokenDenied(t *testing.T) {
	h, _ := setupDeveloperTest(t)

	regBody := `{"name":"Underage App","redirect_uris":["https://example.com/cb"]}`
	w := httptest.NewRecorder()
	r, _ := http.NewRequest(http.MethodPost, "/developer/apps", strings.NewReader(regBody))
	r.Header.Set("Content-Type", "application/json")
	h.RegisterApp(w, r)

	var regResp map[string]interface{}
	json.NewDecoder(w.Body).Decode(&regResp)
	clientSecret := regResp["client_secret"].(string)
	app := regResp["app"].(map[string]interface{})
	clientID := app["client_id"].(string)
	appID := app["id"].(string)

	profileBody := `{"profile":"underage"}`
	w2 := httptest.NewRecorder()
	r2, _ := http.NewRequest(http.MethodPost, "/developer/apps/"+appID+"/sandbox-profile", strings.NewReader(profileBody))
	r2.Header.Set("Content-Type", "application/json")
	r2.SetPathValue("id", appID)
	h.SetSandboxProfile(w2, r2)

	loginBody := `{"redirect_uri":"https://example.com/cb","scope":"openid"}`
	w3 := httptest.NewRecorder()
	r3, _ := http.NewRequest(http.MethodPost, "/developer/apps/"+appID+"/sandbox-login", strings.NewReader(loginBody))
	r3.Header.Set("Content-Type", "application/json")
	r3.SetPathValue("id", appID)
	h.SandboxLogin(w3, r3)

	var loginResp map[string]interface{}
	json.NewDecoder(w3.Body).Decode(&loginResp)
	code := loginResp["code"].(string)
	codeVerifier := loginResp["code_verifier"].(string)

	_, err := h.oauthSvc.Token(r.Context(), &oauthsvc.TokenParams{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Code:         code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: codeVerifier,
	})
	if err == nil {
		t.Fatal("expected token exchange to fail for underage user")
	}
}
