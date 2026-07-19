package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/coleYab/troth/internal/repository"
)

func setupService(t *testing.T) (*Service, *repository.Repositories) {
	t.Helper()
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	return svc, repos
}

func addMerchant(t *testing.T, repos *repository.Repositories, clientID, name string, redirectURIs []string) {
	t.Helper()
	if redirectURIs == nil {
		redirectURIs = []string{"https://example.com/cb"}
	}
	_, err := repos.Merchants.Create(context.Background(), clientID, "hash", name, redirectURIs, "standard")
	if err != nil {
		t.Fatal(err)
	}
	repos.Merchants.UpdateStatus(context.Background(), clientID, "approved")
}

func addConsent(t *testing.T, repos *repository.Repositories, userID, merchantID string, scopes []string) {
	t.Helper()
	_, err := repos.Consents.Create(context.Background(), userID, merchantID, scopes)
	if err != nil {
		t.Fatal(err)
	}
}

func pkceChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func TestAuthorize_UnknownClient(t *testing.T) {
	svc, _ := setupService(t)

	_, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "nonexistent",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		CodeChallenge:      pkceChallenge("verifier"),
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})
	if !errors.Is(err, ErrClientNotFound) {
		t.Fatalf("expected ErrClientNotFound, got %v", err)
	}
}

func TestAuthorize_ClientNotApproved(t *testing.T) {
	svc, repos := setupService(t)
	_, err := repos.Merchants.Create(context.Background(), "pending-client", "hash", "Pending", []string{"https://example.com/cb"}, "standard")
	if err != nil {
		t.Fatal(err)
	}

	_, err = svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "pending-client",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		CodeChallenge:      pkceChallenge("verifier"),
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})
	if !errors.Is(err, ErrClientNotApproved) {
		t.Fatalf("expected ErrClientNotApproved, got %v", err)
	}
}

func TestAuthorize_InvalidRedirectURI(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", []string{"https://example.com/cb"})

	_, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://evil.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		CodeChallenge:      pkceChallenge("verifier"),
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})
	if !errors.Is(err, ErrInvalidRedirectURI) {
		t.Fatalf("expected ErrInvalidRedirectURI, got %v", err)
	}
}

func TestAuthorize_UnsupportedResponseType(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", nil)

	_, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "token",
		Scope:              "openid",
		CodeChallenge:      pkceChallenge("verifier"),
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})
	if !errors.Is(err, ErrUnsupportedResponseType) {
		t.Fatalf("expected ErrUnsupportedResponseType, got %v", err)
	}
}

func TestAuthorize_InvalidCodeChallengeMethod(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", nil)

	_, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		CodeChallenge:      "challenge",
		CodeChallengeMethod: "plain",
		UserID:             "user-1",
	})
	if !errors.Is(err, ErrInvalidCodeChallengeMethod) {
		t.Fatalf("expected ErrInvalidCodeChallengeMethod, got %v", err)
	}
}

func TestAuthorize_MissingCodeChallenge(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", nil)

	_, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		CodeChallenge:      "",
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})
	if !errors.Is(err, ErrMissingCodeChallenge) {
		t.Fatalf("expected ErrMissingCodeChallenge, got %v", err)
	}
}

func TestAuthorize_EmptyScope(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", nil)

	_, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "",
		CodeChallenge:      pkceChallenge("verifier"),
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})
	if !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("expected ErrInvalidScope, got %v", err)
	}
}

func TestAuthorize_ConsentDenied(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", nil)

	_, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		CodeChallenge:      pkceChallenge("verifier"),
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})
	if !errors.Is(err, ErrConsentDenied) {
		t.Fatalf("expected ErrConsentDenied, got %v", err)
	}
}

func TestAuthorize_ConsentScopeMismatch(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", nil)
	addConsent(t, repos, "user-1", "merchant-1", []string{"openid"})

	_, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid profile",
		CodeChallenge:      pkceChallenge("verifier"),
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})
	if !errors.Is(err, ErrConsentDenied) {
		t.Fatalf("expected ErrConsentDenied, got %v", err)
	}
}

func TestAuthorize_HappyPath(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", nil)
	addConsent(t, repos, "user-1", "merchant-1", []string{"openid", "profile"})

	challenge := pkceChallenge("my-verifier-123")
	result, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid profile",
		State:              "state-abc",
		CodeChallenge:      challenge,
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Code == "" {
		t.Fatal("expected non-empty authorization code")
	}
	if result.State != "state-abc" {
		t.Errorf("expected state-abc, got %s", result.State)
	}

	codeEntity, err := repos.AuthorizationCodes.Get(context.Background(), result.Code)
	if err != nil {
		t.Fatal(err)
	}
	if codeEntity.CodeChallenge != challenge {
		t.Errorf("expected challenge %s, got %s", challenge, codeEntity.CodeChallenge)
	}
	if codeEntity.Scope != "openid profile" {
		t.Errorf("expected openid profile, got %s", codeEntity.Scope)
	}
	if codeEntity.Used {
		t.Error("expected new code to be unused")
	}
	if codeEntity.ClientID != "merchant-1" {
		t.Errorf("expected merchant-1, got %s", codeEntity.ClientID)
	}
	if codeEntity.RedirectURI != "https://example.com/cb" {
		t.Errorf("expected https://example.com/cb, got %s", codeEntity.RedirectURI)
	}
}

func TestRedeem_HappyPath(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", nil)
	addConsent(t, repos, "user-1", "merchant-1", []string{"openid"})

	challenge := pkceChallenge("my-verifier-123")
	result, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		CodeChallenge:      challenge,
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	redeemed, err := svc.Redeem(context.Background(), &RedeemParams{
		Code:         result.Code,
		ClientID:     "merchant-1",
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "my-verifier-123",
	})
	if err != nil {
		t.Fatal(err)
	}
	if redeemed.UserID != "user-1" {
		t.Errorf("expected user-1, got %s", redeemed.UserID)
	}

	codeEntity, _ := repos.AuthorizationCodes.Get(context.Background(), result.Code)
	if !codeEntity.Used {
		t.Error("expected code to be marked used after redeem")
	}
}

func TestRedeem_CodeNotFound(t *testing.T) {
	svc, _ := setupService(t)

	_, err := svc.Redeem(context.Background(), &RedeemParams{
		Code:         "nonexistent",
		ClientID:     "merchant-1",
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "verifier",
	})
	if err == nil {
		t.Fatal("expected error for nonexistent code")
	}
}

func TestRedeem_ExpiredCode(t *testing.T) {
	svc, repos := setupService(t)
	frozen := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return frozen }

	repos.AuthorizationCodes.Create(context.Background(), "expired-code", "merchant-1", "user-1", "openid", pkceChallenge("verifier"), "S256", "https://example.com/cb", "fam-1", frozen.Add(-1*time.Hour))

	_, err := svc.Redeem(context.Background(), &RedeemParams{
		Code:         "expired-code",
		ClientID:     "merchant-1",
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "verifier",
	})
	if !errors.Is(err, ErrCodeExpired) {
		t.Fatalf("expected ErrCodeExpired, got %v", err)
	}
}

func TestRedeem_UsedCodeRevokesFamily(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", nil)
	addConsent(t, repos, "user-1", "merchant-1", []string{"openid"})

	challenge := pkceChallenge("verifier")
	result, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		CodeChallenge:      challenge,
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})
	if err != nil {
		t.Fatal(err)
	}

	codeEntity, _ := repos.AuthorizationCodes.Get(context.Background(), result.Code)
	family := codeEntity.CodeFamily

	repos.AuthorizationCodes.Create(context.Background(), "sibling-code", "merchant-1", "user-1", "openid", challenge, "S256", "https://example.com/cb", family, time.Now().Add(5*time.Minute))

	svc.Redeem(context.Background(), &RedeemParams{
		Code:         result.Code,
		ClientID:     "merchant-1",
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "verifier",
	})

	_, err = svc.Redeem(context.Background(), &RedeemParams{
		Code:         result.Code,
		ClientID:     "merchant-1",
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "verifier",
	})
	if !errors.Is(err, ErrCodeReuseDetected) {
		t.Fatalf("expected ErrCodeReuseDetected, got %v", err)
	}

	sibling, _ := repos.AuthorizationCodes.Get(context.Background(), "sibling-code")
	if sibling == nil || !sibling.Used {
		t.Error("expected sibling code to also be revoked (family revocation)")
	}
}

func TestRedeem_ClientIDMismatch(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", nil)
	addConsent(t, repos, "user-1", "merchant-1", []string{"openid"})

	challenge := pkceChallenge("verifier")
	result, _ := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		CodeChallenge:      challenge,
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})

	_, err := svc.Redeem(context.Background(), &RedeemParams{
		Code:         result.Code,
		ClientID:     "different-merchant",
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "verifier",
	})
	if err == nil {
		t.Fatal("expected error for client_id mismatch")
	}
}

func TestRedeem_RedirectURIMismatch(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", nil)
	addConsent(t, repos, "user-1", "merchant-1", []string{"openid"})

	challenge := pkceChallenge("verifier")
	result, _ := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		CodeChallenge:      challenge,
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})

	_, err := svc.Redeem(context.Background(), &RedeemParams{
		Code:         result.Code,
		ClientID:     "merchant-1",
		RedirectURI:  "https://evil.com/cb",
		CodeVerifier: "verifier",
	})
	if err == nil {
		t.Fatal("expected error for redirect_uri mismatch")
	}
}

func TestRedeem_WrongVerifier(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant", nil)
	addConsent(t, repos, "user-1", "merchant-1", []string{"openid"})

	challenge := pkceChallenge("correct-verifier")
	result, _ := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		CodeChallenge:      challenge,
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})

	_, err := svc.Redeem(context.Background(), &RedeemParams{
		Code:         result.Code,
		ClientID:     "merchant-1",
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "wrong-verifier",
	})
	if err == nil {
		t.Fatal("expected error for wrong code_verifier")
	}
}

func TestVerifyPKCE(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	expected := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if got := pkceChallenge(verifier); got != expected {
		t.Errorf("PKCE S256 mismatch: got %s, want %s", got, expected)
	}
	if !verifyPKCE(verifier, expected) {
		t.Error("verifyPKCE returned false for correct pair")
	}
	if verifyPKCE("wrong-verifier", expected) {
		t.Error("verifyPKCE returned true for wrong verifier")
	}
}

func TestScopesCovered(t *testing.T) {
	tests := []struct {
		name     string
		req      string
		granted  []string
		expected bool
	}{
		{"all covered", "openid profile", []string{"openid", "profile", "email"}, true},
		{"subset covered", "openid", []string{"openid"}, true},
		{"missing scope", "openid email", []string{"openid"}, false},
		{"empty request", "", []string{"openid"}, true},
		{"empty granted", "openid", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scopesCovered(tt.req, tt.granted)
			if got != tt.expected {
				t.Errorf("expected %v, got %v", tt.expected, got)
			}
		})
	}
}

func TestBuildRedirectError(t *testing.T) {
	url := BuildRedirectError("https://example.com/cb", "state-1", "invalid_request", "bad request")
	expected := "https://example.com/cb?error=invalid_request&error_description=bad+request&state=state-1"
	if url != expected {
		t.Errorf("expected %s, got %s", expected, url)
	}

	url = BuildRedirectError("https://example.com/cb", "", "server_error", "error")
	expected = "https://example.com/cb?error=server_error&error_description=error"
	if url != expected {
		t.Errorf("expected %s, got %s", expected, url)
	}
}

func TestGenerateCode(t *testing.T) {
	code1, family1, err := generateCode()
	if err != nil {
		t.Fatal(err)
	}
	if len(code1) == 0 {
		t.Error("expected non-empty code")
	}
	if len(family1) == 0 {
		t.Error("expected non-empty family")
	}

	code2, family2, _ := generateCode()
	if code1 == code2 {
		t.Error("expected unique codes")
	}
	if family1 == family2 {
		t.Error("expected unique families")
	}
}

func setupTokenTest(t *testing.T) (*Service, *repository.Repositories, string) {
	t.Helper()
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	if err := svc.InitSigner(); err != nil {
		t.Fatal(err)
	}

	repos.Merchants.Create(context.Background(), "merchant-1", "", "Test Merchant", []string{"https://example.com/cb"}, "standard")
	repos.Merchants.UpdateStatus(context.Background(), "merchant-1", "approved")

	user, err := repos.Users.Create(context.Background(), "pairwise-user-1", "esignet-ref-1", nil)
	if err != nil {
		t.Fatal(err)
	}

	repos.Consents.Create(context.Background(), user.ID, "merchant-1", []string{"openid", "profile"})
	repos.AgeAssertions.Create(context.Background(), user.ID, true, "esignet-claim", time.Now().Add(365*24*time.Hour))

	return svc, repos, user.ID
}

func authorizeForTokenTest(t *testing.T, svc *Service, userID string) string {
	t.Helper()
	challenge := pkceChallenge("test-verifier-for-token")
	result, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:            "merchant-1",
		RedirectURI:         "https://example.com/cb",
		ResponseType:        "code",
		Scope:               "openid",
		State:               "state-test",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		UserID:              userID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return result.Code
}

func TestToken_HappyPath(t *testing.T) {
	svc, _, userID := setupTokenTest(t)
	code := authorizeForTokenTest(t, svc, userID)

	result, err := svc.Token(context.Background(), &TokenParams{
		ClientID:     "merchant-1",
		Code:         code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "test-verifier-for-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.AccessToken == "" {
		t.Fatal("expected access token")
	}
	if result.TokenType != "Bearer" {
		t.Errorf("expected Bearer, got %s", result.TokenType)
	}
	if result.ExpiresIn <= 0 {
		t.Errorf("expected positive expires_in, got %d", result.ExpiresIn)
	}
	if result.Scope != "openid" {
		t.Errorf("expected scope openid, got %s", result.Scope)
	}
}

func TestToken_NoSigner(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)

	_, err := svc.Token(context.Background(), &TokenParams{})
	if err == nil {
		t.Fatal("expected error when no signer configured")
	}
}

func TestToken_InvalidClient(t *testing.T) {
	svc, _, userID := setupTokenTest(t)
	code := authorizeForTokenTest(t, svc, userID)

	_, err := svc.Token(context.Background(), &TokenParams{
		ClientID:     "nonexistent",
		Code:         code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "test-verifier-for-token",
	})
	if err == nil {
		t.Fatal("expected error for invalid client")
	}
	if !errors.Is(err, ErrInvalidClient) {
		t.Errorf("expected ErrInvalidClient, got %v", err)
	}
}

func TestToken_UnderageUser(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	svc.InitSigner()

	repos.Merchants.Create(context.Background(), "merchant-1", "", "Test Merchant", []string{"https://example.com/cb"}, "standard")
	repos.Merchants.UpdateStatus(context.Background(), "merchant-1", "approved")

	user, _ := repos.Users.Create(context.Background(), "underage-user", "esignet-ref-2", nil)
	repos.Consents.Create(context.Background(), user.ID, "merchant-1", []string{"openid"})
	repos.AgeAssertions.Create(context.Background(), user.ID, false, "esignet-claim", time.Now().Add(365*24*time.Hour))

	challenge := pkceChallenge("underage-verifier")
	authzResult, _ := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:            "merchant-1",
		RedirectURI:         "https://example.com/cb",
		ResponseType:        "code",
		Scope:               "openid",
		State:               "state-test",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		UserID:              user.ID,
	})

	_, err := svc.Token(context.Background(), &TokenParams{
		ClientID:     "merchant-1",
		Code:         authzResult.Code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "underage-verifier",
	})
	if err == nil {
		t.Fatal("expected error for underage user")
	}
	if !errors.Is(err, ErrUnderageUser) {
		t.Errorf("expected ErrUnderageUser, got %v", err)
	}
}

func TestToken_NoAgeAssertion(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	svc.InitSigner()

	repos.Merchants.Create(context.Background(), "merchant-1", "", "Test Merchant", []string{"https://example.com/cb"}, "standard")
	repos.Merchants.UpdateStatus(context.Background(), "merchant-1", "approved")

	user, _ := repos.Users.Create(context.Background(), "no-age-user", "esignet-ref-3", nil)
	repos.Consents.Create(context.Background(), user.ID, "merchant-1", []string{"openid"})

	challenge := pkceChallenge("no-age-verifier")
	authzResult, _ := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:            "merchant-1",
		RedirectURI:         "https://example.com/cb",
		ResponseType:        "code",
		Scope:               "openid",
		State:               "state-test",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		UserID:              user.ID,
	})

	_, err := svc.Token(context.Background(), &TokenParams{
		ClientID:     "merchant-1",
		Code:         authzResult.Code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "no-age-verifier",
	})
	if err == nil {
		t.Fatal("expected error for missing age assertion")
	}
	if !errors.Is(err, ErrUnderageUser) {
		t.Errorf("expected ErrUnderageUser, got %v", err)
	}
}

func TestIntrospect_Active(t *testing.T) {
	svc, _, userID := setupTokenTest(t)
	code := authorizeForTokenTest(t, svc, userID)

	tokenResult, err := svc.Token(context.Background(), &TokenParams{
		ClientID:     "merchant-1",
		Code:         code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "test-verifier-for-token",
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := svc.Introspect(context.Background(), &IntrospectParams{
		Token:    tokenResult.AccessToken,
		ClientID: "merchant-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Active {
		t.Fatal("expected active token")
	}
	if result.ClientID != "merchant-1" {
		t.Errorf("expected merchant-1, got %s", result.ClientID)
	}
	if result.Error != "" {
		t.Errorf("expected no error, got %s", result.Error)
	}
}

func TestIntrospect_NoSigner(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)

	result, err := svc.Introspect(context.Background(), &IntrospectParams{
		Token:    "some-token",
		ClientID: "merchant-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Active {
		t.Fatal("expected inactive when no signer")
	}
}

func TestIntrospect_InvalidToken(t *testing.T) {
	svc, _, _ := setupTokenTest(t)

	result, err := svc.Introspect(context.Background(), &IntrospectParams{
		Token:    "invalid.token.here",
		ClientID: "merchant-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Active {
		t.Fatal("expected inactive for invalid token")
	}
}

func TestVerifyStatus_Valid(t *testing.T) {
	svc, _, userID := setupTokenTest(t)
	code := authorizeForTokenTest(t, svc, userID)

	tokenResult, err := svc.Token(context.Background(), &TokenParams{
		ClientID:     "merchant-1",
		Code:         code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "test-verifier-for-token",
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := svc.VerifyStatus(context.Background(), tokenResult.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Valid {
		t.Fatal("expected valid token")
	}
	if result.Is18Plus == nil || !*result.Is18Plus {
		t.Error("expected is_18_plus true")
	}
}

func TestVerifyStatus_NoSigner(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)

	result, err := svc.VerifyStatus(context.Background(), "some-token")
	if err != nil {
		t.Fatal(err)
	}
	if result.Valid {
		t.Fatal("expected invalid when no signer")
	}
}

func TestVerifyStatus_InvalidToken(t *testing.T) {
	svc, _, _ := setupTokenTest(t)

	result, err := svc.VerifyStatus(context.Background(), "bogus.token.here")
	if err != nil {
		t.Fatal(err)
	}
	if result.Valid {
		t.Fatal("expected invalid for bad token")
	}
}

func TestVerifyClientSecret(t *testing.T) {
	secret := "my-super-secret-key"
	hash := hashClientSecret(secret)

	if !verifyClientSecret(secret, hash) {
		t.Error("expected matching secret to verify")
	}
	if verifyClientSecret("wrong-secret", hash) {
		t.Error("expected wrong secret to fail")
	}
	if verifyClientSecret("", hash) {
		t.Error("expected empty secret to fail")
	}
}

func hashClientSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func TestToken_ClientSecretVerified(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	svc.InitSigner()

	hash := hashClientSecret("correct-secret")
	repos.Merchants.Create(context.Background(), "merchant-secure", hash, "Secure Merchant", []string{"https://example.com/cb"}, "standard")
	repos.Merchants.UpdateStatus(context.Background(), "merchant-secure", "approved")

	user, _ := repos.Users.Create(context.Background(), "secure-user", "esignet-ref-4", nil)
	repos.Consents.Create(context.Background(), user.ID, "merchant-secure", []string{"openid"})
	repos.AgeAssertions.Create(context.Background(), user.ID, true, "esignet-claim", time.Now().Add(365*24*time.Hour))

	challenge := pkceChallenge("secure-verifier")
	authzResult, _ := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:            "merchant-secure",
		RedirectURI:         "https://example.com/cb",
		ResponseType:        "code",
		Scope:               "openid",
		State:               "state-secure",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		UserID:              user.ID,
	})

	t.Run("wrong secret rejected", func(t *testing.T) {
		_, err := svc.Token(context.Background(), &TokenParams{
			ClientID:     "merchant-secure",
			ClientSecret: "wrong-secret",
			Code:         authzResult.Code,
			RedirectURI:  "https://example.com/cb",
			CodeVerifier: "secure-verifier",
		})
		if err == nil {
			t.Fatal("expected error for wrong client secret")
		}
		if !errors.Is(err, ErrInvalidClient) {
			t.Errorf("expected ErrInvalidClient, got %v", err)
		}
	})

	t.Run("correct secret accepted", func(t *testing.T) {
		challenge2 := pkceChallenge("secure-verifier-2")
		authzResult2, _ := svc.Authorize(context.Background(), &AuthorizeParams{
			ClientID:            "merchant-secure",
			RedirectURI:         "https://example.com/cb",
			ResponseType:        "code",
			Scope:               "openid",
			State:               "state-secure-2",
			CodeChallenge:       challenge2,
			CodeChallengeMethod: "S256",
			UserID:              user.ID,
		})

		_, err := svc.Token(context.Background(), &TokenParams{
			ClientID:     "merchant-secure",
			ClientSecret: "correct-secret",
			Code:         authzResult2.Code,
			RedirectURI:  "https://example.com/cb",
			CodeVerifier: "secure-verifier-2",
		})
		if err != nil {
			t.Fatalf("expected success with correct secret: %v", err)
		}
	})
}

func TestJWKS_Service(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)

	j := svc.JWKS()
	if j == nil {
		t.Fatal("expected non-nil JWKS")
	}

	svc.InitSigner()
	j = svc.JWKS()
	if j == nil {
		t.Fatal("expected non-nil JWKS after init")
	}
}

func TestIntrospect_RevokedToken(t *testing.T) {
	svc, repos, userID := setupTokenTest(t)
	code := authorizeForTokenTest(t, svc, userID)

	tokenResult, err := svc.Token(context.Background(), &TokenParams{
		ClientID:     "merchant-1",
		Code:         code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "test-verifier-for-token",
	})
	if err != nil {
		t.Fatal(err)
	}

	claims, _, err := svc.signer.Verify(tokenResult.AccessToken)
	if err != nil {
		t.Fatal(err)
	}

	repos.Tokens.Revoke(context.Background(), claims.JTI)

	result, err := svc.Introspect(context.Background(), &IntrospectParams{
		Token:    tokenResult.AccessToken,
		ClientID: "merchant-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Active {
		t.Fatal("expected inactive for revoked token")
	}
	if result.Error != "session_revoked" {
		t.Errorf("expected session_revoked, got %s", result.Error)
	}
}

func TestIntrospect_TokenNotFound(t *testing.T) {
	svc, _, _ := setupTokenTest(t)
	claims := &tokenClaims{
		Subject:  "test-user",
		Audience: "merchant-1",
		Exp:      time.Now().Add(time.Hour).Unix(),
		JTI:      "nonexistent-jti",
	}

	token, err := svc.signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}

	result, err := svc.Introspect(context.Background(), &IntrospectParams{
		Token:    token,
		ClientID: "merchant-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Active {
		t.Fatal("expected inactive for unknown token")
	}
	if result.Error != "token_expired" {
		t.Errorf("expected token_expired, got %s", result.Error)
	}
}
