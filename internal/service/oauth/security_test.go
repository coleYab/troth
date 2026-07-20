package oauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/coleYab/troth/internal/repository"
)

func TestReplayAttack_AuthorizationCode(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	frozen := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return frozen }
	svc.InitSigner()

	uid := setupSecureTest(t, repos, "replay-merchant", "replay-user")

	authResult, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "replay-merchant",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		State:              "state-1",
		CodeChallenge:      pkceChallengeFull("verifier-1"),
		CodeChallengeMethod: "S256",
		UserID:             uid,
	})
	if err != nil {
		t.Fatal(err)
	}

	firstToken, err := svc.Token(context.Background(), &TokenParams{
		ClientID:     "replay-merchant",
		Code:         authResult.Code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "verifier-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = firstToken

	_, err = svc.Token(context.Background(), &TokenParams{
		ClientID:     "replay-merchant",
		Code:         authResult.Code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "verifier-1",
	})
	if err == nil {
		t.Fatal("expected error when reusing authorization code (replay attack)")
	}
	if err != ErrCodeReuseDetected {
		t.Fatalf("expected ErrCodeReuseDetected, got %v", err)
	}

	_, err = svc.Token(context.Background(), &TokenParams{
		ClientID:     "replay-merchant",
		Code:         authResult.Code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "verifier-1",
	})
	if err == nil {
		t.Fatal("expected all codes in family to be revoked after replay")
	}
}

func TestTokenSubstitutionAttack(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	frozen := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return frozen }
	svc.InitSigner()

	uid := setupSecureTest(t, repos, "ts-merchant", "ts-user")

	token1 := authorizeAndToken(t, svc, uid, "ts-merchant", "verifier-ts1")

	authResult2, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "ts-merchant",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		State:              "state-2",
		CodeChallenge:      pkceChallengeFull("verifier-ts2"),
		CodeChallengeMethod: "S256",
		UserID:             uid,
	})
	if err != nil {
		t.Fatal(err)
	}
	token2 := tokenFromCode(t, svc, "ts-merchant", authResult2.Code, "verifier-ts2")

	parts1 := splitString(token1.AccessToken, ".")
	parts2 := splitString(token2.AccessToken, ".")

	tamperedToken := parts2[0] + "." + parts1[1] + "." + parts2[2]

	introResult, err := svc.Introspect(context.Background(), &IntrospectParams{
		Token:    tamperedToken,
		ClientID: "ts-merchant",
	})
	if err != nil {
		t.Fatal(err)
	}
	if introResult.Active {
		t.Fatal("token substitution attack succeeded: tampered token reported as active")
	}
}

func TestCrossMerchantTokenConfusion(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	frozen := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return frozen }
	svc.InitSigner()

	setupMerchant(t, repos, "merchant-A", "https://example.com/cb")
	setupMerchant(t, repos, "merchant-B", "https://example-b.com/cb")

	user := "cm-user"
	uid := setupUserWithConsent(t, repos, "merchant-A", user)

	tokenA := authorizeAndToken(t, svc, uid, "merchant-A", "verifier-A")

	introResult, err := svc.Introspect(context.Background(), &IntrospectParams{
		Token:    tokenA.AccessToken,
		ClientID: "merchant-B",
	})
	if err != nil {
		t.Fatal(err)
	}
	if introResult.Active {
		t.Fatal("cross-merchant token confusion: token for merchant-A accepted as merchant-B")
	}

	introResultA, err := svc.Introspect(context.Background(), &IntrospectParams{
		Token:    tokenA.AccessToken,
		ClientID: "merchant-A",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !introResultA.Active {
		t.Fatal("token for merchant-A should be active when introspected by merchant-A")
	}
}

func TestForgedHMACToken_Rejected(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	frozen := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return frozen }
	svc.InitSigner()

	hdr := jwsHeader{Alg: "HS256", Kid: "key-99", Typ: "JWT"}
	hdrJSON, _ := json.Marshal(hdr)
	claims := tokenClaims{Subject: "forged", Issuer: "attacker"}
	payloadJSON, _ := json.Marshal(claims)

	hdrB64 := base64.RawURLEncoding.EncodeToString(hdrJSON)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := hdrB64 + "." + payloadB64

	mac := hmac.New(sha256.New, []byte("leaked-secret"))
	mac.Write([]byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	forgedToken := signingInput + "." + sigB64

	introResult, err := svc.Introspect(context.Background(), &IntrospectParams{
		Token:    forgedToken,
		ClientID: "merchant-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if introResult.Active {
		t.Fatal("HS256-forged token was accepted as active")
	}
}

func TestExpiredToken_RejectedByIntrospect(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	frozen := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return frozen }
	svc.InitSigner()

	uid := setupSecureTest(t, repos, "exp-merchant", "exp-user")

	token := authorizeAndToken(t, svc, uid, "exp-merchant", "verifier-exp")

	svc.now = func() time.Time { return frozen.Add(2 * 365 * 24 * time.Hour) }

	introResult, err := svc.Introspect(context.Background(), &IntrospectParams{
		Token:    token.AccessToken,
		ClientID: "exp-merchant",
	})
	if err != nil {
		t.Fatal(err)
	}
	if introResult.Active {
		t.Fatal("expired token should not be active")
	}
	if introResult.Error != "token_expired" {
		t.Fatalf("expected token_expired error, got %s", introResult.Error)
	}
}

func TestRevokedToken_RejectedByIntrospect(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	frozen := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return frozen }
	svc.InitSigner()

	uid := setupSecureTest(t, repos, "rev-merchant", "rev-user")

	token := authorizeAndToken(t, svc, uid, "rev-merchant", "verifier-rev")

	repos.Tokens.RevokeAllUserTokensForMerchant(context.Background(), "pairwise-rev-user", "rev-merchant")

	introResult, err := svc.Introspect(context.Background(), &IntrospectParams{
		Token:    token.AccessToken,
		ClientID: "rev-merchant",
	})
	if err != nil {
		t.Fatal(err)
	}
	if introResult.Active {
		t.Fatal("revoked token should not be active")
	}
	if introResult.Error != "session_revoked" {
		t.Fatalf("expected session_revoked error, got %s", introResult.Error)
	}
}

func TestAuthorizeCode_InvalidClientID_Fails(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	frozen := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return frozen }

	_, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "nonexistent",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		CodeChallenge:      pkceChallengeFull("v"),
		CodeChallengeMethod: "S256",
		UserID:             "user-1",
	})
	if err == nil {
		t.Fatal("expected error for unauthorized client")
	}
}

func TestRedeem_CodeVerifierMismatch_Fails(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	frozen := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return frozen }

	uid := setupSecureTest(t, repos, "pkc-merchant", "pkc-user")

	authResult, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           "pkc-merchant",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		State:              "state-1",
		CodeChallenge:      pkceChallengeFull("correct-verifier"),
		CodeChallengeMethod: "S256",
		UserID:             uid,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = svc.Token(context.Background(), &TokenParams{
		ClientID:     "pkc-merchant",
		Code:         authResult.Code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "wrong-verifier",
	})
	if err == nil {
		t.Fatal("expected error for code_verifier mismatch")
	}
}

func setupSecureTest(t *testing.T, repos *repository.Repositories, merchantID, userID string) string {
	t.Helper()
	setupMerchant(t, repos, merchantID, "https://example.com/cb")
	uid := setupUserWithConsent(t, repos, merchantID, userID)
	return uid
}

func setupMerchant(t *testing.T, repos *repository.Repositories, merchantID, redirectURI string) {
	t.Helper()
	repos.Merchants.Create(context.Background(), merchantID, "", "Test Merchant", []string{redirectURI}, "standard")
	repos.Merchants.UpdateStatus(context.Background(), merchantID, "approved")
}

func setupUserWithConsent(t *testing.T, repos *repository.Repositories, merchantID, userID string) string {
	t.Helper()
	pairwiseID := "pairwise-" + userID
	u, err := repos.Users.Create(context.Background(), pairwiseID, "esignet-ref-"+userID, nil)
	if err != nil {
		t.Fatal(err)
	}
	repos.Consents.Create(context.Background(), u.ID, merchantID, []string{"openid"})
	repos.AgeAssertions.Create(context.Background(), u.ID, true, "esignet-claim", time.Date(2027, 12, 31, 12, 0, 0, 0, time.UTC))
	return u.ID
}

func authorizeAndToken(t *testing.T, svc *Service, userID, merchantID, verifier string) *TokenResult {
	t.Helper()
	authResult, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:           merchantID,
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid",
		State:              "state-1",
		CodeChallenge:      pkceChallengeFull(verifier),
		CodeChallengeMethod: "S256",
		UserID:             userID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return tokenFromCode(t, svc, merchantID, authResult.Code, verifier)
}

func tokenFromCode(t *testing.T, svc *Service, merchantID, code, verifier string) *TokenResult {
	t.Helper()
	tokenResult, err := svc.Token(context.Background(), &TokenParams{
		ClientID:     merchantID,
		Code:         code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: verifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	return tokenResult
}
