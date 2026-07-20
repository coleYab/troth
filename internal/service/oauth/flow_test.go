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

func pkceChallengeFull(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func TestFullAuthorizeTokenIntrospectChain(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	frozen := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return frozen }

	if err := svc.InitSigner(); err != nil {
		t.Fatal(err)
	}

	merchant, err := repos.Merchants.Create(context.Background(), "merchant-1", "", "Test Merchant", []string{"https://example.com/cb"}, "standard")
	if err != nil {
		t.Fatal(err)
	}
	repos.Merchants.UpdateStatus(context.Background(), "merchant-1", "approved")
	_ = merchant

	user, err := repos.Users.Create(context.Background(), "pairwise-user-1", "esignet-ref-1", nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = repos.Consents.Create(context.Background(), user.ID, "merchant-1", []string{"openid", "profile"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = repos.AgeAssertions.Create(context.Background(), user.ID, true, "esignet-claim", frozen.Add(365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}

	challenge := pkceChallengeFull("integration-test-verifier")
	authzResult, err := svc.Authorize(context.Background(), &AuthorizeParams{
		ClientID:            "merchant-1",
		RedirectURI:         "https://example.com/cb",
		ResponseType:        "code",
		Scope:               "openid profile",
		State:               "state-int-test",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		UserID:              user.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("authorize→token: valid exchange", func(t *testing.T) {
		tokenResult, err := svc.Token(context.Background(), &TokenParams{
			ClientID:     "merchant-1",
			Code:         authzResult.Code,
			RedirectURI:  "https://example.com/cb",
			CodeVerifier: "integration-test-verifier",
		})
		if err != nil {
			t.Fatal(err)
		}
		if tokenResult.AccessToken == "" {
			t.Fatal("expected non-empty access token")
		}
		if tokenResult.TokenType != "Bearer" {
			t.Errorf("expected Bearer, got %s", tokenResult.TokenType)
		}
		if tokenResult.ExpiresIn <= 0 {
			t.Errorf("expected positive expires_in, got %d", tokenResult.ExpiresIn)
		}
		if tokenResult.Scope != "openid profile" {
			t.Errorf("expected scope 'openid profile', got %s", tokenResult.Scope)
		}

		t.Run("introspect: active token", func(t *testing.T) {
			introResult, err := svc.Introspect(context.Background(), &IntrospectParams{
				Token:    tokenResult.AccessToken,
				ClientID: "merchant-1",
			})
			if err != nil {
				t.Fatal(err)
			}
			if !introResult.Active {
				t.Fatal("expected active token")
			}
			if introResult.ClientID != "merchant-1" {
				t.Errorf("expected client_id merchant-1, got %s", introResult.ClientID)
			}
			if introResult.Sub == "" {
				t.Error("expected non-empty sub claim")
			}
			if introResult.Is18Plus == nil || !*introResult.Is18Plus {
				t.Error("expected is_18_plus true")
			}
			if introResult.TokenType != "Bearer" {
				t.Errorf("expected Bearer token type, got %s", introResult.TokenType)
			}
		})

		t.Run("verify-status: valid token", func(t *testing.T) {
			vsResult, err := svc.VerifyStatus(context.Background(), tokenResult.AccessToken)
			if err != nil {
				t.Fatal(err)
			}
			if !vsResult.Valid {
				t.Fatal("expected valid token")
			}
			if vsResult.Is18Plus == nil || !*vsResult.Is18Plus {
				t.Error("expected is_18_plus true")
			}
		})
	})

	t.Run("authorize→token→revoke→introspect-fails", func(t *testing.T) {
		secondChallenge := pkceChallengeFull("revocation-test-verifier")
		secondAuthz, err := svc.Authorize(context.Background(), &AuthorizeParams{
			ClientID:            "merchant-1",
			RedirectURI:         "https://example.com/cb",
			ResponseType:        "code",
			Scope:               "openid",
			State:               "state-revoke",
			CodeChallenge:       secondChallenge,
			CodeChallengeMethod: "S256",
			UserID:              user.ID,
		})
		if err != nil {
			t.Fatal(err)
		}

		tokenResult, err := svc.Token(context.Background(), &TokenParams{
			ClientID:     "merchant-1",
			Code:         secondAuthz.Code,
			RedirectURI:  "https://example.com/cb",
			CodeVerifier: "revocation-test-verifier",
		})
		if err != nil {
			t.Fatal(err)
		}

		claims, _, err := svc.signer.Verify(tokenResult.AccessToken)
		if err != nil {
			t.Fatal(err)
		}

		err = repos.Tokens.Revoke(context.Background(), claims.JTI)
		if err != nil {
			t.Fatal(err)
		}

		introResult, err := svc.Introspect(context.Background(), &IntrospectParams{
			Token:    tokenResult.AccessToken,
			ClientID: "merchant-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		if introResult.Active {
			t.Fatal("expected inactive token after revocation")
		}
		if introResult.Error != "session_revoked" {
			t.Errorf("expected session_revoked error, got %s", introResult.Error)
		}

		vsResult, err := svc.VerifyStatus(context.Background(), tokenResult.AccessToken)
		if err != nil {
			t.Fatal(err)
		}
		if vsResult.Valid {
			t.Fatal("expected invalid token after revocation")
		}
		if vsResult.Error != "session_revoked" {
			t.Errorf("expected session_revoked error, got %s", vsResult.Error)
		}
	})

	t.Run("introspect: tampered token rejected", func(t *testing.T) {
		introResult, err := svc.Introspect(context.Background(), &IntrospectParams{
			Token:    "invalid.token.sig",
			ClientID: "merchant-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		if introResult.Active {
			t.Fatal("expected inactive for tampered token")
		}
	})

	t.Run("introspect: alg confusion attack rejected", func(t *testing.T) {
		noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"key-1","typ":"JWT"}`))
		payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"test"}`))
		noneToken := noneHeader + "." + payload + "."

		introResult, err := svc.Introspect(context.Background(), &IntrospectParams{
			Token:    noneToken,
			ClientID: "merchant-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		if introResult.Active {
			t.Fatal("expected inactive for alg=none token")
		}

		hs256Header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"key-1","typ":"JWT"}`))
		hs256Sig := base64.RawURLEncoding.EncodeToString([]byte("fake-hmac"))
		hs256Token := hs256Header + "." + payload + "." + hs256Sig

		introResult, err = svc.Introspect(context.Background(), &IntrospectParams{
			Token:    hs256Token,
			ClientID: "merchant-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		if introResult.Active {
			t.Fatal("expected inactive for alg=HS256 token")
		}
	})
}

func TestFullAuthorizeFlow(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return now }

	repos.Merchants.Create(context.Background(), "merchant-1", "hash", "Test Merchant", []string{"https://example.com/cb"}, "standard")
	repos.Merchants.UpdateStatus(context.Background(), "merchant-1", "approved")
	repos.Consents.Create(context.Background(), "user-1", "merchant-1", []string{"openid", "profile", "email"})

	t.Run("happy path: authorize then redeem", func(t *testing.T) {
		challenge := pkceChallengeFull("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
		result, err := svc.Authorize(context.Background(), &AuthorizeParams{
			ClientID:            "merchant-1",
			RedirectURI:         "https://example.com/cb",
			ResponseType:        "code",
			Scope:               "openid profile",
			State:               "state-abc",
			CodeChallenge:       challenge,
			CodeChallengeMethod: "S256",
			UserID:              "user-1",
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
		if codeEntity.Used {
			t.Error("expected code to be unused after issue")
		}
		if codeEntity.CodeFamily == "" {
			t.Error("expected non-empty code family")
		}

		redeemed, err := svc.Redeem(context.Background(), &RedeemParams{
			Code:         result.Code,
			ClientID:     "merchant-1",
			RedirectURI:  "https://example.com/cb",
			CodeVerifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
		})
		if err != nil {
			t.Fatal(err)
		}
		if redeemed.UserID != "user-1" {
			t.Errorf("expected user-1, got %s", redeemed.UserID)
		}
		if redeemed.Scope != "openid profile" {
			t.Errorf("expected openid profile, got %s", redeemed.Scope)
		}

		codeEntity, _ = repos.AuthorizationCodes.Get(context.Background(), result.Code)
		if !codeEntity.Used {
			t.Error("expected code to be marked used after redeem")
		}
		if codeEntity.RedeemedAt == nil {
			t.Error("expected RedeemedAt to be set")
		}
	})

	t.Run("single-use enforcement: same code rejected on second redeem", func(t *testing.T) {
		challenge := pkceChallengeFull("another-verifier")
		result, err := svc.Authorize(context.Background(), &AuthorizeParams{
			ClientID:            "merchant-1",
			RedirectURI:         "https://example.com/cb",
			ResponseType:        "code",
			Scope:               "openid",
			State:               "state-xyz",
			CodeChallenge:       challenge,
			CodeChallengeMethod: "S256",
			UserID:              "user-1",
		})
		if err != nil {
			t.Fatal(err)
		}

		_, err = svc.Redeem(context.Background(), &RedeemParams{
			Code:         result.Code,
			ClientID:     "merchant-1",
			RedirectURI:  "https://example.com/cb",
			CodeVerifier: "another-verifier",
		})
		if err != nil {
			t.Fatal(err)
		}

		_, err = svc.Redeem(context.Background(), &RedeemParams{
			Code:         result.Code,
			ClientID:     "merchant-1",
			RedirectURI:  "https://example.com/cb",
			CodeVerifier: "another-verifier",
		})
		if !errors.Is(err, ErrCodeReuseDetected) {
			t.Fatalf("expected ErrCodeReuseDetected, got %v", err)
		}
	})

	t.Run("family revocation: reusing one code revokes entire family", func(t *testing.T) {
		challenge := pkceChallengeFull("family-test-verifier")
		result, err := svc.Authorize(context.Background(), &AuthorizeParams{
			ClientID:            "merchant-1",
			RedirectURI:         "https://example.com/cb",
			ResponseType:        "code",
			Scope:               "openid",
			State:               "state-family",
			CodeChallenge:       challenge,
			CodeChallengeMethod: "S256",
			UserID:              "user-1",
		})
		if err != nil {
			t.Fatal(err)
		}

		codeEntity, _ := repos.AuthorizationCodes.Get(context.Background(), result.Code)
		family := codeEntity.CodeFamily

		siblingCode, _, _ := generateCode()
		repos.AuthorizationCodes.Create(context.Background(), siblingCode, "merchant-1", "user-1", "openid", challenge, "S256", "https://example.com/cb", family, now.Add(5*time.Minute))

		svc.Redeem(context.Background(), &RedeemParams{
			Code:         result.Code,
			ClientID:     "merchant-1",
			RedirectURI:  "https://example.com/cb",
			CodeVerifier: "family-test-verifier",
		})

		_, err = svc.Redeem(context.Background(), &RedeemParams{
			Code:         result.Code,
			ClientID:     "merchant-1",
			RedirectURI:  "https://example.com/cb",
			CodeVerifier: "family-test-verifier",
		})
		if !errors.Is(err, ErrCodeReuseDetected) {
			t.Fatalf("expected ErrCodeReuseDetected on reuse, got %v", err)
		}

		siblingEntity, _ := repos.AuthorizationCodes.Get(context.Background(), siblingCode)
		if siblingEntity == nil || !siblingEntity.Used {
			t.Error("expected sibling code to be revoked as part of family")
		}
	})

	t.Run("expired code rejected", func(t *testing.T) {
		challenge := pkceChallengeFull("expired-test")
		_, err := repos.AuthorizationCodes.Create(
			context.Background(),
			"definitely-expired",
			"merchant-1",
			"user-1",
			"openid",
			challenge,
			"S256",
			"https://example.com/cb",
			"fam-expired",
			now.Add(-1*time.Hour),
		)
		if err != nil {
			t.Fatal(err)
		}

		_, err = svc.Redeem(context.Background(), &RedeemParams{
			Code:         "definitely-expired",
			ClientID:     "merchant-1",
			RedirectURI:  "https://example.com/cb",
			CodeVerifier: "expired-test",
		})
		if !errors.Is(err, ErrCodeExpired) {
			t.Fatalf("expected ErrCodeExpired, got %v", err)
		}
	})

	t.Run("PKCE verifier validation", func(t *testing.T) {
		challenge := pkceChallengeFull("correct-verifier-for-flow-test")
		result, err := svc.Authorize(context.Background(), &AuthorizeParams{
			ClientID:            "merchant-1",
			RedirectURI:         "https://example.com/cb",
			ResponseType:        "code",
			Scope:               "openid",
			State:               "state-pkce",
			CodeChallenge:       challenge,
			CodeChallengeMethod: "S256",
			UserID:              "user-1",
		})
		if err != nil {
			t.Fatal(err)
		}

		_, err = svc.Redeem(context.Background(), &RedeemParams{
			Code:         result.Code,
			ClientID:     "merchant-1",
			RedirectURI:  "https://example.com/cb",
			CodeVerifier: "wrong-verifier",
		})
		if err == nil {
			t.Fatal("expected error for wrong PKCE verifier")
		}
	})
}
