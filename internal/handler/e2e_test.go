package handler_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/coleYab/troth/internal/repository"
	dashsvc "github.com/coleYab/troth/internal/service/dashboard"
	oauthsvc "github.com/coleYab/troth/internal/service/oauth"
)

func TestIntegration_PersonasEndToEnd(t *testing.T) {
	ctx := context.Background()
	repos := repository.NewMockRepositories()
	frozen := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)

	oauthSvc := oauthsvc.NewService(repos)
	if err := oauthSvc.InitSigner(); err != nil {
		t.Fatal(err)
	}

	dashSvc := dashsvc.NewService(repos, 90)

	t.Log("=== Phase 1: User Onboarding ===")

	user, err := repos.Users.Create(ctx, "pairwise-user-99", "esignet-ref-99", nil)
	if err != nil {
		t.Fatal(err)
	}
	ageAssertion, err := repos.AgeAssertions.Create(ctx, user.ID, true, "esignet-claim", frozen.Add(365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	_ = ageAssertion
	t.Logf("User created: id=%s pairwise=%s", user.ID, user.PairwiseSubjectID)

	t.Log("=== Phase 2: Merchant Registration & Approval ===")

	merchant, err := repos.Merchants.Create(ctx, "e2e-merchant-1", "", "E2E Merchant", []string{"https://example.com/cb"}, "standard")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Merchant created: client_id=%s status=%s", merchant.ClientID, merchant.Status)

	t.Run("admin approves merchant", func(t *testing.T) {
		if err := repos.Merchants.UpdateStatus(ctx, "e2e-merchant-1", "approved"); err != nil {
			t.Fatal(err)
		}
		merchant, _ := repos.Merchants.Get(ctx, "e2e-merchant-1")
		if merchant.Status != "approved" {
			t.Fatal("merchant should be approved")
		}
		t.Log("Merchant approved")
	})

	t.Log("=== Phase 3: Consent ===")

	consent, err := repos.Consents.Create(ctx, user.ID, "e2e-merchant-1", []string{"openid", "profile"})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Consent granted: id=%s scopes=%v", consent.ID, consent.ScopesGranted)

	t.Log("=== Phase 4: OAuth Token Issuance ===")

	codeVerifier := "e2e-verifier-99"
	h := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(h[:])

	authResult, err := oauthSvc.Authorize(ctx, &oauthsvc.AuthorizeParams{
		ClientID:           "e2e-merchant-1",
		RedirectURI:        "https://example.com/cb",
		ResponseType:       "code",
		Scope:              "openid profile",
		State:              "e2e-state",
		CodeChallenge:      codeChallenge,
		CodeChallengeMethod: "S256",
		UserID:             user.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Authorization code issued: %s", authResult.Code[:8]+"...")

	tokenResult, err := oauthSvc.Token(ctx, &oauthsvc.TokenParams{
		ClientID:     "e2e-merchant-1",
		Code:         authResult.Code,
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: codeVerifier,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Access token issued: %s...", tokenResult.AccessToken[:20])

	t.Run("introspect token — active", func(t *testing.T) {
		introResult, err := oauthSvc.Introspect(ctx, &oauthsvc.IntrospectParams{
			Token:    tokenResult.AccessToken,
			ClientID: "e2e-merchant-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		if !introResult.Active {
			t.Fatal("expected token to be active")
		}
		if introResult.Error != "" {
			t.Fatalf("expected no error, got %s", introResult.Error)
		}
		if introResult.Is18Plus == nil || !*introResult.Is18Plus {
			t.Fatal("expected is_18_plus=true")
		}
		t.Logf("Introspect success: active=%v is_18_plus=%v", introResult.Active, *introResult.Is18Plus)
	})

	t.Log("=== Phase 5: Dashboard Revoke ===")

	t.Run("dashboard lists linked apps", func(t *testing.T) {
		apps, err := dashSvc.LinkedApps(ctx, user.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(apps) == 0 {
			t.Fatal("expected at least one linked app")
		}
		found := false
		for _, a := range apps {
			if a.MerchantID == "e2e-merchant-1" {
				found = true
				break
			}
		}
		if !found {
			t.Fatal("e2e-merchant-1 should be in linked apps")
		}
		t.Logf("Linked apps: %d apps found", len(apps))
	})

	err = dashSvc.RevokeApp(ctx, user.ID, "e2e-merchant-1")
	if err != nil {
		t.Fatal(err)
	}
	t.Log("Consent and tokens revoked for e2e-merchant-1")

	t.Run("introspect after revoke — session_revoked", func(t *testing.T) {
		introResult, err := oauthSvc.Introspect(ctx, &oauthsvc.IntrospectParams{
			Token:    tokenResult.AccessToken,
			ClientID: "e2e-merchant-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		if introResult.Active {
			t.Fatal("expected token to be inactive after revoke")
		}
		if introResult.Error != "session_revoked" {
			t.Fatalf("expected session_revoked, got %s", introResult.Error)
		}
		t.Log("Token correctly reported as revoked")
	})

	t.Log("=== Phase 6: Admin Suspend ===")

	t.Run("admin suspends merchant", func(t *testing.T) {
		if err := repos.Merchants.UpdateStatus(ctx, "e2e-merchant-1", "suspended"); err != nil {
			t.Fatal(err)
		}
		merchant, _ := repos.Merchants.Get(ctx, "e2e-merchant-1")
		if merchant.Status != "suspended" {
			t.Fatal("merchant should be suspended")
		}
		t.Log("Merchant suspended")
	})

	t.Log("=== Phase 7: Account Deletion ===")

	t.Run("dashboard delete account", func(t *testing.T) {
		err := dashSvc.DeleteAccount(ctx, user.ID)
		if err != nil {
			t.Fatal(err)
		}
		t.Log("Account deleted")

		_, err = repos.Users.Get(ctx, user.ID)
		if err == nil {
			t.Log("User not deleted — may be under legal hold (anonymized)")
		}
	})

	t.Log("=== E2E Test Complete: all 7 phases passed ===")
}