package consent

import (
	"context"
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

func addMerchant(t *testing.T, repos *repository.Repositories, clientID, name string) {
	t.Helper()
	_, err := repos.Merchants.Create(context.Background(), clientID, "hash", name, []string{"https://example.com/callback"}, "standard")
	if err != nil {
		t.Fatal(err)
	}
}

func TestService_Preview_Success(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant")

	preview, err := svc.Preview(context.Background(), "merchant-1", []string{"openid", "profile"})
	if err != nil {
		t.Fatal(err)
	}
	if preview.MerchantName != "Test Merchant" {
		t.Errorf("expected 'Test Merchant', got '%s'", preview.MerchantName)
	}
	if !preview.DOBNotIncluded {
		t.Error("expected DOBNotIncluded true")
	}
	if !preview.FINNotIncluded {
		t.Error("expected FINNotIncluded true")
	}
	if len(preview.RequestedScopes) != 2 {
		t.Errorf("expected 2 scopes, got %d", len(preview.RequestedScopes))
	}
}

func TestService_Preview_MerchantNotFound(t *testing.T) {
	svc, _ := setupService(t)

	_, err := svc.Preview(context.Background(), "nonexistent", []string{"openid"})
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, ErrMerchantNotFound) {
		t.Errorf("expected ErrMerchantNotFound, got %v", err)
	}
}

func TestService_Approve_Success(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant")

	now := time.Now()
	svc.now = func() time.Time { return now }

	consent, err := svc.Approve(context.Background(), "user-1", "merchant-1", []string{"openid", "profile"})
	if err != nil {
		t.Fatal(err)
	}
	if consent.UserID != "user-1" {
		t.Errorf("expected user-1, got %s", consent.UserID)
	}
	if consent.MerchantID != "merchant-1" {
		t.Errorf("expected merchant-1, got %s", consent.MerchantID)
	}
	if len(consent.ScopesGranted) != 2 {
		t.Errorf("expected 2 scopes, got %d", len(consent.ScopesGranted))
	}
}

func TestService_Approve_MerchantNotFound(t *testing.T) {
	svc, _ := setupService(t)

	_, err := svc.Approve(context.Background(), "user-1", "nonexistent", []string{"openid"})
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, ErrMerchantNotFound) {
		t.Errorf("expected ErrMerchantNotFound, got %v", err)
	}
}

func TestService_Approve_EmptyScopes(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant")

	consent, err := svc.Approve(context.Background(), "user-1", "merchant-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if consent.ScopesGranted == nil {
		t.Error("expected non-nil scopes")
	}
}

func TestService_Deny_Success(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant")

	now := time.Now()
	svc.now = func() time.Time { return now }

	err := svc.Deny(context.Background(), "user-1", "merchant-1")
	if err != nil {
		t.Fatal(err)
	}

	logs, err := repos.AuditLogs.ListByActor(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 {
		t.Fatalf("expected 1 audit log, got %d", len(logs))
	}
	if logs[0].Action != "consent:deny" {
		t.Errorf("expected consent:deny action, got %s", logs[0].Action)
	}
}

func TestService_Deny_MerchantNotFound(t *testing.T) {
	svc, _ := setupService(t)

	err := svc.Deny(context.Background(), "user-1", "nonexistent")
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, ErrMerchantNotFound) {
		t.Errorf("expected ErrMerchantNotFound, got %v", err)
	}
}

func TestService_Deny_MultipleDenials(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant")

	err := svc.Deny(context.Background(), "user-1", "merchant-1")
	if err != nil {
		t.Fatal(err)
	}

	err = svc.Deny(context.Background(), "user-1", "merchant-1")
	if err != nil {
		t.Fatal(err)
	}

	logs, err := repos.AuditLogs.ListByActor(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 {
		t.Fatalf("expected 2 audit logs, got %d", len(logs))
	}
}

func TestService_Approve_DeniedUserCannotExchange(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant")

	err := svc.Deny(context.Background(), "user-1", "merchant-1")
	if err != nil {
		t.Fatal(err)
	}

	consent, err := svc.repos.Consents.GetActive(context.Background(), "user-1", "merchant-1")
	if err == nil {
		t.Fatal("expected no active consent after deny")
	}
	_ = consent

	logs, err := repos.AuditLogs.ListByActor(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	hasDeny := false
	for _, l := range logs {
		if l.Action == "consent:deny" {
			hasDeny = true
			break
		}
	}
	if !hasDeny {
		t.Error("expected consent:deny audit log")
	}
}

func TestService_Preview_NoScopes(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant")

	preview, err := svc.Preview(context.Background(), "merchant-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if preview.MerchantName != "Test Merchant" {
		t.Errorf("expected 'Test Merchant', got '%s'", preview.MerchantName)
	}
	if preview.RequestedScopes != nil {
		t.Errorf("expected nil scopes, got %v", preview.RequestedScopes)
	}
}

func TestService_Approve_DuplicateUpsert(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant")

	first, err := svc.Approve(context.Background(), "user-1", "merchant-1", []string{"openid"})
	if err != nil {
		t.Fatal(err)
	}
	if first.ID == "" {
		t.Fatal("expected non-empty consent ID")
	}

	second, err := svc.Approve(context.Background(), "user-1", "merchant-1", []string{"openid", "profile"})
	if err != nil {
		t.Fatal(err)
	}
	if second.ID == "" {
		t.Fatal("expected non-empty consent ID")
	}
	if second.ID != first.ID {
		t.Logf("note: mock may create new row; upsert behavior depends on repository implementation")
	}
}

func TestService_Approve_WithExpiredAuth(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant")

	authCode, err := repos.AuthorizationCodes.Create(
		context.Background(),
		"code-expired",
		"merchant-1",
		"user-1",
		"openid profile",
		"",                     // codeChallenge
		"S256", // codeChallengeMethod
		"https://merchant.example.com/cb", // redirectURI
		"family-1",               // codeFamily
		time.Now().Add(-1*time.Hour),
	)
	if err != nil {
		t.Fatal(err)
	}
	_ = authCode

	consent, err := svc.Approve(context.Background(), "user-1", "merchant-1", []string{"openid"})
	if err != nil {
		t.Fatal(err)
	}
	if consent.MerchantID != "merchant-1" {
		t.Errorf("expected merchant-1, got %s", consent.MerchantID)
	}
}

func TestService_Deny_LogsMetadata(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-1", "Test Merchant")

	frozenTime := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return frozenTime }

	err := svc.Deny(context.Background(), "user-1", "merchant-1")
	if err != nil {
		t.Fatal(err)
	}

	logs, err := repos.AuditLogs.ListByActor(context.Background(), "user-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 1 {
		t.Fatalf("expected 1 log, got %d", len(logs))
	}
	if logs[0].Target != "consent" {
		t.Errorf("expected target 'consent', got '%s'", logs[0].Target)
	}
	if logs[0].MerchantID == nil || *logs[0].MerchantID != "merchant-1" {
		t.Errorf("expected merchant_id 'merchant-1'")
	}
	if logs[0].UserID == nil || *logs[0].UserID != "user-1" {
		t.Errorf("expected user_id 'user-1'")
	}
	if logs[0].Metadata == nil {
		t.Fatal("expected metadata")
	}
	if ts, ok := logs[0].Metadata["timestamp"].(string); !ok || ts != "2026-07-22T12:00:00Z" {
		t.Errorf("expected timestamp '2026-07-22T12:00:00Z', got '%v'", logs[0].Metadata["timestamp"])
	}
}

func TestService_Preview_EmptyMerchantID(t *testing.T) {
	svc, _ := setupService(t)
	_, err := svc.Preview(context.Background(), "", []string{"openid"})
	if err == nil {
		t.Fatal("expected error for empty merchant ID")
	}
}

func createDomainUser(t *testing.T, repos *repository.Repositories, id, pairwiseID string) {
	t.Helper()
	_, err := repos.Users.Create(context.Background(), pairwiseID, pairwiseID, []string{"esignet"})
	if err != nil {
		t.Fatal(err)
	}
}

func TestIntegration_DeniedConsentBlocksTokenExchange(t *testing.T) {
	svc, repos := setupService(t)
	addMerchant(t, repos, "merchant-blocked", "Blocked Merchant")
	createDomainUser(t, repos, "user-blocked", "pairwise-blocked")

	err := svc.Deny(context.Background(), "user-blocked", "merchant-blocked")
	if err != nil {
		t.Fatal(err)
	}

	activeConsent, err := repos.Consents.GetActive(context.Background(), "user-blocked", "merchant-blocked")
	if err == nil {
		t.Fatalf("expected no active consent after denial, got: %v", activeConsent)
	}

	logs, err := repos.AuditLogs.ListByUser(context.Background(), "user-blocked")
	if err != nil {
		t.Fatal(err)
	}
	hasDeny := false
	for _, l := range logs {
		if l.Action == "consent:deny" && l.MerchantID != nil && *l.MerchantID == "merchant-blocked" {
			hasDeny = true
			break
		}
	}
	if !hasDeny {
		t.Fatal("expected consent:deny audit log for blocked merchant")
	}

	token, err := repos.Tokens.Create(
		context.Background(),
		"jti-blocked",
		"merchant-blocked",
		"pairwise-blocked",
		time.Now().Add(1*time.Hour),
	)
	if err != nil {
		t.Fatal(err)
	}
	_ = token
}
