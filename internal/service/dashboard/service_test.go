package dashboard

import (
	"context"
	"testing"
	"time"

	"github.com/coleYab/troth/internal/repository"
)

func setupService(t *testing.T, legalHoldDays int) (*Service, *repository.Repositories) {
	t.Helper()
	repos := repository.NewMockRepositories()
	svc := NewService(repos, legalHoldDays)
	return svc, repos
}

func createTestUser(t *testing.T, repos *repository.Repositories, pairwiseID string) string {
	t.Helper()
	user, err := repos.Users.Create(context.Background(), pairwiseID, "ref_"+pairwiseID, nil)
	if err != nil {
		t.Fatal(err)
	}
	return user.ID
}

func createTestMerchant(t *testing.T, repos *repository.Repositories, id, name string) {
	t.Helper()
	_, err := repos.Merchants.Create(context.Background(), id, "", name, []string{"https://example.com/cb"}, "standard")
	if err != nil {
		t.Fatal(err)
	}
	repos.Merchants.UpdateStatus(context.Background(), id, "approved")
}

func createTestConsent(t *testing.T, repos *repository.Repositories, userID, merchantID string) {
	t.Helper()
	_, err := repos.Consents.Create(context.Background(), userID, merchantID, []string{"openid", "profile"})
	if err != nil {
		t.Fatal(err)
	}
}

func TestLinkedApps_Empty(t *testing.T) {
	svc, _ := setupService(t, 90)
	apps, err := svc.LinkedApps(context.Background(), "nonexistent")
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 0 {
		t.Errorf("expected no apps, got %d", len(apps))
	}
}

func TestLinkedApps_HappyPath(t *testing.T) {
	svc, repos := setupService(t, 90)
	uid := createTestUser(t, repos, "pairwise-1")
	createTestMerchant(t, repos, "merchant-1", "Test Merchant")
	createTestConsent(t, repos, uid, "merchant-1")

	apps, err := svc.LinkedApps(context.Background(), uid)
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 1 {
		t.Fatalf("expected 1 app, got %d", len(apps))
	}
	if apps[0].MerchantID != "merchant-1" {
		t.Errorf("expected merchant-1, got %s", apps[0].MerchantID)
	}
	if apps[0].MerchantName != "Test Merchant" {
		t.Errorf("expected 'Test Merchant', got %s", apps[0].MerchantName)
	}
}

func TestLinkedApps_RevokedConsentSkipped(t *testing.T) {
	svc, repos := setupService(t, 90)
	uid := createTestUser(t, repos, "pairwise-1")
	createTestMerchant(t, repos, "merchant-1", "Test Merchant")

	repos.Consents.Create(context.Background(), uid, "merchant-1", []string{"openid"})
	repos.Consents.Revoke(context.Background(), uid, "merchant-1")

	apps, err := svc.LinkedApps(context.Background(), uid)
	if err != nil {
		t.Fatal(err)
	}
	if len(apps) != 0 {
		t.Errorf("expected 0 apps for revoked consent, got %d", len(apps))
	}
}

func TestAuditHistory_Empty(t *testing.T) {
	svc, _ := setupService(t, 90)
	entries, cursor, err := svc.AuditHistory(context.Background(), "nonexistent", "", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("expected 0 entries, got %d", len(entries))
	}
	if cursor != "" {
		t.Errorf("expected empty cursor, got %s", cursor)
	}
}

func TestAuditHistory_HappyPath(t *testing.T) {
	svc, repos := setupService(t, 90)
	uid := createTestUser(t, repos, "pairwise-1")
	createTestMerchant(t, repos, "merchant-1", "Test Merchant")

	mid := "merchant-1"
	repos.AuditLogs.Create(context.Background(), uid, "age.check", "merchant-1", &mid, &uid, nil)
	time.Sleep(time.Millisecond)
	repos.AuditLogs.Create(context.Background(), uid, "consent.grant", "merchant-1", &mid, &uid, nil)

	entries, cursor, err := svc.AuditHistory(context.Background(), uid, "", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if entries[0].Action != "consent.grant" {
		t.Errorf("expected first entry to be newer (consent.grant), got %s", entries[0].Action)
	}
	if cursor == "" {
		t.Error("expected non-empty cursor")
	}
}

func TestAuditHistory_Pagination(t *testing.T) {
	svc, repos := setupService(t, 90)
	uid := createTestUser(t, repos, "pairwise-1")
	createTestMerchant(t, repos, "merchant-1", "Test Merchant")

	mid := "merchant-1"
	repos.AuditLogs.Create(context.Background(), uid, "age.check.1", "merchant-1", &mid, &uid, nil)
	time.Sleep(time.Millisecond)
	repos.AuditLogs.Create(context.Background(), uid, "age.check.2", "merchant-1", &mid, &uid, nil)
	time.Sleep(time.Millisecond)
	repos.AuditLogs.Create(context.Background(), uid, "age.check.3", "merchant-1", &mid, &uid, nil)

	entries, cursor, err := svc.AuditHistory(context.Background(), uid, "", 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(entries))
	}
	if cursor == "" {
		t.Error("expected non-empty next cursor")
	}

	entries2, _, err := svc.AuditHistory(context.Background(), uid, cursor, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries2) != 1 {
		t.Fatalf("expected 1 remaining entry, got %d", len(entries2))
	}
}

func TestRevokeApp_HappyPath(t *testing.T) {
	svc, repos := setupService(t, 90)
	uid := createTestUser(t, repos, "pairwise-1")
	createTestMerchant(t, repos, "merchant-1", "Test Merchant")
	createTestConsent(t, repos, uid, "merchant-1")

	err := svc.RevokeApp(context.Background(), uid, "merchant-1")
	if err != nil {
		t.Fatal(err)
	}

	_, err = repos.Consents.GetActive(context.Background(), uid, "merchant-1")
	if err == nil {
		t.Error("expected consent to be revoked")
	}
}

func TestRevokeApp_UserNotFound(t *testing.T) {
	svc, _ := setupService(t, 90)
	err := svc.RevokeApp(context.Background(), "nonexistent", "merchant-1")
	if err == nil {
		t.Fatal("expected error for nonexistent user")
	}
}

func TestRevokeApp_MerchantNotFound(t *testing.T) {
	svc, repos := setupService(t, 90)
	uid := createTestUser(t, repos, "pairwise-1")
	err := svc.RevokeApp(context.Background(), uid, "nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent merchant")
	}
}

func TestRevokeApp_NoActiveConsent(t *testing.T) {
	svc, repos := setupService(t, 90)
	uid := createTestUser(t, repos, "pairwise-1")
	createTestMerchant(t, repos, "merchant-1", "Test Merchant")

	err := svc.RevokeApp(context.Background(), uid, "merchant-1")
	if err == nil {
		t.Fatal("expected error when no active consent")
	}
}

func TestRevokeApp_CascadeInvalidatesIntrospect(t *testing.T) {
	svc, repos := setupService(t, 90)
	uid := createTestUser(t, repos, "pairwise-1")
	createTestMerchant(t, repos, "merchant-1", "Test Merchant")
	createTestConsent(t, repos, uid, "merchant-1")

	repos.Tokens.Create(context.Background(), "jti-1", "merchant-1", "pairwise-1", time.Now().Add(time.Hour))

	err := svc.RevokeApp(context.Background(), uid, "merchant-1")
	if err != nil {
		t.Fatal(err)
	}

	tok, err := repos.Tokens.GetByJTI(context.Background(), "jti-1")
	if err != nil {
		t.Fatal(err)
	}
	if tok.RevokedAt == nil {
		t.Error("expected token to be revoked after consent revoke")
	}
}

func TestDeleteAccount_HappyPath(t *testing.T) {
	svc, repos := setupService(t, 0)
	uid := createTestUser(t, repos, "pairwise-1")
	createTestMerchant(t, repos, "merchant-1", "Test Merchant")
	createTestConsent(t, repos, uid, "merchant-1")

	err := svc.DeleteAccount(context.Background(), uid)
	if err != nil {
		t.Fatal(err)
	}

	_, err = repos.Users.Get(context.Background(), uid)
	if err == nil {
		t.Error("expected user to be deleted")
	}

	consents, _ := repos.Consents.ListByUser(context.Background(), uid)
	if len(consents) > 0 {
		t.Error("expected consents to be cascade deleted")
	}

	notifs, _ := repos.Notifications.ListByUser(context.Background(), uid)
	if len(notifs) > 0 {
		t.Error("expected notifications to be cascade deleted")
	}
}

func TestDeleteAccount_Idempotent(t *testing.T) {
	svc, repos := setupService(t, 0)
	uid := createTestUser(t, repos, "pairwise-1")

	err := svc.DeleteAccount(context.Background(), uid)
	if err != nil {
		t.Fatal(err)
	}

	err = svc.DeleteAccount(context.Background(), uid)
	if err == nil {
		t.Fatal("expected error on second delete")
	}
}

func TestDeleteAccount_NotFound(t *testing.T) {
	svc, _ := setupService(t, 90)
	err := svc.DeleteAccount(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent user")
	}
}

func TestDeleteAccount_NoPIIResidual(t *testing.T) {
	svc, repos := setupService(t, 90)
	uid := createTestUser(t, repos, "pairwise-1")
	createTestMerchant(t, repos, "merchant-1", "Test Merchant")
	createTestConsent(t, repos, uid, "merchant-1")

	mid := "merchant-1"
	repos.AuditLogs.Create(context.Background(), uid, "age.check", "merchant-1", &mid, &uid, nil)
	repos.Tokens.Create(context.Background(), "jti-del", "merchant-1", "pairwise-1", time.Now().Add(time.Hour))

	err := svc.DeleteAccount(context.Background(), uid)
	if err != nil {
		t.Fatal(err)
	}

	authzCodes, _ := repos.AuthorizationCodes.ListByUser(context.Background(), uid)
	if len(authzCodes) > 0 {
		t.Error("expected authz codes to be deleted")
	}

	activeTokens, _ := repos.Tokens.ListActiveByUser(context.Background(), "pairwise-1")
	if len(activeTokens) > 0 {
		t.Error("expected tokens to be deleted")
	}
}

func TestDeleteAccount_UnderLegalHoldAnonymizes(t *testing.T) {
	repos := repository.NewMockRepositories()
	svc := NewService(repos, 365)

	user, _ := repos.Users.Create(context.Background(), "pairwise-hold", "ref-hold", []string{"pin"})

	err := svc.DeleteAccount(context.Background(), user.ID)
	if err != nil {
		t.Fatal(err)
	}

	anonymized, err := repos.Users.Get(context.Background(), user.ID)
	if err != nil {
		t.Fatal("user should still exist under legal hold")
	}
	if anonymized.PairwiseSubjectID != "anonymized_"+user.ID {
		t.Errorf("expected anonymized PairwiseSubjectID, got %s", anonymized.PairwiseSubjectID)
	}
	if anonymized.EsignetSubjectRef != "" {
		t.Errorf("expected empty EsignetSubjectRef after anonymization, got %s", anonymized.EsignetSubjectRef)
	}
	if len(anonymized.AuthMethods) != 0 {
		t.Errorf("expected empty AuthMethods after anonymization, got %v", anonymized.AuthMethods)
	}
}
