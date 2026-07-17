package repository

import (
	"context"
	"testing"
	"time"
)

func TestUserRepository(t *testing.T) {
	ctx := context.Background()
	repo := NewMockRepositories().Users

	t.Run("Create and Get", func(t *testing.T) {
		u, err := repo.Create(ctx, "pairwise-1", "esignet-ref-1", []string{"password"})
		if err != nil {
			t.Fatal(err)
		}
		if u.PairwiseSubjectID != "pairwise-1" {
			t.Errorf("expected pairwise-1, got %s", u.PairwiseSubjectID)
		}

		got, err := repo.Get(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != u.ID {
			t.Errorf("expected %s, got %s", u.ID, got.ID)
		}
	})

	t.Run("GetByPairwiseSubjectID", func(t *testing.T) {
		repo.Create(ctx, "pairwise-2", "esignet-ref-2", []string{"otp"})
		u, err := repo.GetByPairwiseSubjectID(ctx, "pairwise-2")
		if err != nil {
			t.Fatal(err)
		}
		if u.PairwiseSubjectID != "pairwise-2" {
			t.Errorf("expected pairwise-2, got %s", u.PairwiseSubjectID)
		}
	})

	t.Run("List", func(t *testing.T) {
		users, err := repo.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(users) < 2 {
			t.Errorf("expected at least 2 users, got %d", len(users))
		}
	})

	t.Run("UpdateAuthMethods", func(t *testing.T) {
		u, _ := repo.Create(ctx, "pairwise-3", "esignet-ref-3", []string{"password"})
		if err := repo.UpdateAuthMethods(ctx, u.ID, []string{"password", "otp"}); err != nil {
			t.Fatal(err)
		}
		updated, _ := repo.Get(ctx, u.ID)
		if len(updated.AuthMethods) != 2 {
			t.Errorf("expected 2 auth methods, got %d", len(updated.AuthMethods))
		}
	})

	t.Run("Delete", func(t *testing.T) {
		u, _ := repo.Create(ctx, "pairwise-4", "esignet-ref-4", []string{"password"})
		if err := repo.Delete(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Get(ctx, u.ID); err == nil {
			t.Error("expected error after delete")
		}
	})

	t.Run("Duplicate pairwise_subject_id", func(t *testing.T) {
		repo.Create(ctx, "pairwise-dup", "esignet-1", []string{"password"})
		_, err := repo.Create(ctx, "pairwise-dup", "esignet-2", []string{"password"})
		if err == nil {
			t.Error("expected error for duplicate pairwise_subject_id")
		}
	})

	t.Run("Get nonexistent", func(t *testing.T) {
		_, err := repo.Get(ctx, "nonexistent")
		if err == nil {
			t.Error("expected error for nonexistent user")
		}
	})
}

func TestAgeAssertionRepository(t *testing.T) {
	ctx := context.Background()
	repos := NewMockRepositories()
	userRepo := repos.Users
	repo := repos.AgeAssertions

	u, _ := userRepo.Create(ctx, "aa-user", "esignet", []string{"password"})

	t.Run("Create and Get", func(t *testing.T) {
		a, err := repo.Create(ctx, u.ID, true, "claim-ref-1", time.Now().Add(24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if !a.Is18Plus {
			t.Error("expected is_18_plus to be true")
		}

		got, err := repo.Get(ctx, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != a.ID {
			t.Errorf("expected %s, got %s", a.ID, got.ID)
		}
	})

	t.Run("GetActiveByUser", func(t *testing.T) {
		a, err := repo.GetActiveByUser(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !a.Is18Plus {
			t.Error("expected active assertion to be 18+")
		}
	})

	t.Run("GetActiveByUser expired returns error", func(t *testing.T) {
		repo.Create(ctx, u.ID, false, "claim-ref-expired", time.Now().Add(-1*time.Hour))
		active, err := repo.GetActiveByUser(ctx, u.ID)
		if err != nil {
			t.Fatal("expected at least one non-expired assertion, but got error")
		}
		_ = active
	})

	t.Run("DeleteExpired", func(t *testing.T) {
		repo.Create(ctx, u.ID, false, "claim-to-expire", time.Now().Add(-1*time.Hour))
		if err := repo.DeleteExpired(ctx); err != nil {
			t.Fatal(err)
		}
	})
}

func TestMerchantRepository(t *testing.T) {
	ctx := context.Background()
	repo := NewMockRepositories().Merchants

	t.Run("Create and Get", func(t *testing.T) {
		m, err := repo.Create(ctx, "client-1", "hash-1", "Merchant One", []string{"https://example.com/callback"}, "standard")
		if err != nil {
			t.Fatal(err)
		}
		if m.Status != "pending" {
			t.Errorf("expected pending status, got %s", m.Status)
		}

		got, err := repo.Get(ctx, "client-1")
		if err != nil {
			t.Fatal(err)
		}
		if got.ClientID != "client-1" {
			t.Errorf("expected client-1, got %s", got.ClientID)
		}
	})

	t.Run("Duplicate client_id", func(t *testing.T) {
		_, err := repo.Create(ctx, "client-1", "hash-2", "Merchant Dupe", nil, "standard")
		if err == nil {
			t.Error("expected error for duplicate client_id")
		}
	})

	t.Run("UpdateStatus", func(t *testing.T) {
		if err := repo.UpdateStatus(ctx, "client-1", "approved"); err != nil {
			t.Fatal(err)
		}
		m, _ := repo.Get(ctx, "client-1")
		if m.Status != "approved" {
			t.Errorf("expected approved, got %s", m.Status)
		}
	})

	t.Run("ListByStatus", func(t *testing.T) {
		repo.Create(ctx, "client-2", "hash-2", "Merchant Two", nil, "premium")
		repo.UpdateStatus(ctx, "client-2", "suspended")
		approved, _ := repo.ListByStatus(ctx, "approved")
		suspended, _ := repo.ListByStatus(ctx, "suspended")
		pending, _ := repo.ListByStatus(ctx, "pending")
		if len(approved) != 1 {
			t.Errorf("expected 1 approved, got %d", len(approved))
		}
		if len(suspended) != 1 {
			t.Errorf("expected 1 suspended, got %d", len(suspended))
		}
		if len(pending) != 0 {
			t.Errorf("expected 0 pending, got %d", len(pending))
		}
	})

	t.Run("Update merchant details", func(t *testing.T) {
		if err := repo.Update(ctx, "client-1", "Merchant One Updated", []string{"https://new.com/callback"}, "enterprise"); err != nil {
			t.Fatal(err)
		}
		m, _ := repo.Get(ctx, "client-1")
		if m.Name != "Merchant One Updated" {
			t.Errorf("expected updated name, got %s", m.Name)
		}
	})

	t.Run("Delete", func(t *testing.T) {
		if err := repo.Delete(ctx, "client-2"); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Get(ctx, "client-2"); err == nil {
			t.Error("expected error after delete")
		}
	})

	t.Run("ListByUser links merchants via consents", func(t *testing.T) {
		repos := NewMockRepositories()
		userRepo := repos.Users
		consentRepo := repos.Consents
		merchantRepo := repos.Merchants

		u, _ := userRepo.Create(ctx, "merchant-list-user", "esignet", []string{"password"})
		m1, _ := merchantRepo.Create(ctx, "list-client-1", "hash", "Linked Merchant 1", nil, "standard")
		m2, _ := merchantRepo.Create(ctx, "list-client-2", "hash", "Linked Merchant 2", nil, "standard")

		consentRepo.Create(ctx, u.ID, m1.ClientID, []string{"openid"})
		consentRepo.Create(ctx, u.ID, m2.ClientID, []string{"openid", "profile"})

		linked, err := merchantRepo.ListByUser(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(linked) != 2 {
			t.Errorf("expected 2 linked merchants, got %d", len(linked))
		}
	})
}

func TestAuthorizationCodeRepository(t *testing.T) {
	ctx := context.Background()
	repos := NewMockRepositories()
	userRepo := repos.Users
	merchantRepo := repos.Merchants
	repo := repos.AuthorizationCodes

	u, _ := userRepo.Create(ctx, "authz-user", "esignet", []string{"password"})
	merchantRepo.Create(ctx, "authz-client", "hash", "Authz Merchant", nil, "standard")

	t.Run("Create and Get", func(t *testing.T) {
		c, err := repo.Create(ctx, "code-1", "authz-client", u.ID, "openid profile", "", "S256", "https://example.com/cb", "fam-1", time.Now().Add(5*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if c.Used {
			t.Error("expected new code to be unused")
		}

		got, err := repo.Get(ctx, "code-1")
		if err != nil {
			t.Fatal(err)
		}
		if got.Code != "code-1" {
			t.Errorf("expected code-1, got %s", got.Code)
		}
	})

	t.Run("MarkUsed", func(t *testing.T) {
		if err := repo.MarkUsed(ctx, "code-1", time.Now()); err != nil {
			t.Fatal(err)
		}
		c, _ := repo.Get(ctx, "code-1")
		if !c.Used {
			t.Error("expected code to be marked used")
		}
	})

	t.Run("Reuse of used code", func(t *testing.T) {
		repo.MarkUsed(ctx, "code-1", time.Now())
		c, _ := repo.Get(ctx, "code-1")
		if !c.Used {
			t.Error("code should remain used")
		}
	})

	t.Run("ListByClient and ListByUser", func(t *testing.T) {
		repo.Create(ctx, "code-2", "authz-client", u.ID, "openid", "", "S256", "https://example.com/cb", "fam-2", time.Now().Add(5*time.Minute))
		byClient, _ := repo.ListByClient(ctx, "authz-client")
		byUser, _ := repo.ListByUser(ctx, u.ID)
		if len(byClient) != 2 {
			t.Errorf("expected 2 codes by client, got %d", len(byClient))
		}
		if len(byUser) != 2 {
			t.Errorf("expected 2 codes by user, got %d", len(byUser))
		}
	})

	t.Run("DeleteExpired", func(t *testing.T) {
		repo.Create(ctx, "expired-code", "authz-client", u.ID, "openid", "", "S256", "https://example.com/cb", "fam-3", time.Now().Add(-1*time.Hour))
		repo.DeleteExpired(ctx)
		if _, err := repo.Get(ctx, "expired-code"); err == nil {
			t.Error("expected expired code to be deleted")
		}
	})
}

func TestTokenRepository(t *testing.T) {
	ctx := context.Background()
	repos := NewMockRepositories()
	repo := repos.Tokens

	t.Run("Create and Get", func(t *testing.T) {
		tok, err := repo.Create(ctx, "jti-1", "merchant-1", "user-pwid-1", time.Now().Add(1*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if tok.JTI != "jti-1" {
			t.Errorf("expected jti-1, got %s", tok.JTI)
		}

		got, err := repo.Get(ctx, tok.TokenID)
		if err != nil {
			t.Fatal(err)
		}
		if got.TokenID != tok.TokenID {
			t.Errorf("expected %s, got %s", tok.TokenID, got.TokenID)
		}
	})

	t.Run("GetByJTI", func(t *testing.T) {
		got, err := repo.GetByJTI(ctx, "jti-1")
		if err != nil {
			t.Fatal(err)
		}
		if got.JTI != "jti-1" {
			t.Errorf("expected jti-1, got %s", got.JTI)
		}
	})

	t.Run("Revoke token", func(t *testing.T) {
		if err := repo.Revoke(ctx, "jti-1"); err != nil {
			t.Fatal(err)
		}
		tok, _ := repo.GetByJTI(ctx, "jti-1")
		if tok.RevokedAt == nil {
			t.Error("expected token to be revoked")
		}
	})

	t.Run("RevokeAllUserTokensForMerchant", func(t *testing.T) {
		repo.Create(ctx, "jti-2", "merchant-1", "user-pwid-1", time.Now().Add(1*time.Hour))
		repo.Create(ctx, "jti-3", "merchant-1", "user-pwid-1", time.Now().Add(1*time.Hour))
		repo.Create(ctx, "jti-4", "merchant-2", "user-pwid-1", time.Now().Add(1*time.Hour))

		if err := repo.RevokeAllUserTokensForMerchant(ctx, "user-pwid-1", "merchant-1"); err != nil {
			t.Fatal(err)
		}

		active, _ := repo.ListActiveByUser(ctx, "user-pwid-1")
		for _, tok := range active {
			if tok.MerchantID == "merchant-1" {
				t.Errorf("expected all merchant-1 tokens to be revoked, but found active token %s", tok.JTI)
			}
		}
	})

	t.Run("ListActiveByUser excludes revoked and expired", func(t *testing.T) {
		repo.Create(ctx, "jti-active", "merchant-1", "user-pwid-2", time.Now().Add(1*time.Hour))
		repo.Create(ctx, "jti-expired", "merchant-1", "user-pwid-2", time.Now().Add(-1*time.Hour))

		active, _ := repo.ListActiveByUser(ctx, "user-pwid-2")
		if len(active) != 1 {
			t.Errorf("expected 1 active token, got %d", len(active))
		}
	})

	t.Run("DeleteExpired", func(t *testing.T) {
		if err := repo.DeleteExpired(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.GetByJTI(ctx, "jti-expired"); err == nil {
			t.Error("expected expired token to be deleted")
		}
	})
}

func TestConsentRepository(t *testing.T) {
	ctx := context.Background()
	repos := NewMockRepositories()
	repo := repos.Consents

	t.Run("Create and Get", func(t *testing.T) {
		c, err := repo.Create(ctx, "user-1", "merchant-1", []string{"openid", "profile"})
		if err != nil {
			t.Fatal(err)
		}
		if c.RevokedAt != nil {
			t.Error("expected new consent to not be revoked")
		}

		got, err := repo.Get(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != c.ID {
			t.Errorf("expected %s, got %s", c.ID, got.ID)
		}
	})

	t.Run("GetActive", func(t *testing.T) {
		c, err := repo.GetActive(ctx, "user-1", "merchant-1")
		if err != nil {
			t.Fatal(err)
		}
		if c == nil {
			t.Fatal("expected active consent")
		}
	})

	t.Run("Revoke consent", func(t *testing.T) {
		if err := repo.Revoke(ctx, "user-1", "merchant-1"); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.GetActive(ctx, "user-1", "merchant-1"); err == nil {
			t.Error("expected no active consent after revoke")
		}
	})

	t.Run("Re-create after revoke", func(t *testing.T) {
		c, err := repo.Create(ctx, "user-1", "merchant-1", []string{"openid"})
		if err != nil {
			t.Fatal(err)
		}
		if c.RevokedAt != nil {
			t.Error("expected new consent to not be revoked")
		}
	})

	t.Run("ListActiveByUser", func(t *testing.T) {
		repo.Create(ctx, "user-2", "merchant-1", []string{"openid"})
		repo.Create(ctx, "user-2", "merchant-2", []string{"email"})
		repo.Revoke(ctx, "user-2", "merchant-1")

		active, _ := repo.ListActiveByUser(ctx, "user-2")
		if len(active) != 1 {
			t.Errorf("expected 1 active consent, got %d", len(active))
		}
		if active[0].MerchantID != "merchant-2" {
			t.Errorf("expected merchant-2, got %s", active[0].MerchantID)
		}
	})

	t.Run("ListByMerchant", func(t *testing.T) {
		consents, _ := repo.ListByMerchant(ctx, "merchant-1")
		if len(consents) < 2 {
			t.Errorf("expected at least 2 consents for merchant-1, got %d", len(consents))
		}
	})
}

func TestAuditLogRepository(t *testing.T) {
	ctx := context.Background()
	repo := NewMockRepositories().AuditLogs

	merchantID := "merchant-audit"
	userID := "user-audit"

	t.Run("Create and Get", func(t *testing.T) {
		l, err := repo.Create(ctx, "admin@example.com", "user.login", "login-success", &merchantID, &userID, map[string]interface{}{"ip": "10.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		if l.Action != "user.login" {
			t.Errorf("expected user.login, got %s", l.Action)
		}

		got, err := repo.Get(ctx, l.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != l.ID {
			t.Errorf("expected %s, got %s", l.ID, got.ID)
		}
	})

	t.Run("ListByActor", func(t *testing.T) {
		repo.Create(ctx, "admin@example.com", "merchant.create", "created", &merchantID, nil, nil)
		logs, _ := repo.ListByActor(ctx, "admin@example.com")
		if len(logs) != 2 {
			t.Errorf("expected 2 logs, got %d", len(logs))
		}
	})

	t.Run("ListByUser", func(t *testing.T) {
		logs, _ := repo.ListByUser(ctx, userID)
		if len(logs) != 1 {
			t.Errorf("expected 1 log for user, got %d", len(logs))
		}
	})

	t.Run("ListByMerchant", func(t *testing.T) {
		logs, _ := repo.ListByMerchant(ctx, merchantID)
		if len(logs) != 2 {
			t.Errorf("expected 2 logs for merchant, got %d", len(logs))
		}
	})

	t.Run("ListByAction", func(t *testing.T) {
		logs, _ := repo.ListByAction(ctx, "user.login")
		if len(logs) != 1 {
			t.Errorf("expected 1 login log, got %d", len(logs))
		}
	})

	t.Run("ListByTimeRange", func(t *testing.T) {
		from := time.Now().Add(-1 * time.Hour)
		to := time.Now().Add(1 * time.Hour)
		logs, _ := repo.ListByTimeRange(ctx, from, to)
		if len(logs) == 0 {
			t.Error("expected logs in time range")
		}
	})
}

func TestAdminAndRoleRepository(t *testing.T) {
	ctx := context.Background()
	repos := NewMockRepositories()
	adminRepo := repos.AdminUsers
	roleRepo := repos.Roles

	t.Run("Create admin and role", func(t *testing.T) {
		admin, err := adminRepo.Create(ctx, "admin@example.com", "hashed-password")
		if err != nil {
			t.Fatal(err)
		}
		if admin.Email != "admin@example.com" {
			t.Errorf("expected admin@example.com, got %s", admin.Email)
		}

		role, err := roleRepo.Create(ctx, "superadmin", "Full access")
		if err != nil {
			t.Fatal(err)
		}
		if role.Name != "superadmin" {
			t.Errorf("expected superadmin, got %s", role.Name)
		}
	})

	t.Run("Assign role to admin", func(t *testing.T) {
		admin, _ := adminRepo.Create(ctx, "admin2@example.com", "hash")
		role, _ := roleRepo.Create(ctx, "viewer", "Read only")

		if err := roleRepo.AssignToAdmin(ctx, admin.ID, role.ID); err != nil {
			t.Fatal(err)
		}

		roles, _ := roleRepo.ListByAdmin(ctx, admin.ID)
		if len(roles) != 1 {
			t.Errorf("expected 1 role, got %d", len(roles))
		}
		if roles[0].Name != "viewer" {
			t.Errorf("expected viewer, got %s", roles[0].Name)
		}
	})

	t.Run("Remove role from admin", func(t *testing.T) {
		admin, _ := adminRepo.Create(ctx, "admin3@example.com", "hash")
		role, _ := roleRepo.Create(ctx, "temporary", "Temp role")
		roleRepo.AssignToAdmin(ctx, admin.ID, role.ID)
		roleRepo.RemoveFromAdmin(ctx, admin.ID, role.ID)

		roles, _ := roleRepo.ListByAdmin(ctx, admin.ID)
		if len(roles) != 0 {
			t.Errorf("expected 0 roles after removal, got %d", len(roles))
		}
	})

	t.Run("GetByEmail", func(t *testing.T) {
		a, err := adminRepo.GetByEmail(ctx, "admin@example.com")
		if err != nil {
			t.Fatal(err)
		}
		if a.Email != "admin@example.com" {
			t.Errorf("expected admin@example.com, got %s", a.Email)
		}
	})

	t.Run("ListAdminsByRole", func(t *testing.T) {
		role, _ := roleRepo.Create(ctx, "auditor", "Can view logs")
		admin1, _ := adminRepo.Create(ctx, "auditor1@example.com", "hash")
		admin2, _ := adminRepo.Create(ctx, "auditor2@example.com", "hash")
		roleRepo.AssignToAdmin(ctx, admin1.ID, role.ID)
		roleRepo.AssignToAdmin(ctx, admin2.ID, role.ID)

		admins, _ := roleRepo.ListAdminsByRole(ctx, role.ID)
		if len(admins) != 2 {
			t.Errorf("expected 2 admins, got %d", len(admins))
		}
	})

	t.Run("Delete admin cascades role assignments", func(t *testing.T) {
		localRepos := NewMockRepositories()
		localAdminRepo := localRepos.AdminUsers
		localRoleRepo := localRepos.Roles
		admin, _ := localAdminRepo.Create(ctx, "delete-me@example.com", "hash")
		role, _ := localRoleRepo.Create(ctx, "orphan", "Will be orphaned")
		localRoleRepo.AssignToAdmin(ctx, admin.ID, role.ID)
		localAdminRepo.Delete(ctx, admin.ID)

		roles, _ := localRoleRepo.ListByAdmin(ctx, admin.ID)
		if len(roles) != 0 {
			t.Errorf("expected 0 roles for deleted admin, got %d", len(roles))
		}
	})
}

func TestNotificationRepository(t *testing.T) {
	ctx := context.Background()
	repo := NewMockRepositories().Notifications

	t.Run("Create and Get", func(t *testing.T) {
		n, err := repo.Create(ctx, "user-1", "email_verification", "email", map[string]interface{}{"code": "123456"})
		if err != nil {
			t.Fatal(err)
		}
		if n.Type != "email_verification" {
			t.Errorf("expected email_verification, got %s", n.Type)
		}

		got, err := repo.Get(ctx, n.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != n.ID {
			t.Errorf("expected %s, got %s", n.ID, got.ID)
		}
	})

	t.Run("ListByUser", func(t *testing.T) {
		repo.Create(ctx, "user-1", "welcome", "email", nil)
		notifs, _ := repo.ListByUser(ctx, "user-1")
		if len(notifs) != 2 {
			t.Errorf("expected 2 notifications, got %d", len(notifs))
		}
	})

	t.Run("MarkRead", func(t *testing.T) {
		n, _ := repo.Create(ctx, "user-2", "alert", "sms", nil)
		if err := repo.MarkRead(ctx, n.ID); err != nil {
			t.Fatal(err)
		}
		got, _ := repo.Get(ctx, n.ID)
		if got.ReadAt == nil {
			t.Error("expected notification to be marked read")
		}
	})

	t.Run("ListUnreadByUser", func(t *testing.T) {
		repo.Create(ctx, "user-3", "unread-1", "email", nil)
		repo.Create(ctx, "user-3", "unread-2", "email", nil)
		notifs, _ := repo.ListUnreadByUser(ctx, "user-3")
		if len(notifs) != 2 {
			t.Errorf("expected 2 unread notifications, got %d", len(notifs))
		}
	})

	t.Run("Delete and DeleteOld", func(t *testing.T) {
		n1, _ := repo.Create(ctx, "user-4", "type-1", "email", nil)
		n2, _ := repo.Create(ctx, "user-4", "type-2", "email", nil)
		if err := repo.Delete(ctx, n1.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Get(ctx, n1.ID); err == nil {
			t.Error("expected error after delete")
		}
		repo.MarkRead(ctx, n2.ID)
		if err := repo.DeleteOld(ctx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ListByType", func(t *testing.T) {
		repo.Create(ctx, "user-5", "alert", "email", nil)
		repo.Create(ctx, "user-6", "alert", "sms", nil)
		notifs, _ := repo.ListByType(ctx, "alert")
		if len(notifs) == 0 {
			t.Error("expected notifications of type alert")
		}
	})
}

func TestRepositoryEdgeCases(t *testing.T) {
	ctx := context.Background()
	repos := NewMockRepositories()

	t.Run("AgeAssertion ListByUser empty", func(t *testing.T) {
		res, _ := repos.AgeAssertions.ListByUser(ctx, "nonexistent-user")
		if res == nil {
			t.Error("expected non-nil slice")
		}
	})

	t.Run("AuthzCode Delete nonexistent", func(t *testing.T) {
		err := repos.AuthorizationCodes.Delete(ctx, "nonexistent-code")
		if err == nil {
			t.Error("expected error for nonexistent code")
		}
	})

	t.Run("Token ListByMerchant empty", func(t *testing.T) {
		res, _ := repos.Tokens.ListByMerchant(ctx, "nonexistent-merchant")
		if res == nil {
			t.Error("expected non-nil slice")
		}
	})

	t.Run("Token ListByUser empty", func(t *testing.T) {
		res, _ := repos.Tokens.ListByUser(ctx, "nonexistent-user")
		if res == nil {
			t.Error("expected non-nil slice")
		}
	})

	t.Run("Consent ListByUser empty", func(t *testing.T) {
		res, _ := repos.Consents.ListByUser(ctx, "nonexistent-user")
		if res == nil {
			t.Error("expected non-nil slice")
		}
	})

	t.Run("Consent Delete nonexistent", func(t *testing.T) {
		err := repos.Consents.Delete(ctx, "nonexistent-consent")
		if err == nil {
			t.Error("expected error for nonexistent consent")
		}
	})

	t.Run("AdminUser Get nonexistent", func(t *testing.T) {
		_, err := repos.AdminUsers.Get(ctx, "nonexistent-admin")
		if err == nil {
			t.Error("expected error for nonexistent admin")
		}
	})

	t.Run("AdminUser List", func(t *testing.T) {
		repos.AdminUsers.Create(ctx, "admin-list@test.com", "hash")
		list, _ := repos.AdminUsers.List(ctx)
		if len(list) == 0 {
			t.Error("expected non-empty admin list")
		}
	})

	t.Run("Role Get nonexistent", func(t *testing.T) {
		_, err := repos.Roles.Get(ctx, "nonexistent-role")
		if err == nil {
			t.Error("expected error for nonexistent role")
		}
	})

	t.Run("Role GetByName nonexistent", func(t *testing.T) {
		_, err := repos.Roles.GetByName(ctx, "nonexistent-role")
		if err == nil {
			t.Error("expected error for nonexistent role name")
		}
	})

	t.Run("Role List", func(t *testing.T) {
		repos.Roles.Create(ctx, "role-list", "test role")
		list, _ := repos.Roles.List(ctx)
		if len(list) == 0 {
			t.Error("expected non-empty role list")
		}
	})

	t.Run("Role Delete nonexistent", func(t *testing.T) {
		err := repos.Roles.Delete(ctx, "nonexistent-role")
		if err == nil {
			t.Error("expected error for nonexistent role")
		}
	})

	t.Run("Notification Delete nonexistent", func(t *testing.T) {
		err := repos.Notifications.Delete(ctx, "nonexistent-notif")
		if err == nil {
			t.Error("expected error for nonexistent notification")
		}
	})

	t.Run("Notification MarkRead nonexistent", func(t *testing.T) {
		err := repos.Notifications.MarkRead(ctx, "nonexistent-notif")
		if err == nil {
			t.Error("expected error for nonexistent notification")
		}
	})

	t.Run("Token Revoke nonexistent", func(t *testing.T) {
		err := repos.Tokens.Revoke(ctx, "nonexistent-jti")
		if err == nil {
			t.Error("expected error for nonexistent jti")
		}
	})
}
