package db

import (
	"context"
	"testing"
	"time"
)

func TestUserRepo(t *testing.T) {
	ctx := context.Background()
	mq := NewMockQuerier()
	repo := NewUserRepo(mq)

	t.Run("Create and Get", func(t *testing.T) {
		u, err := repo.Create(ctx, "pairwise-1", "esignet-1", []string{"password"})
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

	t.Run("List", func(t *testing.T) {
		users, err := repo.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(users) < 1 {
			t.Errorf("expected at least 1 user, got %d", len(users))
		}
	})

	t.Run("GetByPairwiseSubjectID", func(t *testing.T) {
		u, err := repo.GetByPairwiseSubjectID(ctx, "pairwise-1")
		if err != nil {
			t.Fatal(err)
		}
		if u.PairwiseSubjectID != "pairwise-1" {
			t.Errorf("expected pairwise-1, got %s", u.PairwiseSubjectID)
		}
	})

	t.Run("UpdateAuthMethods", func(t *testing.T) {
		u, _ := repo.Create(ctx, "pairwise-update", "esignet-update", []string{"password"})
		if err := repo.UpdateAuthMethods(ctx, u.ID, []string{"password", "otp"}); err != nil {
			t.Fatal(err)
		}
		updated, _ := repo.Get(ctx, u.ID)
		if len(updated.AuthMethods) != 2 {
			t.Errorf("expected 2 auth methods, got %d", len(updated.AuthMethods))
		}
	})

	t.Run("Delete", func(t *testing.T) {
		u, _ := repo.Create(ctx, "pairwise-del", "esignet-del", []string{"password"})
		if err := repo.Delete(ctx, u.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Get(ctx, u.ID); err == nil {
			t.Error("expected error after delete")
		}
	})
}

func TestAgeAssertionRepo(t *testing.T) {
	ctx := context.Background()
	mq := NewMockQuerier()
	userRepo := NewUserRepo(mq)
	repo := NewAgeAssertionRepo(mq)

	u, _ := userRepo.Create(ctx, "aa-user", "esignet", []string{"password"})

	t.Run("Create and Get", func(t *testing.T) {
		a, err := repo.Create(ctx, u.ID, true, "claim-1", time.Now().Add(24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if !a.Is18Plus {
			t.Error("expected is_18_plus true")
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
		if a == nil {
			t.Fatal("expected non-nil assertion")
		}
	})

	t.Run("ListByUser", func(t *testing.T) {
		list, err := repo.ListByUser(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(list) == 0 {
			t.Error("expected non-empty list")
		}
	})

	t.Run("DeleteExpired", func(t *testing.T) {
		if err := repo.DeleteExpired(ctx); err != nil {
			t.Fatal(err)
		}
	})
}

func TestMerchantRepo(t *testing.T) {
	ctx := context.Background()
	mq := NewMockQuerier()
	repo := NewMerchantRepo(mq)

	t.Run("Create and Get", func(t *testing.T) {
		m, err := repo.Create(ctx, "client-1", "hash-1", "Merchant One", []string{"https://example.com/cb"}, "standard")
		if err != nil {
			t.Fatal(err)
		}
		if m.Status != "pending" {
			t.Errorf("expected pending, got %s", m.Status)
		}

		got, err := repo.Get(ctx, "client-1")
		if err != nil {
			t.Fatal(err)
		}
		if got.ClientID != "client-1" {
			t.Errorf("expected client-1, got %s", got.ClientID)
		}
	})

	t.Run("UpdateStatus and Update", func(t *testing.T) {
		if err := repo.UpdateStatus(ctx, "client-1", "approved"); err != nil {
			t.Fatal(err)
		}
		if err := repo.Update(ctx, "client-1", "Merchant One Updated", []string{"https://new.com/cb"}, "enterprise"); err != nil {
			t.Fatal(err)
		}
		m, _ := repo.Get(ctx, "client-1")
		if m.Name != "Merchant One Updated" {
			t.Errorf("expected updated name, got %s", m.Name)
		}
	})

	t.Run("ListByStatus", func(t *testing.T) {
		approved, _ := repo.ListByStatus(ctx, "approved")
		if len(approved) != 1 {
			t.Errorf("expected 1 approved, got %d", len(approved))
		}
	})

	t.Run("Delete", func(t *testing.T) {
		if err := repo.Delete(ctx, "client-1"); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Get(ctx, "client-1"); err == nil {
			t.Error("expected error after delete")
		}
	})
}

func TestAuthorizationCodeRepo(t *testing.T) {
	ctx := context.Background()
	mq := NewMockQuerier()
	userRepo := NewUserRepo(mq)
	repo := NewAuthorizationCodeRepo(mq)

	u, _ := userRepo.Create(ctx, "authz-user", "esignet", []string{"password"})

	t.Run("Create and Get", func(t *testing.T) {
		c, err := repo.Create(ctx, "code-1", "client-1", u.ID, "openid", "", "S256", "https://example.com/cb", "fam-1", time.Now().Add(5*time.Minute))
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

	t.Run("MarkUsed and lists", func(t *testing.T) {
		if err := repo.MarkUsed(ctx, "code-1", time.Now()); err != nil {
			t.Fatal(err)
		}
		list, _ := repo.ListByClient(ctx, "client-1")
		if len(list) != 1 {
			t.Errorf("expected 1, got %d", len(list))
		}
	})

	t.Run("DeleteExpired", func(t *testing.T) {
		repo.Create(ctx, "expired", "client-1", u.ID, "openid", "", "S256", "https://example.com/cb", "fam-2", time.Now().Add(-1*time.Hour))
		if err := repo.DeleteExpired(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Get(ctx, "expired"); err == nil {
			t.Error("expected expired code to be deleted")
		}
	})
}

func TestTokenRepo(t *testing.T) {
	ctx := context.Background()
	mq := NewMockQuerier()
	repo := NewTokenRepo(mq)

	t.Run("Create and Get", func(t *testing.T) {
		tok, err := repo.Create(ctx, "jti-1", "merchant-1", "user-1", time.Now().Add(1*time.Hour))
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

	t.Run("Revoke and ListActive", func(t *testing.T) {
		if err := repo.Revoke(ctx, "jti-1"); err != nil {
			t.Fatal(err)
		}
		active, _ := repo.ListActiveByUser(ctx, "user-1")
		if len(active) != 0 {
			t.Errorf("expected 0 active tokens, got %d", len(active))
		}
	})
}

func TestConsentRepo(t *testing.T) {
	ctx := context.Background()
	mq := NewMockQuerier()
	repo := NewConsentRepo(mq)

	t.Run("Create and Get", func(t *testing.T) {
		c, err := repo.Create(ctx, "user-1", "merchant-1", []string{"openid"})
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

	t.Run("Revoke", func(t *testing.T) {
		if err := repo.Revoke(ctx, "user-1", "merchant-1"); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.GetActive(ctx, "user-1", "merchant-1"); err == nil {
			t.Error("expected no active consent after revoke")
		}
	})
}

func TestAuditLogRepo(t *testing.T) {
	ctx := context.Background()
	mq := NewMockQuerier()
	repo := NewAuditLogRepo(mq)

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
		logs, _ := repo.ListByActor(ctx, "admin@example.com")
		if len(logs) != 1 {
			t.Errorf("expected 1 log, got %d", len(logs))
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

func TestAdminUserRepo(t *testing.T) {
	ctx := context.Background()
	mq := NewMockQuerier()
	repo := NewAdminUserRepo(mq)

	t.Run("Create and Get", func(t *testing.T) {
		a, err := repo.Create(ctx, "admin@example.com", "hashed-password")
		if err != nil {
			t.Fatal(err)
		}
		if a.Email != "admin@example.com" {
			t.Errorf("expected admin@example.com, got %s", a.Email)
		}

		got, err := repo.Get(ctx, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != a.ID {
			t.Errorf("expected %s, got %s", a.ID, got.ID)
		}
	})

	t.Run("GetByEmail", func(t *testing.T) {
		a, err := repo.GetByEmail(ctx, "admin@example.com")
		if err != nil {
			t.Fatal(err)
		}
		if a.Email != "admin@example.com" {
			t.Errorf("expected admin@example.com, got %s", a.Email)
		}
	})

	t.Run("Delete", func(t *testing.T) {
		a, _ := repo.Create(ctx, "delete-me@example.com", "hash")
		if err := repo.Delete(ctx, a.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.Get(ctx, a.ID); err == nil {
			t.Error("expected error after delete")
		}
	})
}

func TestRoleRepo(t *testing.T) {
	ctx := context.Background()
	mq := NewMockQuerier()
	adminRepo := NewAdminUserRepo(mq)
	repo := NewRoleRepo(mq)

	t.Run("Create and Get", func(t *testing.T) {
		r, err := repo.Create(ctx, "superadmin", "Full access")
		if err != nil {
			t.Fatal(err)
		}
		if r.Name != "superadmin" {
			t.Errorf("expected superadmin, got %s", r.Name)
		}

		got, err := repo.Get(ctx, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.ID != r.ID {
			t.Errorf("expected %s, got %s", r.ID, got.ID)
		}
	})

	t.Run("GetByName", func(t *testing.T) {
		r, err := repo.GetByName(ctx, "superadmin")
		if err != nil {
			t.Fatal(err)
		}
		if r.Name != "superadmin" {
			t.Errorf("expected superadmin, got %s", r.Name)
		}
	})

	t.Run("Assign and ListByAdmin", func(t *testing.T) {
		admin, _ := adminRepo.Create(ctx, "role-admin@example.com", "hash")
		role, _ := repo.Create(ctx, "viewer", "Read only")

		if err := repo.AssignToAdmin(ctx, admin.ID, role.ID); err != nil {
			t.Fatal(err)
		}
		roles, _ := repo.ListByAdmin(ctx, admin.ID)
		if len(roles) != 1 {
			t.Errorf("expected 1 role, got %d", len(roles))
		}

		admins, _ := repo.ListAdminsByRole(ctx, role.ID)
		if len(admins) != 1 {
			t.Errorf("expected 1 admin, got %d", len(admins))
		}
	})

	t.Run("RemoveFromAdmin", func(t *testing.T) {
		admin, _ := adminRepo.Create(ctx, "remove-admin@example.com", "hash")
		role, _ := repo.Create(ctx, "temp", "Temp role")
		repo.AssignToAdmin(ctx, admin.ID, role.ID)
		if err := repo.RemoveFromAdmin(ctx, admin.ID, role.ID); err != nil {
			t.Fatal(err)
		}
		roles, _ := repo.ListByAdmin(ctx, admin.ID)
		if len(roles) != 0 {
			t.Errorf("expected 0 roles after removal, got %d", len(roles))
		}
	})
}

func TestNotificationRepo(t *testing.T) {
	ctx := context.Background()
	mq := NewMockQuerier()
	repo := NewNotificationRepo(mq)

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

	t.Run("Create with no payload", func(t *testing.T) {
		n, err := repo.Create(ctx, "user-3", "welcome", "email", nil)
		if err != nil {
			t.Fatal(err)
		}
		if n.Payload != nil {
			t.Error("expected nil payload")
		}
	})
}

func TestAuditLogRepoNoMetadata(t *testing.T) {
	ctx := context.Background()
	mq := NewMockQuerier()
	repo := NewAuditLogRepo(mq)

	l, err := repo.Create(ctx, "system", "ping", "healthcheck", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if l.Metadata != nil {
		t.Error("expected nil metadata")
	}
}
