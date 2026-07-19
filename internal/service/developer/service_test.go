package developer

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/coleYab/troth/internal/repository"
)

func setupService(t *testing.T) (*Service, *repository.Repositories) {
	t.Helper()
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	return svc, repos
}

func TestRegister_EmptyName(t *testing.T) {
	svc, _ := setupService(t)
	_, err := svc.Register(context.Background(), &RegisterParams{
		Name:         "",
		RedirectURIs: []string{"https://example.com/cb"},
	})
	if err == nil {
		t.Fatal("expected error for empty name")
	}
}

func TestRegister_EmptyRedirectURIs(t *testing.T) {
	svc, _ := setupService(t)
	_, err := svc.Register(context.Background(), &RegisterParams{
		Name:         "My App",
		RedirectURIs: nil,
	})
	if err == nil {
		t.Fatal("expected error for empty redirect URIs")
	}
}

func TestRegister_HappyPath(t *testing.T) {
	svc, repos := setupService(t)
	result, err := svc.Register(context.Background(), &RegisterParams{
		Name:         "My Test App",
		RedirectURIs: []string{"https://example.com/cb", "https://app.example.com/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if result.ClientID == "" {
		t.Fatal("expected non-empty client_id")
	}
	if result.ClientSecret == "" {
		t.Fatal("expected non-empty client_secret")
	}
	if result.App.Name != "My Test App" {
		t.Errorf("expected name 'My Test App', got %s", result.App.Name)
	}
	if result.App.Status != "active" {
		t.Errorf("expected status 'active', got %s", result.App.Status)
	}

	h := sha256.Sum256([]byte(result.ClientSecret))
	expectedHash := base64.RawURLEncoding.EncodeToString(h[:])
	if result.App.ClientSecretHash != expectedHash {
		t.Error("client_secret hash mismatch")
	}

	merchant, err := repos.Merchants.Get(context.Background(), result.ClientID)
	if err != nil {
		t.Fatal("expected merchant to be created")
	}
	if merchant.Status != "approved" {
		t.Errorf("expected merchant approved, got %s", merchant.Status)
	}
}

func TestGet_NotFound(t *testing.T) {
	svc, _ := setupService(t)
	_, err := svc.Get(context.Background(), "nonexistent")
	if err == nil {
		t.Fatal("expected error for nonexistent app")
	}
	if !errors.Is(err, ErrAppNotFound) {
		t.Errorf("expected ErrAppNotFound, got %v", err)
	}
}

func TestGet_HappyPath(t *testing.T) {
	svc, _ := setupService(t)
	regResult, err := svc.Register(context.Background(), &RegisterParams{
		Name:         "Get Test",
		RedirectURIs: []string{"https://example.com/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}

	app, err := svc.Get(context.Background(), regResult.App.ID)
	if err != nil {
		t.Fatal(err)
	}
	if app.Name != "Get Test" {
		t.Errorf("expected 'Get Test', got %s", app.Name)
	}
}

func TestUpdate_EmptyName(t *testing.T) {
	svc, _ := setupService(t)
	err := svc.Update(context.Background(), "some-id", &UpdateParams{
		Name:         "",
		RedirectURIs: []string{"https://example.com/cb"},
	})
	if err == nil {
		t.Fatal("expected error for empty name")
	}
}

func TestUpdate_EmptyRedirectURIs(t *testing.T) {
	svc, _ := setupService(t)
	err := svc.Update(context.Background(), "some-id", &UpdateParams{
		Name:         "New Name",
		RedirectURIs: nil,
	})
	if err == nil {
		t.Fatal("expected error for empty redirect URIs")
	}
}

func TestUpdate_NotFound(t *testing.T) {
	svc, _ := setupService(t)
	err := svc.Update(context.Background(), "nonexistent", &UpdateParams{
		Name:         "New Name",
		RedirectURIs: []string{"https://example.com/cb"},
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, ErrAppNotFound) {
		t.Errorf("expected ErrAppNotFound, got %v", err)
	}
}

func TestUpdate_HappyPath(t *testing.T) {
	svc, _ := setupService(t)
	regResult, err := svc.Register(context.Background(), &RegisterParams{
		Name:         "Original",
		RedirectURIs: []string{"https://example.com/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}

	err = svc.Update(context.Background(), regResult.App.ID, &UpdateParams{
		Name:         "Updated",
		RedirectURIs: []string{"https://updated.com/cb", "https://another.com/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}

	app, err := svc.Get(context.Background(), regResult.App.ID)
	if err != nil {
		t.Fatal(err)
	}
	if app.Name != "Updated" {
		t.Errorf("expected 'Updated', got %s", app.Name)
	}
	if len(app.RedirectURIs) != 2 {
		t.Errorf("expected 2 redirect URIs, got %d", len(app.RedirectURIs))
	}
}

func TestSetSandboxProfile_InvalidProfile(t *testing.T) {
	svc, _ := setupService(t)
	err := svc.SetSandboxProfile(context.Background(), "some-id", "invalid")
	if err == nil {
		t.Fatal("expected error for invalid profile")
	}
	if !errors.Is(err, ErrInvalidProfile) {
		t.Errorf("expected ErrInvalidProfile, got %v", err)
	}
}

func TestSetSandboxProfile_NotFound(t *testing.T) {
	svc, _ := setupService(t)
	err := svc.SetSandboxProfile(context.Background(), "nonexistent", "adult")
	if err == nil {
		t.Fatal("expected error for nonexistent app")
	}
	if !errors.Is(err, ErrAppNotFound) {
		t.Errorf("expected ErrAppNotFound, got %v", err)
	}
}

func TestSetSandboxProfile_HappyPath(t *testing.T) {
	svc, _ := setupService(t)
	regResult, err := svc.Register(context.Background(), &RegisterParams{
		Name:         "Sandbox Test",
		RedirectURIs: []string{"https://example.com/cb"},
	})
	if err != nil {
		t.Fatal(err)
	}

	err = svc.SetSandboxProfile(context.Background(), regResult.App.ID, "adult")
	if err != nil {
		t.Fatal(err)
	}

	app, err := svc.Get(context.Background(), regResult.App.ID)
	if err != nil {
		t.Fatal(err)
	}
	if app.SandboxProfile != "adult" {
		t.Errorf("expected 'adult', got %s", app.SandboxProfile)
	}
}

func TestSetSandboxProfile_Underage(t *testing.T) {
	svc, _ := setupService(t)
	regResult, _ := svc.Register(context.Background(), &RegisterParams{
		Name:         "Underage App",
		RedirectURIs: []string{"https://example.com/cb"},
	})

	err := svc.SetSandboxProfile(context.Background(), regResult.App.ID, "underage")
	if err != nil {
		t.Fatal(err)
	}

	app, _ := svc.Get(context.Background(), regResult.App.ID)
	if app.SandboxProfile != "underage" {
		t.Errorf("expected 'underage', got %s", app.SandboxProfile)
	}
}

func TestSetSandboxProfile_Error(t *testing.T) {
	svc, _ := setupService(t)
	regResult, _ := svc.Register(context.Background(), &RegisterParams{
		Name:         "Error App",
		RedirectURIs: []string{"https://example.com/cb"},
	})

	err := svc.SetSandboxProfile(context.Background(), regResult.App.ID, "error")
	if err != nil {
		t.Fatal(err)
	}

	app, _ := svc.Get(context.Background(), regResult.App.ID)
	if app.SandboxProfile != "error" {
		t.Errorf("expected 'error', got %s", app.SandboxProfile)
	}
}

func TestProvisionSandboxUser_Adult(t *testing.T) {
	svc, repos := setupService(t)
	regResult, _ := svc.Register(context.Background(), &RegisterParams{
		Name:         "Adult App",
		RedirectURIs: []string{"https://example.com/cb"},
	})

	user, err := svc.ProvisionSandboxUser(context.Background(), regResult.ClientID, "adult")
	if err != nil {
		t.Fatal(err)
	}
	if user.UserID == "" {
		t.Fatal("expected non-empty user ID")
	}
	if !user.Is18Plus {
		t.Error("expected adult user to be 18+")
	}

	assertion, err := repos.AgeAssertions.GetActiveByUser(context.Background(), user.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if !assertion.Is18Plus {
		t.Error("expected age assertion to be 18+")
	}

	_, err = repos.Consents.GetActive(context.Background(), user.UserID, regResult.ClientID)
	if err != nil {
		t.Fatal("expected active consent to exist")
	}
}

func TestProvisionSandboxUser_Underage(t *testing.T) {
	svc, repos := setupService(t)
	regResult, _ := svc.Register(context.Background(), &RegisterParams{
		Name:         "Underage App",
		RedirectURIs: []string{"https://example.com/cb"},
	})

	user, err := svc.ProvisionSandboxUser(context.Background(), regResult.ClientID, "underage")
	if err != nil {
		t.Fatal(err)
	}
	if user.Is18Plus {
		t.Error("expected underage user to not be 18+")
	}

	assertion, err := repos.AgeAssertions.GetActiveByUser(context.Background(), user.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if assertion.Is18Plus {
		t.Error("expected age assertion to be not 18+")
	}
}

func TestProvisionSandboxUser_Error(t *testing.T) {
	svc, repos := setupService(t)
	regResult, _ := svc.Register(context.Background(), &RegisterParams{
		Name:         "Error App",
		RedirectURIs: []string{"https://example.com/cb"},
	})

	user, err := svc.ProvisionSandboxUser(context.Background(), regResult.ClientID, "error")
	if err != nil {
		t.Fatal(err)
	}
	if user.UserID == "" {
		t.Fatal("expected non-empty user ID")
	}

	_, err = repos.AgeAssertions.GetActiveByUser(context.Background(), user.UserID)
	if err == nil {
		t.Error("expected no active age assertion (expired)")
	}
}

func TestProvisionSandboxUser_InvalidProfile(t *testing.T) {
	svc, _ := setupService(t)
	_, err := svc.ProvisionSandboxUser(context.Background(), "some-client", "bogus")
	if err == nil {
		t.Fatal("expected error for invalid profile")
	}
}
