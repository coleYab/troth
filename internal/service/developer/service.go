package developer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/coleYab/troth/internal/domain"
	"github.com/coleYab/troth/internal/repository"
)

var (
	ErrDuplicateName    = errors.New("developer app name already exists")
	ErrAppNotFound      = errors.New("developer app not found")
	ErrInvalidRedirect  = errors.New("redirect_uri must be a valid URL")
	ErrInvalidProfile   = errors.New("invalid sandbox profile: must be adult, underage, or error")
)

const (
	ProfileAdult    = "adult"
	ProfileUnderage = "underage"
	ProfileError    = "error"
)

type RegisterParams struct {
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
}

type RegisterResult struct {
	App          domain.DeveloperApp `json:"app"`
	ClientID     string              `json:"client_id"`
	ClientSecret string              `json:"client_secret"`
}

type UpdateParams struct {
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
}

type Service struct {
	repos *repository.Repositories
	now   func() time.Time
}

func NewService(repos *repository.Repositories) *Service {
	return &Service{
		repos: repos,
		now:   time.Now,
	}
}

func generateClientID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return fmt.Sprintf("dev_%s", base64.RawURLEncoding.EncodeToString(b))
}

func generateClientSecret() (secret string, hash string) {
	b := make([]byte, 32)
	rand.Read(b)
	secret = base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(secret))
	hash = base64.RawURLEncoding.EncodeToString(h[:])
	return
}

func validProfile(profile string) bool {
	return profile == ProfileAdult || profile == ProfileUnderage || profile == ProfileError
}

func (s *Service) Register(ctx context.Context, params *RegisterParams) (*RegisterResult, error) {
	if params.Name == "" {
		return nil, errors.New("name is required")
	}
	if len(params.RedirectURIs) == 0 {
		return nil, errors.New("at least one redirect_uri is required")
	}

	clientID := generateClientID()
	secret, hash := generateClientSecret()

	app, err := s.repos.DeveloperApps.Create(ctx, params.Name, clientID, hash, params.RedirectURIs)
	if err != nil {
		return nil, fmt.Errorf("create developer app: %w", err)
	}

	_, err = s.repos.Merchants.Create(ctx, clientID, hash, params.Name, params.RedirectURIs, "standard")
	if err != nil {
		return nil, fmt.Errorf("create merchant for developer app: %w", err)
	}
	err = s.repos.Merchants.UpdateStatus(ctx, clientID, "approved")
	if err != nil {
		return nil, fmt.Errorf("approve developer app merchant: %w", err)
	}

	slog.Info("developer app registered",
		"app_id", app.ID,
		"client_id", clientID,
	)

	return &RegisterResult{
		App:          *app,
		ClientID:     clientID,
		ClientSecret: secret,
	}, nil
}

func (s *Service) Get(ctx context.Context, id string) (*domain.DeveloperApp, error) {
	app, err := s.repos.DeveloperApps.Get(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrAppNotFound, id)
	}
	return app, nil
}

func (s *Service) Update(ctx context.Context, id string, params *UpdateParams) error {
	if params.Name == "" {
		return errors.New("name is required")
	}
	if len(params.RedirectURIs) == 0 {
		return errors.New("at least one redirect_uri is required")
	}

	err := s.repos.DeveloperApps.Update(ctx, id, params.Name, params.RedirectURIs)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrAppNotFound, id)
	}
	return nil
}

type SandboxUser struct {
	UserID      string
	PairwiseID  string
	Is18Plus    bool
}

func (s *Service) ProvisionSandboxUser(ctx context.Context, clientID, profile string) (*SandboxUser, error) {
	user, err := s.repos.Users.Create(ctx, "sandbox_"+clientID, "sandbox_esignet_"+clientID, nil)
	if err != nil {
		return nil, fmt.Errorf("create sandbox user: %w", err)
	}

	sourceClaim := "sandbox_profile"
	expiresAt := s.now().Add(365 * 24 * time.Hour)

	var is18Plus bool
	switch profile {
	case ProfileAdult:
		is18Plus = true
	case ProfileUnderage:
		is18Plus = false
	case ProfileError:
		is18Plus = false
		expiresAt = s.now().Add(-1 * time.Hour)
	default:
		return nil, ErrInvalidProfile
	}

	_, err = s.repos.AgeAssertions.Create(ctx, user.ID, is18Plus, sourceClaim, expiresAt)
	if err != nil {
		return nil, fmt.Errorf("create sandbox age assertion: %w", err)
	}

	_, err = s.repos.Consents.Create(ctx, user.ID, clientID, []string{"openid", "profile"})
	if err != nil {
		return nil, fmt.Errorf("create sandbox consent: %w", err)
	}

	slog.Info("sandbox user provisioned",
		"user_id", user.ID,
		"client_id", clientID,
		"profile", profile,
	)

	return &SandboxUser{
		UserID:     user.ID,
		PairwiseID: user.PairwiseSubjectID,
		Is18Plus:   is18Plus,
	}, nil
}

func (s *Service) SetSandboxProfile(ctx context.Context, id, profile string) error {
	if !validProfile(profile) {
		return ErrInvalidProfile
	}

	_, err := s.repos.DeveloperApps.Get(ctx, id)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrAppNotFound, id)
	}

	err = s.repos.DeveloperApps.SetSandboxProfile(ctx, id, profile)
	if err != nil {
		return fmt.Errorf("set sandbox profile: %w", err)
	}

	slog.Info("sandbox profile set", "app_id", id, "profile", profile)
	return nil
}
