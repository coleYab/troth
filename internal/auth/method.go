package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/coleYab/troth/internal/domain"
)

var (
	ErrAuthMethodNotSupported = errors.New("auth method not supported")
	ErrAuthMethodNotFound     = errors.New("auth method not configured for user")
	ErrInvalidPIN             = errors.New("invalid PIN")
	ErrAccountLocked          = errors.New("account locked due to too many failed attempts")
	ErrChallengeExpired       = errors.New("challenge expired")
	ErrCredentialNotFound     = errors.New("credential not found")
	ErrInvalidAssertion       = errors.New("invalid assertion")
)

type MethodService struct {
	mu           sync.RWMutex
	credentials  map[string]*domain.AuthMethodCredential
	pinCfg       PINConfig
	rateLimit    *RateLimitStore
	sessionCfg   SessionConfig
	webauthn     *WebAuthnManager
	webauthnStore *WebAuthnStore
	now          func() time.Time
}

func NewMethodService(pinCfg PINConfig, rateLimitCfg RateLimitConfig, sessionCfg SessionConfig, webauthnRP, webauthnOrigin string) *MethodService {
	rls := NewRateLimitStore(rateLimitCfg)
	ws := NewWebAuthnStore(5 * time.Minute)
	wm := NewWebAuthnManager(ws, webauthnRP, webauthnOrigin)

	if sessionCfg.Secret == nil {
		sessionCfg = NewSessionConfig()
	}

	return &MethodService{
		credentials:  make(map[string]*domain.AuthMethodCredential),
		pinCfg:       pinCfg,
		rateLimit:    rls,
		sessionCfg:   sessionCfg,
		webauthn:     wm,
		webauthnStore: ws,
		now:          time.Now,
	}
}

func (s *MethodService) SetupPIN(ctx context.Context, userID, pin string) error {
	if len(pin) < 4 || len(pin) > 128 {
		return fmt.Errorf("PIN must be between 4 and 128 characters")
	}

	hash, err := HashPIN(pin, s.pinCfg)
	if err != nil {
		return fmt.Errorf("hash pin: %w", err)
	}

	s.mu.Lock()
	s.credentials[userID] = &domain.AuthMethodCredential{
		UserID:     userID,
		MethodType: domain.AuthMethodPIN,
		PINHash:    hash,
		CreatedAt:  s.now(),
	}
	s.mu.Unlock()

	slog.Info("PIN auth method configured", "user_id", userID)
	return nil
}

func (s *MethodService) VerifyPIN(ctx context.Context, userID, pin string) (*SessionToken, error) {
	if s.rateLimit.IsLocked(userID) {
		return nil, ErrAccountLocked
	}

	s.mu.RLock()
	cred, ok := s.credentials[userID]
	s.mu.RUnlock()

	if !ok || cred.MethodType != domain.AuthMethodPIN {
		s.rateLimit.RecordAttempt(userID, false)
		return nil, ErrAuthMethodNotFound
	}

	valid, err := VerifyPIN(pin, cred.PINHash, s.pinCfg)
	if err != nil {
		return nil, fmt.Errorf("verify pin: %w", err)
	}

	if !valid {
		remaining := s.rateLimit.RecordAttempt(userID, false)
		slog.Warn("PIN verification failed",
			"user_id", userID,
			"remaining_attempts", remaining,
		)
		if s.rateLimit.IsLocked(userID) {
			return nil, ErrAccountLocked
		}
		return nil, ErrInvalidPIN
	}

	s.rateLimit.RecordAttempt(userID, true)

	token, err := CreateSession(s.sessionCfg, userID)
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}

	slog.Info("fast auth via PIN succeeded", "user_id", userID)
	return token, nil
}

func (s *MethodService) BeginPasskeySetup(ctx context.Context, userID, displayName string) (*RegistrationOptions, string, error) {
	return s.webauthn.BeginRegistration(userID, displayName)
}

func (s *MethodService) FinishPasskeySetup(ctx context.Context, challengeID string, req *RegistrationRequest) error {
	cred, err := s.webauthn.FinishRegistration(challengeID, req)
	if err != nil {
		return fmt.Errorf("finish registration: %w", err)
	}

	s.mu.Lock()
	s.credentials[cred.UserID] = &domain.AuthMethodCredential{
		UserID:       cred.UserID,
		MethodType:   domain.AuthMethodPasskey,
		CredentialID: cred.CredentialID,
		PublicKey:    cred.PublicKey,
		CreatedAt:    s.now(),
	}
	s.mu.Unlock()

	slog.Info("passkey auth method configured", "user_id", cred.UserID)
	return nil
}

func (s *MethodService) BeginPasskeyVerify(ctx context.Context, userID string) (*AssertionOptions, string, error) {
	s.mu.RLock()
	cred, ok := s.credentials[userID]
	s.mu.RUnlock()

	if !ok || cred.MethodType != domain.AuthMethodPasskey {
		return nil, "", ErrAuthMethodNotFound
	}

	return s.webauthn.BeginAssertion(userID)
}

func (s *MethodService) FinishPasskeyVerify(ctx context.Context, challengeID string, req *AssertionRequest) (*SessionToken, error) {
	if s.rateLimit.IsLocked(req.UserHandle) {
		return nil, ErrAccountLocked
	}

	s.mu.RLock()
	creds := make([]*WebAuthnCredential, 0)
	for _, c := range s.credentials {
		if c.MethodType == domain.AuthMethodPasskey {
			creds = append(creds, &WebAuthnCredential{
				CredentialID: c.CredentialID,
				PublicKey:    c.PublicKey,
				UserID:       c.UserID,
			})
		}
	}
	s.mu.RUnlock()

	matchedCred, err := s.webauthn.FinishAssertion(challengeID, req, creds)
	if err != nil {
		s.rateLimit.RecordAttempt(req.UserHandle, false)
		return nil, fmt.Errorf("%w: %w", ErrInvalidAssertion, err)
	}

	s.rateLimit.RecordAttempt(matchedCred.UserID, true)

	token, err := CreateSession(s.sessionCfg, matchedCred.UserID)
	if err != nil {
		return nil, fmt.Errorf("create session: %w", err)
	}

	slog.Info("fast auth via passkey succeeded", "user_id", matchedCred.UserID)
	return token, nil
}

func (s *MethodService) VerifySession(token string) (*SessionClaims, error) {
	return VerifySession(s.sessionCfg, token)
}

func (s *MethodService) RemainingPINAttempts(userID string) int {
	return s.rateLimit.RemainingAttempts(userID)
}

func (s *MethodService) IsLocked(userID string) bool {
	return s.rateLimit.IsLocked(userID)
}

func (s *MethodService) LockedUntil(userID string) *time.Time {
	return s.rateLimit.LockedUntil(userID)
}

func (s *MethodService) ResetRateLimit(userID string) {
	s.rateLimit.Reset(userID)
}

func (s *MethodService) HasMethod(userID string, methodType domain.AuthMethodType) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cred, ok := s.credentials[userID]
	return ok && cred.MethodType == methodType
}
