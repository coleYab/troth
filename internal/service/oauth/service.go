package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/coleYab/troth/internal/domain"
	"github.com/coleYab/troth/internal/repository"
	"github.com/coleYab/troth/internal/telemetry"
	"github.com/coleYab/troth/internal/middleware"
)

var (
	ErrClientNotFound          = errors.New("client not found")
	ErrClientNotApproved       = errors.New("client not approved")
	ErrInvalidRedirectURI      = errors.New("redirect_uri mismatch")
	ErrUnsupportedResponseType = errors.New("unsupported response_type")
	ErrMissingCodeChallenge    = errors.New("code_challenge required for S256")
	ErrInvalidCodeChallengeMethod = errors.New("code_challenge_method must be S256")
	ErrInvalidScope            = errors.New("invalid scope")
	ErrConsentDenied           = errors.New("consent denied")
	ErrCodeReuseDetected       = errors.New("authorization code already used")
	ErrCodeExpired             = errors.New("authorization code expired")
	ErrInvalidClient           = errors.New("invalid client")
	ErrUnderageUser            = errors.New("underage user")
	ErrTokenRevoked            = errors.New("token revoked")
)

const (
	authorizationCodeTTL = 10 * time.Minute
	codeByteLen          = 32
	s256Method           = "S256"
	accessTokenTTL       = 1 * time.Hour
)

type Service struct {
	repos   *repository.Repositories
	now     func() time.Time
	signer  *tokenSigner
	metrics *telemetry.Metrics
}

func NewService(repos *repository.Repositories) *Service {
	return &Service{
		repos: repos,
		now:   time.Now,
	}
}

func NewServiceWithMetrics(repos *repository.Repositories, m *telemetry.Metrics) *Service {
	return &Service{
		repos:   repos,
		now:     time.Now,
		metrics: m,
	}
}

type AuthorizeParams struct {
	ClientID           string
	RedirectURI        string
	ResponseType       string
	Scope              string
	State              string
	CodeChallenge      string
	CodeChallengeMethod string
	UserID             string
}

type AuthorizeResult struct {
	Code  string
	State string
}

func (s *Service) Authorize(ctx context.Context, params *AuthorizeParams) (*AuthorizeResult, error) {
	merchant, err := s.repos.Merchants.Get(ctx, params.ClientID)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrClientNotFound, params.ClientID)
	}

	if merchant.Status != "approved" {
		return nil, fmt.Errorf("%w: status=%s", ErrClientNotApproved, merchant.Status)
	}

	if !slices.Contains(merchant.RedirectURIs, params.RedirectURI) {
		return nil, fmt.Errorf("%w: %s", ErrInvalidRedirectURI, params.RedirectURI)
	}

	if params.ResponseType != "code" {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedResponseType, params.ResponseType)
	}

	ccm := strings.ToUpper(params.CodeChallengeMethod)
	if ccm != s256Method {
		return nil, fmt.Errorf("%w: %s", ErrInvalidCodeChallengeMethod, params.CodeChallengeMethod)
	}
	if params.CodeChallenge == "" {
		return nil, ErrMissingCodeChallenge
	}

	if params.Scope == "" {
		return nil, fmt.Errorf("%w: empty scope", ErrInvalidScope)
	}

	consent, err := s.repos.Consents.GetActive(ctx, params.UserID, params.ClientID)
	if err != nil {
		return nil, fmt.Errorf("%w: no active consent", ErrConsentDenied)
	}

	if !scopesCovered(params.Scope, consent.ScopesGranted) {
		return nil, fmt.Errorf("%w: scopes %s not in granted %v", ErrConsentDenied, params.Scope, consent.ScopesGranted)
	}

	code, codeFamily, err := generateCode()
	if err != nil {
		return nil, fmt.Errorf("generate code: %w", err)
	}

	codeEntity, err := s.repos.AuthorizationCodes.Create(
		ctx,
		code,
		params.ClientID,
		params.UserID,
		params.Scope,
		params.CodeChallenge,
		domain.CodeChallengeS256,
		params.RedirectURI,
		codeFamily,
		s.now().Add(authorizationCodeTTL),
	)
	if err != nil {
		return nil, fmt.Errorf("create authorization code: %w", err)
	}
	_ = codeEntity

	slog.Info("authorization code issued",
		"client_id", params.ClientID,
		"user_id", params.UserID,
		"scope", params.Scope,
		"code_family", codeFamily,
	)

	return &AuthorizeResult{Code: code, State: params.State}, nil
}

type RedeemParams struct {
	Code         string
	ClientID     string
	RedirectURI  string
	CodeVerifier string
}

func (s *Service) Redeem(ctx context.Context, params *RedeemParams) (*domain.AuthorizationCode, error) {
	codeEntity, err := s.repos.AuthorizationCodes.Get(ctx, params.Code)
	if err != nil {
		return nil, fmt.Errorf("code not found")
	}

	if s.now().After(codeEntity.ExpiresAt) {
		return nil, ErrCodeExpired
	}

	if codeEntity.Used {
		if err := s.repos.AuthorizationCodes.RevokeFamily(ctx, codeEntity.CodeFamily); err != nil {
			slog.Error("failed to revoke code family", "code_family", codeEntity.CodeFamily, "error", err)
		}
		return nil, ErrCodeReuseDetected
	}

	if codeEntity.ClientID != params.ClientID {
		return nil, fmt.Errorf("client_id mismatch")
	}
	if codeEntity.RedirectURI != params.RedirectURI {
		return nil, fmt.Errorf("redirect_uri mismatch")
	}

	if !verifyPKCE(params.CodeVerifier, codeEntity.CodeChallenge) {
		return nil, fmt.Errorf("code_verifier mismatch")
	}

	if err := s.repos.AuthorizationCodes.MarkUsed(ctx, params.Code, s.now()); err != nil {
		return nil, fmt.Errorf("mark code used: %w", err)
	}

	slog.Info("authorization code redeemed",
		"code_family", codeEntity.CodeFamily,
		"client_id", params.ClientID,
	)

	return codeEntity, nil
}

type TokenParams struct {
	ClientID     string
	ClientSecret string
	Code         string
	RedirectURI  string
	CodeVerifier string
}

type TokenResult struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Scope       string `json:"scope,omitempty"`
}

type IntrospectParams struct {
	Token    string
	ClientID string
}

type IntrospectResult struct {
	Active   bool   `json:"active"`
	ClientID string `json:"client_id,omitempty"`
	UserID   string `json:"user_id,omitempty"`
	Scope    string `json:"scope,omitempty"`
	TokenType string `json:"token_type,omitempty"`
	Exp      int64  `json:"exp,omitempty"`
	Iat      int64  `json:"iat,omitempty"`
	Sub      string `json:"sub,omitempty"`
	Is18Plus *bool  `json:"is_18_plus,omitempty"`
	Error    string `json:"error,omitempty"`
}

type VerifyStatusResult struct {
	Valid      bool   `json:"valid"`
	Is18Plus   *bool  `json:"is_18_plus,omitempty"`
	UserID     string `json:"user_id,omitempty"`
	ClientID   string `json:"client_id,omitempty"`
	Error      string `json:"error,omitempty"`
}

func (s *Service) InitSigner() error {
	if s.signer != nil {
		return nil
	}
	s.signer = newTokenSigner(s.now)
	return nil
}

func (s *Service) JWKS() interface{} {
	if s.signer == nil {
		return map[string][]interface{}{"keys": {}}
	}
	return s.signer.JWKS()
}

func (s *Service) Token(ctx context.Context, params *TokenParams) (*TokenResult, error) {
	if s.signer == nil {
		return nil, fmt.Errorf("token signing not configured")
	}

	merchant, err := s.repos.Merchants.Get(ctx, params.ClientID)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidClient, params.ClientID)
	}

	if merchant.ClientSecretHash != "" && !verifyClientSecret(params.ClientSecret, merchant.ClientSecretHash) {
		return nil, fmt.Errorf("%w: invalid client secret", ErrInvalidClient)
	}

	codeEntity, err := s.Redeem(ctx, &RedeemParams{
		Code:         params.Code,
		ClientID:     params.ClientID,
		RedirectURI:  params.RedirectURI,
		CodeVerifier: params.CodeVerifier,
	})
	if err != nil {
		return nil, err
	}

	user, err := s.repos.Users.Get(ctx, codeEntity.UserID)
	if err != nil {
		return nil, fmt.Errorf("user not found: %w", err)
	}

	ageAssertion, err := s.repos.AgeAssertions.GetActiveByUser(ctx, codeEntity.UserID)
	if err != nil {
		slog.Warn("no active age assertion for user", "user_id", codeEntity.UserID)
		return nil, ErrUnderageUser
	}
	if !ageAssertion.Is18Plus {
		return nil, ErrUnderageUser
	}

	jtiBytes := make([]byte, 16)
	if _, err := rand.Read(jtiBytes); err != nil {
		return nil, fmt.Errorf("generate jti: %w", err)
	}
	jti := base64.RawURLEncoding.EncodeToString(jtiBytes)

	now := s.now()
	exp := now.Add(accessTokenTTL)

	tokenEntity, err := s.repos.Tokens.Create(ctx, jti, params.ClientID, user.PairwiseSubjectID, exp)
	if err != nil {
		return nil, fmt.Errorf("create token record: %w", err)
	}
	_ = tokenEntity

	claims := &tokenClaims{
		Issuer:   "troth",
		Subject:  user.PairwiseSubjectID,
		Audience: params.ClientID,
		Exp:      exp.Unix(),
		Iat:      now.Unix(),
		JTI:      jti,
		Is18Plus: ageAssertion.Is18Plus,
	}

	accessToken, err := s.signer.Sign(claims)
	if err != nil {
		return nil, fmt.Errorf("sign access token: %w", err)
	}

	slog.Info("access token issued",
		"client_id", params.ClientID,
		"user_pairwise_id", user.PairwiseSubjectID,
		"jti", jti,
		"expires_at", exp.Format(time.RFC3339),
		"request_id", middleware.GetRequestID(ctx),
	)

	if s.metrics != nil {
		s.metrics.TokenIssued.Inc()
		s.metrics.ActiveSessions.Inc()
	}

	return &TokenResult{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   int64(accessTokenTTL.Seconds()),
		Scope:       codeEntity.Scope,
	}, nil
}

func (s *Service) Introspect(ctx context.Context, params *IntrospectParams) (*IntrospectResult, error) {
	if s.signer == nil {
		return &IntrospectResult{Active: false, Error: "server_error"}, nil
	}

	claims, hdr, err := s.signer.Verify(params.Token)
	if err != nil {
		if errors.Is(err, ErrTokenExpired) {
			return &IntrospectResult{Active: false, Error: "token_expired"}, nil
		}
		return &IntrospectResult{Active: false, Error: "invalid_token"}, nil
	}
	_ = hdr

	if params.ClientID != "" && claims.Audience != params.ClientID {
		return &IntrospectResult{Active: false, Error: "invalid_token"}, nil
	}

	tokenEntity, err := s.repos.Tokens.GetByJTI(ctx, claims.JTI)
	if err != nil {
		return &IntrospectResult{Active: false, Error: "token_expired"}, nil
	}

	now := s.now()
	if tokenEntity.ExpiresAt.Before(now) {
		return &IntrospectResult{Active: false, Error: "token_expired"}, nil
	}

	if tokenEntity.RevokedAt != nil {
		return &IntrospectResult{Active: false, Error: "session_revoked"}, nil
	}

	is18 := claims.Is18Plus
	return &IntrospectResult{
		Active:    true,
		ClientID:  claims.Audience,
		UserID:    claims.Subject,
		Scope:     "openid",
		TokenType: "Bearer",
		Exp:       claims.Exp,
		Iat:       claims.Iat,
		Sub:       claims.Subject,
		Is18Plus:  &is18,
	}, nil
}

func (s *Service) VerifyStatus(ctx context.Context, token string) (*VerifyStatusResult, error) {
	if s.signer == nil {
		return &VerifyStatusResult{Valid: false, Error: "server_error"}, nil
	}

	claims, _, err := s.signer.Verify(token)
	if err != nil {
		if errors.Is(err, ErrTokenExpired) {
			return &VerifyStatusResult{Valid: false, Error: "token_expired"}, nil
		}
		return &VerifyStatusResult{Valid: false, Error: "invalid_token"}, nil
	}

	tokenEntity, err := s.repos.Tokens.GetByJTI(ctx, claims.JTI)
	if err != nil {
		return &VerifyStatusResult{Valid: false, Error: "token_expired"}, nil
	}

	now := s.now()
	if tokenEntity.ExpiresAt.Before(now) {
		return &VerifyStatusResult{Valid: false, Error: "token_expired"}, nil
	}

	if tokenEntity.RevokedAt != nil {
		return &VerifyStatusResult{Valid: false, Error: "session_revoked"}, nil
	}

	is18 := claims.Is18Plus
	return &VerifyStatusResult{
		Valid:    true,
		Is18Plus: &is18,
		UserID:   claims.Subject,
		ClientID: claims.Audience,
	}, nil
}

func verifyClientSecret(secret, hash string) bool {
	h := sha256.Sum256([]byte(secret))
	encoded := base64.RawURLEncoding.EncodeToString(h[:])
	return encoded == hash
}

func scopesCovered(requested string, granted []string) bool {
	requestedSet := strings.Fields(requested)
	for _, r := range requestedSet {
		if !slices.Contains(granted, r) {
			return false
		}
	}
	return true
}

func verifyPKCE(verifier, challenge string) bool {
	h := sha256.Sum256([]byte(verifier))
	encoded := base64.RawURLEncoding.EncodeToString(h[:])
	return encoded == challenge
}

func generateCode() (code string, family string, err error) {
	codeBytes := make([]byte, codeByteLen)
	if _, err := rand.Read(codeBytes); err != nil {
		return "", "", err
	}
	code = base64.RawURLEncoding.EncodeToString(codeBytes)

	familyBytes := make([]byte, 8)
	if _, err := rand.Read(familyBytes); err != nil {
		return "", "", err
	}
	family = base64.RawURLEncoding.EncodeToString(familyBytes)

	return code, family, nil
}

func BuildRedirectError(redirectURI, state, errCode, errDesc string) string {
	v := url.Values{}
	v.Set("error", errCode)
	v.Set("error_description", errDesc)
	if state != "" {
		v.Set("state", state)
	}
	return redirectURI + "?" + v.Encode()
}
