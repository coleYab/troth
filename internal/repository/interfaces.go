package repository

import (
	"context"
	"time"

	"github.com/coleYab/troth/internal/domain"
)

type UserRepository interface {
	Get(ctx context.Context, id string) (*domain.User, error)
	GetByPairwiseSubjectID(ctx context.Context, pairwiseID string) (*domain.User, error)
	List(ctx context.Context) ([]*domain.User, error)
	Create(ctx context.Context, pairwiseSubjectID, esignetSubjectRef string, authMethods []string) (*domain.User, error)
	UpdateAuthMethods(ctx context.Context, id string, authMethods []string) error
	Delete(ctx context.Context, id string) error
	Anonymize(ctx context.Context, id string) error
}

type AgeAssertionRepository interface {
	Get(ctx context.Context, id string) (*domain.AgeAssertion, error)
	GetActiveByUser(ctx context.Context, userID string) (*domain.AgeAssertion, error)
	ListByUser(ctx context.Context, userID string) ([]*domain.AgeAssertion, error)
	Create(ctx context.Context, userID string, is18Plus bool, sourceClaimRef string, expiresAt time.Time) (*domain.AgeAssertion, error)
	DeleteByUser(ctx context.Context, userID string) error
	DeleteExpired(ctx context.Context) error
}

type MerchantRepository interface {
	Get(ctx context.Context, clientID string) (*domain.Merchant, error)
	ListByStatus(ctx context.Context, status string) ([]*domain.Merchant, error)
	ListByUser(ctx context.Context, userID string) ([]*domain.Merchant, error)
	Create(ctx context.Context, clientID, clientSecretHash, name string, redirectURIs []string, rateLimitTier string) (*domain.Merchant, error)
	UpdateStatus(ctx context.Context, clientID, status string) error
	Update(ctx context.Context, clientID, name string, redirectURIs []string, rateLimitTier string) error
	Delete(ctx context.Context, clientID string) error
}

type AuthorizationCodeRepository interface {
	Get(ctx context.Context, code string) (*domain.AuthorizationCode, error)
	Create(ctx context.Context, code, clientID, userID, scope, codeChallenge string, codeChallengeMethod domain.CodeChallengeMethod, redirectURI, codeFamily string, expiresAt time.Time) (*domain.AuthorizationCode, error)
	MarkUsed(ctx context.Context, code string, redeemedAt time.Time) error
	RevokeFamily(ctx context.Context, codeFamily string) error
	ListByClient(ctx context.Context, clientID string) ([]*domain.AuthorizationCode, error)
	ListByUser(ctx context.Context, userID string) ([]*domain.AuthorizationCode, error)
	DeleteExpired(ctx context.Context) error
	Delete(ctx context.Context, code string) error
	DeleteByUser(ctx context.Context, userID string) error
}

type TokenRepository interface {
	Get(ctx context.Context, tokenID string) (*domain.Token, error)
	GetByJTI(ctx context.Context, jti string) (*domain.Token, error)
	ListByMerchant(ctx context.Context, merchantID string) ([]*domain.Token, error)
	ListByUser(ctx context.Context, userPairwiseID string) ([]*domain.Token, error)
	ListActiveByUser(ctx context.Context, userPairwiseID string) ([]*domain.Token, error)
	Create(ctx context.Context, jti, merchantID, userPairwiseID string, expiresAt time.Time) (*domain.Token, error)
	Revoke(ctx context.Context, jti string) error
	RevokeAllUserTokensForMerchant(ctx context.Context, userPairwiseID, merchantID string) error
	Delete(ctx context.Context, jti string) error
	DeleteExpired(ctx context.Context) error
}

type ConsentRepository interface {
	Get(ctx context.Context, id string) (*domain.Consent, error)
	GetActive(ctx context.Context, userID, merchantID string) (*domain.Consent, error)
	ListByUser(ctx context.Context, userID string) ([]*domain.Consent, error)
	ListActiveByUser(ctx context.Context, userID string) ([]*domain.Consent, error)
	ListByMerchant(ctx context.Context, merchantID string) ([]*domain.Consent, error)
	Create(ctx context.Context, userID, merchantID string, scopesGranted []string) (*domain.Consent, error)
	Revoke(ctx context.Context, userID, merchantID string) error
	Delete(ctx context.Context, id string) error
	DeleteByUser(ctx context.Context, userID string) error
}

type AuditLogRepository interface {
	Get(ctx context.Context, id string) (*domain.AuditLog, error)
	ListByActor(ctx context.Context, actor string) ([]*domain.AuditLog, error)
	ListByUser(ctx context.Context, userID string) ([]*domain.AuditLog, error)
	ListByMerchant(ctx context.Context, merchantID string) ([]*domain.AuditLog, error)
	ListByAction(ctx context.Context, action string) ([]*domain.AuditLog, error)
	ListByTimeRange(ctx context.Context, from, to time.Time) ([]*domain.AuditLog, error)
	Create(ctx context.Context, actor, action, target string, merchantID, userID *string, metadata map[string]interface{}) (*domain.AuditLog, error)
	DeleteByUser(ctx context.Context, userID string) error
}

type AdminUserRepository interface {
	Get(ctx context.Context, id string) (*domain.AdminUser, error)
	GetByEmail(ctx context.Context, email string) (*domain.AdminUser, error)
	List(ctx context.Context) ([]*domain.AdminUser, error)
	Create(ctx context.Context, email, passwordHash string) (*domain.AdminUser, error)
	Delete(ctx context.Context, id string) error
}

type RoleRepository interface {
	Get(ctx context.Context, id string) (*domain.Role, error)
	GetByName(ctx context.Context, name string) (*domain.Role, error)
	List(ctx context.Context) ([]*domain.Role, error)
	Create(ctx context.Context, name, description string) (*domain.Role, error)
	Delete(ctx context.Context, id string) error
	AssignToAdmin(ctx context.Context, adminUserID, roleID string) error
	RemoveFromAdmin(ctx context.Context, adminUserID, roleID string) error
	ListByAdmin(ctx context.Context, adminUserID string) ([]*domain.Role, error)
	ListAdminsByRole(ctx context.Context, roleID string) ([]*domain.AdminUser, error)
}

type NotificationRepository interface {
	Get(ctx context.Context, id string) (*domain.Notification, error)
	ListByUser(ctx context.Context, userID string) ([]*domain.Notification, error)
	ListUnreadByUser(ctx context.Context, userID string) ([]*domain.Notification, error)
	ListByType(ctx context.Context, notifType string) ([]*domain.Notification, error)
	Create(ctx context.Context, userID, notifType, channel string, payload map[string]interface{}) (*domain.Notification, error)
	MarkRead(ctx context.Context, id string) error
	Delete(ctx context.Context, id string) error
	DeleteByUser(ctx context.Context, userID string) error
	DeleteOld(ctx context.Context) error
}

type DeveloperAppRepository interface {
	Get(ctx context.Context, id string) (*domain.DeveloperApp, error)
	GetByClientID(ctx context.Context, clientID string) (*domain.DeveloperApp, error)
	List(ctx context.Context) ([]*domain.DeveloperApp, error)
	Create(ctx context.Context, name, clientID, clientSecretHash string, redirectURIs []string) (*domain.DeveloperApp, error)
	Update(ctx context.Context, id, name string, redirectURIs []string) error
	SetSandboxProfile(ctx context.Context, id, profile string) error
	UpdateStatus(ctx context.Context, id, status string) error
	Delete(ctx context.Context, id string) error
}

type JobRepository interface {
	Get(ctx context.Context, id string) (*domain.NotificationJob, error)
	Create(ctx context.Context, userID, merchantID string, provider domain.ProviderType, payload map[string]interface{}) (*domain.NotificationJob, error)
	ClaimPending(ctx context.Context, batchSize int) ([]*domain.NotificationJob, error)
	Complete(ctx context.Context, id string) error
	Fail(ctx context.Context, id string, lastError string) error
	RecordAttempt(ctx context.Context, jobID string, provider domain.ProviderType, status domain.JobStatus, errMsg string) (*domain.DeliveryAttempt, error)
	ListByUser(ctx context.Context, userID string) ([]*domain.NotificationJob, error)
}

type Repositories struct {
	Users              UserRepository
	AgeAssertions      AgeAssertionRepository
	Merchants          MerchantRepository
	AuthorizationCodes AuthorizationCodeRepository
	Tokens             TokenRepository
	Consents           ConsentRepository
	AuditLogs          AuditLogRepository
	AdminUsers         AdminUserRepository
	Roles              RoleRepository
	Notifications      NotificationRepository
	DeveloperApps      DeveloperAppRepository
	Jobs               JobRepository
}
