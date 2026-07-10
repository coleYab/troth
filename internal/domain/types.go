package domain

import "time"

type HealthStatus struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

type User struct {
	ID                string    `json:"id"`
	PairwiseSubjectID string    `json:"pairwise_subject_id"`
	EsignetSubjectRef string    `json:"esignet_subject_ref"`
	AuthMethods       []string  `json:"auth_methods"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

type AgeAssertion struct {
	ID             string    `json:"id"`
	UserID         string    `json:"user_id"`
	Is18Plus       bool      `json:"is_18_plus"`
	SourceClaimRef string    `json:"source_claim_ref"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
}

type Merchant struct {
	ClientID        string    `json:"client_id"`
	ClientSecretHash string   `json:"-"`
	Name            string    `json:"name"`
	Status          string    `json:"status"`
	RedirectURIs    []string  `json:"redirect_uris"`
	RateLimitTier   string    `json:"rate_limit_tier"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type CodeChallengeMethod string

const (
	CodeChallengeS256 CodeChallengeMethod = "S256"
	CodeChallengePlain CodeChallengeMethod = "plain"
)

type AuthorizationCode struct {
	Code               string              `json:"code"`
	ClientID           string              `json:"client_id"`
	UserID             string              `json:"user_id"`
	Scope              string              `json:"scope"`
	CodeChallenge      string              `json:"code_challenge,omitempty"`
	CodeChallengeMethod CodeChallengeMethod `json:"code_challenge_method,omitempty"`
	RedirectURI        string              `json:"redirect_uri,omitempty"`
	CodeFamily         string              `json:"code_family,omitempty"`
	ExpiresAt          time.Time           `json:"expires_at"`
	Used               bool                `json:"used"`
	RedeemedAt         *time.Time          `json:"redeemed_at,omitempty"`
	CreatedAt          time.Time           `json:"created_at"`
}

type Token struct {
	TokenID        string     `json:"token_id"`
	JTI            string     `json:"jti"`
	MerchantID     string     `json:"merchant_id"`
	UserPairwiseID string     `json:"user_pairwise_id"`
	IssuedAt       time.Time  `json:"issued_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
}

type Consent struct {
	ID            string     `json:"id"`
	UserID        string     `json:"user_id"`
	MerchantID    string     `json:"merchant_id"`
	ScopesGranted []string   `json:"scopes_granted"`
	GrantedAt     time.Time  `json:"granted_at"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
}

type AuditLog struct {
	ID         string                 `json:"id"`
	Actor      string                 `json:"actor"`
	Action     string                 `json:"action"`
	Target     string                 `json:"target"`
	MerchantID *string                `json:"merchant_id,omitempty"`
	UserID     *string                `json:"user_id,omitempty"`
	Metadata   map[string]interface{} `json:"metadata,omitempty"`
	OccurredAt time.Time              `json:"occurred_at"`
}

type AdminUser struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
}

type Role struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

type Notification struct {
	ID      string                 `json:"id"`
	UserID  string                 `json:"user_id"`
	Type    string                 `json:"type"`
	Payload map[string]interface{} `json:"payload"`
	Channel string                 `json:"channel"`
	SentAt  time.Time              `json:"sent_at"`
	ReadAt  *time.Time             `json:"read_at,omitempty"`
}

type AuthMethodType string

const (
	AuthMethodPIN     AuthMethodType = "pin"
	AuthMethodPasskey AuthMethodType = "passkey"
)

type AuthMethodCredential struct {
	UserID       string         `json:"user_id"`
	MethodType   AuthMethodType `json:"method_type"`
	PINHash      string         `json:"pin_hash,omitempty"`
	CredentialID []byte         `json:"credential_id,omitempty"`
	PublicKey    []byte         `json:"public_key,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
}

type DeveloperApp struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	ClientID         string    `json:"client_id"`
	ClientSecretHash string    `json:"-"`
	RedirectURIs     []string  `json:"redirect_uris"`
	Status           string    `json:"status"`
	SandboxProfile   string    `json:"sandbox_profile,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type RateLimitEntry struct {
	UserID         string     `json:"user_id"`
	FailedAttempts int        `json:"failed_attempts"`
	LastAttempt    time.Time  `json:"last_attempt"`
	LockedUntil    *time.Time `json:"locked_until,omitempty"`
}

type JobStatus string

const (
	JobStatusQueued     JobStatus = "queued"
	JobStatusProcessing JobStatus = "processing"
	JobStatusSent       JobStatus = "sent"
	JobStatusFailed     JobStatus = "failed"
)

type ProviderType string

const (
	ProviderTypePush ProviderType = "push"
	ProviderTypeSMS  ProviderType = "sms"
)

type NotificationJob struct {
	ID          string            `json:"id"`
	UserID      string            `json:"user_id"`
	MerchantID  string            `json:"merchant_id"`
	Provider    ProviderType      `json:"provider"`
	Payload     map[string]interface{} `json:"payload"`
	Status      JobStatus         `json:"status"`
	RetryCount  int               `json:"retry_count"`
	MaxRetries  int               `json:"max_retries"`
	LastError   string            `json:"last_error,omitempty"`
	ScheduledAt time.Time         `json:"scheduled_at"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

type DeliveryAttempt struct {
	ID           string       `json:"id"`
	JobID        string       `json:"job_id"`
	Provider     ProviderType `json:"provider"`
	Status       JobStatus    `json:"status"`
	ErrorMessage string       `json:"error_message,omitempty"`
	AttemptedAt  time.Time    `json:"attempted_at"`
}
