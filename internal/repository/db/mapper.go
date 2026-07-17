package db

import (
	"encoding/json"
	"time"

	"github.com/coleYab/troth/internal/domain"
	"github.com/jackc/pgx/v5/pgtype"
)

func uuidToString(u pgtype.UUID) string {
	if u.Valid {
		return u.String()
	}
	return ""
}

func stringToUUID(s string) pgtype.UUID {
	var u pgtype.UUID
	if s == "" {
		return u
	}
	if err := u.Scan(s); err != nil {
		u.Valid = false
	}
	return u
}

func uuidPtrToStringPtr(u *pgtype.UUID) *string {
	if u == nil || !u.Valid {
		return nil
	}
	s := u.String()
	return &s
}

func stringPtrToUUIDPtr(s *string) *pgtype.UUID {
	if s == nil {
		return nil
	}
	u := stringToUUID(*s)
	return &u
}

func UserRowToDomain(u User) *domain.User {
	return &domain.User{
		ID:                uuidToString(u.ID),
		PairwiseSubjectID: u.PairwiseSubjectID,
		EsignetSubjectRef: u.EsignetSubjectRef,
		AuthMethods:       u.AuthMethods,
		CreatedAt:         u.CreatedAt,
		UpdatedAt:         u.UpdatedAt,
	}
}

func DomainToCreateUserParams(d *domain.User) CreateUserParams {
	return CreateUserParams{
		PairwiseSubjectID: d.PairwiseSubjectID,
		EsignetSubjectRef: d.EsignetSubjectRef,
		AuthMethods:       d.AuthMethods,
	}
}

func AgeAssertionRowToDomain(a AgeAssertion) *domain.AgeAssertion {
	return &domain.AgeAssertion{
		ID:             uuidToString(a.ID),
		UserID:         uuidToString(a.UserID),
		Is18Plus:       a.Is18Plus,
		SourceClaimRef: a.SourceClaimRef,
		IssuedAt:       a.IssuedAt,
		ExpiresAt:      a.ExpiresAt,
	}
}

func DomainToCreateAgeAssertionParams(d *domain.AgeAssertion) CreateAgeAssertionParams {
	return CreateAgeAssertionParams{
		UserID:         stringToUUID(d.UserID),
		Is18Plus:       d.Is18Plus,
		SourceClaimRef: d.SourceClaimRef,
		ExpiresAt:      d.ExpiresAt,
	}
}

func MerchantRowToDomain(m Merchant) *domain.Merchant {
	return &domain.Merchant{
		ClientID:        m.ClientID,
		ClientSecretHash: m.ClientSecretHash,
		Name:            m.Name,
		Status:          m.Status,
		RedirectURIs:    m.RedirectURIs,
		RateLimitTier:   m.RateLimitTier,
		CreatedAt:       m.CreatedAt,
		UpdatedAt:       m.UpdatedAt,
	}
}

func DomainToCreateMerchantParams(d *domain.Merchant) CreateMerchantParams {
	return CreateMerchantParams{
		ClientID:        d.ClientID,
		ClientSecretHash: d.ClientSecretHash,
		Name:            d.Name,
		RedirectURIs:    d.RedirectURIs,
		RateLimitTier:   d.RateLimitTier,
	}
}

func AuthorizationCodeRowToDomain(a AuthorizationCode) *domain.AuthorizationCode {
	return &domain.AuthorizationCode{
		Code:               a.Code,
		ClientID:           a.ClientID,
		UserID:             uuidToString(a.UserID),
		Scope:              a.Scope,
		CodeChallenge:      a.CodeChallenge,
		CodeChallengeMethod: domain.CodeChallengeMethod(a.CodeChallengeMethod),
		RedirectURI:        a.RedirectURI,
		CodeFamily:         a.CodeFamily,
		ExpiresAt:          a.ExpiresAt,
		Used:               a.Used,
		RedeemedAt:         a.RedeemedAt,
		CreatedAt:          a.CreatedAt,
	}
}

func DomainToCreateAuthorizationCodeParams(d *domain.AuthorizationCode) CreateAuthorizationCodeParams {
	return CreateAuthorizationCodeParams{
		Code:                d.Code,
		ClientID:            d.ClientID,
		UserID:              stringToUUID(d.UserID),
		Scope:               d.Scope,
		CodeChallenge:       d.CodeChallenge,
		CodeChallengeMethod: string(d.CodeChallengeMethod),
		RedirectURI:         d.RedirectURI,
		CodeFamily:          d.CodeFamily,
		ExpiresAt:           d.ExpiresAt,
	}
}

func TokenRowToDomain(t Token) *domain.Token {
	return &domain.Token{
		TokenID:        uuidToString(t.TokenID),
		JTI:            t.JTI,
		MerchantID:     t.MerchantID,
		UserPairwiseID: t.UserPairwiseID,
		IssuedAt:       t.IssuedAt,
		ExpiresAt:      t.ExpiresAt,
		RevokedAt:      t.RevokedAt,
	}
}

func DomainToCreateTokenParams(d *domain.Token) CreateTokenParams {
	return CreateTokenParams{
		JTI:            d.JTI,
		MerchantID:     d.MerchantID,
		UserPairwiseID: d.UserPairwiseID,
		ExpiresAt:      d.ExpiresAt,
	}
}

func ConsentRowToDomain(c Consent) *domain.Consent {
	return &domain.Consent{
		ID:            uuidToString(c.ID),
		UserID:        uuidToString(c.UserID),
		MerchantID:    c.MerchantID,
		ScopesGranted: c.ScopesGranted,
		GrantedAt:     c.GrantedAt,
		RevokedAt:     c.RevokedAt,
	}
}

func DomainToCreateConsentParams(d *domain.Consent) CreateConsentParams {
	return CreateConsentParams{
		UserID:        stringToUUID(d.UserID),
		MerchantID:    d.MerchantID,
		ScopesGranted: d.ScopesGranted,
	}
}

func AuditLogRowToDomain(a AuditLog) *domain.AuditLog {
	userID := uuidPtrToStringPtr(a.UserID)

	var metadata map[string]interface{}
	if len(a.Metadata) > 0 {
		json.Unmarshal(a.Metadata, &metadata)
	}

	return &domain.AuditLog{
		ID:         uuidToString(a.ID),
		Actor:      a.Actor,
		Action:     a.Action,
		Target:     a.Target,
		MerchantID: a.MerchantID,
		UserID:     userID,
		Metadata:   metadata,
		OccurredAt: a.OccurredAt,
	}
}

func DomainToCreateAuditLogParams(d *domain.AuditLog) CreateAuditLogParams {
	userUUID := stringPtrToUUIDPtr(d.UserID)

	var raw json.RawMessage
	if d.Metadata != nil {
		raw, _ = json.Marshal(d.Metadata)
	}

	return CreateAuditLogParams{
		Actor:      d.Actor,
		Action:     d.Action,
		Target:     d.Target,
		MerchantID: d.MerchantID,
		UserID:     userUUID,
		Metadata:   raw,
	}
}

func AdminUserRowToDomain(a AdminUser) *domain.AdminUser {
	return &domain.AdminUser{
		ID:           uuidToString(a.ID),
		Email:        a.Email,
		PasswordHash: a.PasswordHash,
		CreatedAt:    a.CreatedAt,
	}
}

func DomainToCreateAdminUserParams(d *domain.AdminUser) CreateAdminUserParams {
	return CreateAdminUserParams{
		Email:        d.Email,
		PasswordHash: d.PasswordHash,
	}
}

func RoleRowToDomain(r Role) *domain.Role {
	return &domain.Role{
		ID:          uuidToString(r.ID),
		Name:        r.Name,
		Description: r.Description,
		CreatedAt:   r.CreatedAt,
	}
}

func DomainToCreateRoleParams(d *domain.Role) CreateRoleParams {
	return CreateRoleParams{
		Name:        d.Name,
		Description: d.Description,
	}
}

func NotificationRowToDomain(n Notification) *domain.Notification {
	var payload map[string]interface{}
	if len(n.Payload) > 0 {
		json.Unmarshal(n.Payload, &payload)
	}

	return &domain.Notification{
		ID:      uuidToString(n.ID),
		UserID:  uuidToString(n.UserID),
		Type:    n.Type,
		Payload: payload,
		Channel: n.Channel,
		SentAt:  n.SentAt,
		ReadAt:  n.ReadAt,
	}
}

func DomainToCreateNotificationParams(d *domain.Notification) CreateNotificationParams {
	var raw json.RawMessage
	if d.Payload != nil {
		raw, _ = json.Marshal(d.Payload)
	}

	return CreateNotificationParams{
		UserID:  stringToUUID(d.UserID),
		Type:    d.Type,
		Payload: raw,
		Channel: d.Channel,
	}
}

func marshalTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	return t
}

func marshalMetadata(v map[string]interface{}) ([]byte, error) {
	return json.Marshal(v)
}
