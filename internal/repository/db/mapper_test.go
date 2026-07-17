package db

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

func TestUserMapperRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	original := User{
		ID:                stringToUUID("123e4567-e89b-12d3-a456-426614174000"),
		PairwiseSubjectID: "pairwise-abc",
		EsignetSubjectRef: "esignet-xyz",
		AuthMethods:       []string{"password", "otp"},
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	domain := UserRowToDomain(original)
	if domain.ID != "123e4567-e89b-12d3-a456-426614174000" {
		t.Errorf("expected usr_..., got %s", domain.ID)
	}
	if domain.PairwiseSubjectID != "pairwise-abc" {
		t.Errorf("expected pairwise-abc, got %s", domain.PairwiseSubjectID)
	}
	if len(domain.AuthMethods) != 2 {
		t.Errorf("expected 2 auth methods, got %d", len(domain.AuthMethods))
	}

	params := DomainToCreateUserParams(domain)
	if params.PairwiseSubjectID != "pairwise-abc" {
		t.Errorf("expected pairwise-abc, got %s", params.PairwiseSubjectID)
	}
	if params.EsignetSubjectRef != "esignet-xyz" {
		t.Errorf("expected esignet-xyz, got %s", params.EsignetSubjectRef)
	}
}

func TestUserMapperZeroUUID(t *testing.T) {
	u := User{
		ID:                pgtype.UUID{},
		PairwiseSubjectID: "test",
		EsignetSubjectRef: "test",
		AuthMethods:       nil,
		CreatedAt:         time.Now(),
		UpdatedAt:         time.Now(),
	}
	domain := UserRowToDomain(u)
	if domain.ID != "" {
		t.Errorf("expected empty string for zero UUID, got %s", domain.ID)
	}
}

func TestAgeAssertionMapperRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	original := AgeAssertion{
		ID:             stringToUUID("223e4567-e89b-12d3-a456-426614174000"),
		UserID:         stringToUUID("123e4567-e89b-12d3-a456-426614174000"),
		Is18Plus:       true,
		SourceClaimRef: "claim-001",
		IssuedAt:       now,
		ExpiresAt:      now.Add(24 * time.Hour),
	}

	domain := AgeAssertionRowToDomain(original)
	if domain.UserID != "123e4567-e89b-12d3-a456-426614174000" {
		t.Errorf("expected user id, got %s", domain.UserID)
	}
	if !domain.Is18Plus {
		t.Error("expected is_18_plus to be true")
	}

	params := DomainToCreateAgeAssertionParams(domain)
	if params.UserID.String() != "123e4567-e89b-12d3-a456-426614174000" {
		t.Errorf("expected user id in params, got %s", params.UserID.String())
	}
}

func TestMerchantMapperRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	original := Merchant{
		ClientID:        "client-001",
		ClientSecretHash: "hash-abc",
		Name:            "Test Merchant",
		Status:          "active",
		RedirectURIs:    []string{"https://example.com/cb"},
		RateLimitTier:   "standard",
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	domain := MerchantRowToDomain(original)
	if domain.ClientID != "client-001" {
		t.Errorf("expected client-001, got %s", domain.ClientID)
	}
	if domain.Status != "active" {
		t.Errorf("expected active, got %s", domain.Status)
	}
	if domain.ClientSecretHash != "hash-abc" {
		t.Errorf("expected hash-abc, got %s", domain.ClientSecretHash)
	}

	params := DomainToCreateMerchantParams(domain)
	if params.Name != "Test Merchant" {
		t.Errorf("expected Test Merchant, got %s", params.Name)
	}
}

func TestAuthzCodeMapperRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	redeemedAt := now.Add(1 * time.Minute)
	original := AuthorizationCode{
		Code:                "code-abc",
		ClientID:            "client-001",
		UserID:              stringToUUID("123e4567-e89b-12d3-a456-426614174000"),
		Scope:               "openid profile",
		CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod: "S256",
		RedirectURI:         "https://client.example.com/cb",
		CodeFamily:          "fam-123",
		ExpiresAt:           now.Add(5 * time.Minute),
		Used:                false,
		RedeemedAt:          &redeemedAt,
		CreatedAt:           now,
	}

	domain := AuthorizationCodeRowToDomain(original)
	if domain.Code != "code-abc" {
		t.Errorf("expected code-abc, got %s", domain.Code)
	}
	if domain.Used {
		t.Error("expected used to be false")
	}
	if domain.CodeChallenge != original.CodeChallenge {
		t.Errorf("expected code_challenge %s, got %s", original.CodeChallenge, domain.CodeChallenge)
	}
	if string(domain.CodeChallengeMethod) != original.CodeChallengeMethod {
		t.Errorf("expected code_challenge_method %s, got %s", original.CodeChallengeMethod, string(domain.CodeChallengeMethod))
	}

	params := DomainToCreateAuthorizationCodeParams(domain)
	if params.Scope != "openid profile" {
		t.Errorf("expected openid profile, got %s", params.Scope)
	}
	if params.CodeChallenge != original.CodeChallenge {
		t.Errorf("expected code_challenge %s, got %s", original.CodeChallenge, params.CodeChallenge)
	}
}

func TestTokenMapperRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	revoked := now.Add(-1 * time.Hour)
	original := Token{
		TokenID:        stringToUUID("323e4567-e89b-12d3-a456-426614174000"),
		JTI:            "jti-001",
		MerchantID:     "merchant-001",
		UserPairwiseID: "user-pwid-001",
		IssuedAt:       now,
		ExpiresAt:      now.Add(1 * time.Hour),
		RevokedAt:      &revoked,
	}

	domain := TokenRowToDomain(original)
	if domain.JTI != "jti-001" {
		t.Errorf("expected jti-001, got %s", domain.JTI)
	}
	if domain.RevokedAt == nil {
		t.Error("expected revoked_at to be non-nil")
	}

	params := DomainToCreateTokenParams(domain)
	if params.MerchantID != "merchant-001" {
		t.Errorf("expected merchant-001, got %s", params.MerchantID)
	}
}

func TestTokenMapperNilRevokedAt(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	original := Token{
		TokenID:        stringToUUID("423e4567-e89b-12d3-a456-426614174000"),
		JTI:            "jti-001",
		MerchantID:     "merchant-001",
		UserPairwiseID: "user-pwid-001",
		IssuedAt:       now,
		ExpiresAt:      now.Add(1 * time.Hour),
		RevokedAt:      nil,
	}
	domain := TokenRowToDomain(original)
	if domain.RevokedAt != nil {
		t.Error("expected revoked_at to be nil")
	}
}

func TestConsentMapperRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	original := Consent{
		ID:            stringToUUID("523e4567-e89b-12d3-a456-426614174000"),
		UserID:        stringToUUID("123e4567-e89b-12d3-a456-426614174000"),
		MerchantID:    "merchant-001",
		ScopesGranted: []string{"openid", "email"},
		GrantedAt:     now,
		RevokedAt:     nil,
	}

	domain := ConsentRowToDomain(original)
	if len(domain.ScopesGranted) != 2 {
		t.Errorf("expected 2 scopes, got %d", len(domain.ScopesGranted))
	}

	params := DomainToCreateConsentParams(domain)
	if params.MerchantID != "merchant-001" {
		t.Errorf("expected merchant-001, got %s", params.MerchantID)
	}
}

func TestAuditLogMapperRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	merchantID := "merchant-001"
	userUUID := stringToUUID("123e4567-e89b-12d3-a456-426614174000")
	metadataJSON, _ := json.Marshal(map[string]interface{}{"ip": "10.0.0.1", "method": "POST"})

	original := AuditLog{
		ID:         stringToUUID("623e4567-e89b-12d3-a456-426614174000"),
		Actor:      "admin@example.com",
		Action:     "user.login",
		Target:     "login-success",
		MerchantID: &merchantID,
		UserID:     &userUUID,
		Metadata:   metadataJSON,
		OccurredAt: now,
	}

	domain := AuditLogRowToDomain(original)
	if domain.Actor != "admin@example.com" {
		t.Errorf("expected admin@example.com, got %s", domain.Actor)
	}
	if domain.MerchantID == nil || *domain.MerchantID != "merchant-001" {
		t.Errorf("expected merchant-001, got %v", domain.MerchantID)
	}
	if domain.Metadata == nil {
		t.Error("expected metadata to be non-nil")
	}
	if domain.Metadata["ip"] != "10.0.0.1" {
		t.Errorf("expected 10.0.0.1, got %v", domain.Metadata["ip"])
	}

	params := DomainToCreateAuditLogParams(domain)
	if params.Action != "user.login" {
		t.Errorf("expected user.login, got %s", params.Action)
	}
}

func TestAuditLogMapperNilPointers(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	original := AuditLog{
		ID:         stringToUUID("723e4567-e89b-12d3-a456-426614174000"),
		Actor:      "system",
		Action:     "ping",
		Target:     "healthcheck",
		MerchantID: nil,
		UserID:     nil,
		Metadata:   nil,
		OccurredAt: now,
	}

	domain := AuditLogRowToDomain(original)
	if domain.MerchantID != nil {
		t.Error("expected nil merchant_id")
	}
	if domain.UserID != nil {
		t.Error("expected nil user_id")
	}
	if domain.Metadata != nil {
		t.Error("expected nil metadata")
	}
}

func TestAdminUserMapperRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	original := AdminUser{
		ID:           stringToUUID("823e4567-e89b-12d3-a456-426614174000"),
		Email:        "admin@example.com",
		PasswordHash: "hash-abc",
		CreatedAt:    now,
	}

	domain := AdminUserRowToDomain(original)
	if domain.Email != "admin@example.com" {
		t.Errorf("expected admin@example.com, got %s", domain.Email)
	}
	if domain.PasswordHash != "hash-abc" {
		t.Errorf("expected hash-abc, got %s", domain.PasswordHash)
	}

	params := DomainToCreateAdminUserParams(domain)
	if params.Email != "admin@example.com" {
		t.Errorf("expected admin@example.com, got %s", params.Email)
	}
}

func TestRoleMapperRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	original := Role{
		ID:          stringToUUID("923e4567-e89b-12d3-a456-426614174000"),
		Name:        "superadmin",
		Description: "Full access",
		CreatedAt:   now,
	}

	domain := RoleRowToDomain(original)
	if domain.Name != "superadmin" {
		t.Errorf("expected superadmin, got %s", domain.Name)
	}

	params := DomainToCreateRoleParams(domain)
	if params.Description != "Full access" {
		t.Errorf("expected Full access, got %s", params.Description)
	}
}

func TestNotificationMapperRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	payloadJSON, _ := json.Marshal(map[string]interface{}{"code": "123456", "type": "verification"})
	readAt := now.Add(1 * time.Hour)

	original := Notification{
		ID:      stringToUUID("a23e4567-e89b-12d3-a456-426614174000"),
		UserID:  stringToUUID("123e4567-e89b-12d3-a456-426614174000"),
		Type:    "email_verification",
		Payload: payloadJSON,
		Channel: "email",
		SentAt:  now,
		ReadAt:  &readAt,
	}

	domain := NotificationRowToDomain(original)
	if domain.Type != "email_verification" {
		t.Errorf("expected email_verification, got %s", domain.Type)
	}
	if domain.ReadAt == nil {
		t.Error("expected read_at to be non-nil")
	}
	if domain.Payload["code"] != "123456" {
		t.Errorf("expected 123456, got %v", domain.Payload["code"])
	}

	params := DomainToCreateNotificationParams(domain)
	if params.Channel != "email" {
		t.Errorf("expected email, got %s", params.Channel)
	}
}

func TestNotificationMapperNilReadAt(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	original := Notification{
		ID:      stringToUUID("b23e4567-e89b-12d3-a456-426614174000"),
		UserID:  stringToUUID("123e4567-e89b-12d3-a456-426614174000"),
		Type:    "welcome",
		Payload: nil,
		Channel: "email",
		SentAt:  now,
		ReadAt:  nil,
	}

	domain := NotificationRowToDomain(original)
	if domain.ReadAt != nil {
		t.Error("expected read_at to be nil")
	}
	if domain.Payload != nil {
		t.Error("expected payload to be nil")
	}
}

func TestStringToUUIDRoundTrip(t *testing.T) {
	s := "123e4567-e89b-12d3-a456-426614174000"
	u := stringToUUID(s)
	if !u.Valid {
		t.Error("expected valid UUID")
	}
	if u.String() != s {
		t.Errorf("expected %s, got %s", s, u.String())
	}

	back := uuidToString(u)
	if back != s {
		t.Errorf("expected %s, got %s", s, back)
	}
}

func TestStringToUUIDEmpty(t *testing.T) {
	u := stringToUUID("")
	if u.Valid {
		t.Error("expected invalid UUID for empty string")
	}
}

func TestStringToUUIDInvalid(t *testing.T) {
	u := stringToUUID("not-a-uuid")
	if u.Valid {
		t.Error("expected invalid UUID for invalid string")
	}
}

func TestUUIDToStringZero(t *testing.T) {
	s := uuidToString(pgtype.UUID{})
	if s != "" {
		t.Errorf("expected empty string for zero UUID, got %s", s)
	}
}

func TestUUIDPtrToStringPtr(t *testing.T) {
	u := stringToUUID("123e4567-e89b-12d3-a456-426614174000")
	s := uuidPtrToStringPtr(&u)
	if s == nil || *s != "123e4567-e89b-12d3-a456-426614174000" {
		t.Errorf("expected UUID string, got %v", s)
	}

	nilResult := uuidPtrToStringPtr(nil)
	if nilResult != nil {
		t.Error("expected nil for nil input")
	}
}

func TestStringPtrToUUIDPtr(t *testing.T) {
	s := "123e4567-e89b-12d3-a456-426614174000"
	u := stringPtrToUUIDPtr(&s)
	if u == nil || !u.Valid {
		t.Error("expected valid UUID")
	}

	nilResult := stringPtrToUUIDPtr(nil)
	if nilResult != nil {
		t.Error("expected nil for nil input")
	}
}
