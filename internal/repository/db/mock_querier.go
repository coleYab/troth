package db

import (
	"context"
	"fmt"
	"sync"
	"time"

	repo "github.com/coleYab/troth/internal/repository"
	"github.com/jackc/pgx/v5/pgtype"
)

type MockQuerier struct {
	mu       sync.RWMutex
	Users    map[string]User
	AgeAs    map[string]AgeAssertion
	Merch    map[string]Merchant
	Authz    map[string]AuthorizationCode
	Tokens   map[string]Token
	Consents map[string]Consent
	Audits   map[string]AuditLog
	Admins   map[string]AdminUser
	Roles    map[string]Role
	Notifs   map[string]Notification

	AdminRoles map[string]map[string]bool

	PingFn                  func(ctx context.Context) error
	CreateUserError         error
	CreateAgeAssertionError error
	GetUserError            error
}

func NewMockQuerier() *MockQuerier {
	return &MockQuerier{
		Users:      make(map[string]User),
		AgeAs:      make(map[string]AgeAssertion),
		Merch:      make(map[string]Merchant),
		Authz:      make(map[string]AuthorizationCode),
		Tokens:     make(map[string]Token),
		Consents:   make(map[string]Consent),
		Audits:     make(map[string]AuditLog),
		Admins:     make(map[string]AdminUser),
		Roles:      make(map[string]Role),
		Notifs:     make(map[string]Notification),
		AdminRoles: make(map[string]map[string]bool),
		PingFn:     func(ctx context.Context) error { return nil },
	}
}

func (m *MockQuerier) Ping(ctx context.Context) error {
	return m.PingFn(ctx)
}

func (m *MockQuerier) GetUser(ctx context.Context, id pgtype.UUID) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.Users[id.String()]
	if !ok {
		return User{}, fmt.Errorf("user not found")
	}
	return u, nil
}

func (m *MockQuerier) GetUserByPairwiseSubjectID(ctx context.Context, pairwiseSubjectID string) (User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.GetUserError != nil {
		return User{}, m.GetUserError
	}
	for _, u := range m.Users {
		if u.PairwiseSubjectID == pairwiseSubjectID {
			return u, nil
		}
	}
	return User{}, fmt.Errorf("user not found")
}

func (m *MockQuerier) ListUsers(ctx context.Context) ([]User, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]User, 0, len(m.Users))
	for _, u := range m.Users {
		res = append(res, u)
	}
	return res, nil
}

func (m *MockQuerier) CreateUser(ctx context.Context, arg CreateUserParams) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.CreateUserError != nil {
		return User{}, m.CreateUserError
	}
	for _, u := range m.Users {
		if u.PairwiseSubjectID == arg.PairwiseSubjectID {
			return User{}, fmt.Errorf("duplicate pairwise_subject_id")
		}
	}
	now := time.Now()
	u := User{
		PairwiseSubjectID: arg.PairwiseSubjectID,
		EsignetSubjectRef: arg.EsignetSubjectRef,
		AuthMethods:       arg.AuthMethods,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	u.ID = stringToUUID(fmt.Sprintf("usr_%d", len(m.Users)+1))
	m.Users[u.ID.String()] = u
	return u, nil
}

func (m *MockQuerier) UpdateUserAuthMethods(ctx context.Context, arg UpdateUserAuthMethodsParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.Users[arg.ID.String()]
	if !ok {
		return fmt.Errorf("user not found")
	}
	u.AuthMethods = arg.AuthMethods
	u.UpdatedAt = time.Now()
	m.Users[arg.ID.String()] = u
	return nil
}

func (m *MockQuerier) DeleteUser(ctx context.Context, id pgtype.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := id.String()
	if _, ok := m.Users[key]; !ok {
		return fmt.Errorf("user not found")
	}
	delete(m.Users, key)
	return nil
}

func (m *MockQuerier) GetAgeAssertion(ctx context.Context, id pgtype.UUID) (AgeAssertion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.AgeAs[id.String()]
	if !ok {
		return AgeAssertion{}, fmt.Errorf("age assertion not found")
	}
	return a, nil
}

func (m *MockQuerier) GetActiveAgeAssertionByUser(ctx context.Context, userID pgtype.UUID) (AgeAssertion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var latest *AgeAssertion
	for _, a := range m.AgeAs {
		if a.UserID.String() == userID.String() && a.ExpiresAt.After(time.Now()) {
			if latest == nil || a.IssuedAt.After(latest.IssuedAt) {
				latest = &a
			}
		}
	}
	if latest == nil {
		return AgeAssertion{}, fmt.Errorf("no active age assertion")
	}
	return *latest, nil
}

func (m *MockQuerier) ListAgeAssertionsByUser(ctx context.Context, userID pgtype.UUID) ([]AgeAssertion, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]AgeAssertion, 0)
	for _, a := range m.AgeAs {
		if a.UserID.String() == userID.String() {
			res = append(res, a)
		}
	}
	return res, nil
}

func (m *MockQuerier) CreateAgeAssertion(ctx context.Context, arg CreateAgeAssertionParams) (AgeAssertion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.CreateAgeAssertionError != nil {
		return AgeAssertion{}, m.CreateAgeAssertionError
	}
	a := AgeAssertion{
		UserID:         arg.UserID,
		Is18Plus:       arg.Is18Plus,
		SourceClaimRef: arg.SourceClaimRef,
		IssuedAt:       time.Now(),
		ExpiresAt:      arg.ExpiresAt,
	}
	a.ID = stringToUUID(fmt.Sprintf("aa_%d", len(m.AgeAs)+1))
	m.AgeAs[a.ID.String()] = a
	return a, nil
}

func (m *MockQuerier) DeleteExpiredAgeAssertions(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for id, a := range m.AgeAs {
		if a.ExpiresAt.Before(now) || a.ExpiresAt.Equal(now) {
			delete(m.AgeAs, id)
		}
	}
	return nil
}

func (m *MockQuerier) GetMerchant(ctx context.Context, clientID string) (Merchant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	merch, ok := m.Merch[clientID]
	if !ok {
		return Merchant{}, fmt.Errorf("merchant not found")
	}
	return merch, nil
}

func (m *MockQuerier) ListMerchantsByStatus(ctx context.Context, status string) ([]Merchant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Merchant, 0)
	for _, merch := range m.Merch {
		if merch.Status == status {
			res = append(res, merch)
		}
	}
	return res, nil
}

func (m *MockQuerier) ListMerchantsByUser(ctx context.Context, userID pgtype.UUID) ([]Merchant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	seen := make(map[string]bool)
	res := make([]Merchant, 0)
	for _, c := range m.Consents {
		if c.UserID.String() == userID.String() {
			if merch, ok := m.Merch[c.MerchantID]; ok && !seen[merch.ClientID] {
				res = append(res, merch)
				seen[merch.ClientID] = true
			}
		}
	}
	return res, nil
}

func (m *MockQuerier) CreateMerchant(ctx context.Context, arg CreateMerchantParams) (Merchant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.Merch[arg.ClientID]; ok {
		return Merchant{}, fmt.Errorf("duplicate client_id")
	}
	merch := Merchant{
		ClientID:        arg.ClientID,
		ClientSecretHash: arg.ClientSecretHash,
		Name:            arg.Name,
		Status:          "pending",
		RedirectURIs:    arg.RedirectURIs,
		RateLimitTier:   arg.RateLimitTier,
		CreatedAt:       time.Now(),
		UpdatedAt:       time.Now(),
	}
	m.Merch[merch.ClientID] = merch
	return merch, nil
}

func (m *MockQuerier) UpdateMerchantStatus(ctx context.Context, arg UpdateMerchantStatusParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	merch, ok := m.Merch[arg.ClientID]
	if !ok {
		return fmt.Errorf("merchant not found")
	}
	merch.Status = arg.Status
	merch.UpdatedAt = time.Now()
	m.Merch[arg.ClientID] = merch
	return nil
}

func (m *MockQuerier) UpdateMerchant(ctx context.Context, arg UpdateMerchantParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	merch, ok := m.Merch[arg.ClientID]
	if !ok {
		return fmt.Errorf("merchant not found")
	}
	merch.Name = arg.Name
	merch.RedirectURIs = arg.RedirectURIs
	merch.RateLimitTier = arg.RateLimitTier
	merch.UpdatedAt = time.Now()
	m.Merch[arg.ClientID] = merch
	return nil
}

func (m *MockQuerier) DeleteMerchant(ctx context.Context, clientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.Merch[clientID]; !ok {
		return fmt.Errorf("merchant not found")
	}
	delete(m.Merch, clientID)
	return nil
}

func (m *MockQuerier) GetAuthorizationCode(ctx context.Context, code string) (AuthorizationCode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.Authz[code]
	if !ok {
		return AuthorizationCode{}, fmt.Errorf("authorization code not found")
	}
	return c, nil
}

func (m *MockQuerier) CreateAuthorizationCode(ctx context.Context, arg CreateAuthorizationCodeParams) (AuthorizationCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	c := AuthorizationCode{
		Code:                arg.Code,
		ClientID:            arg.ClientID,
		UserID:              arg.UserID,
		Scope:               arg.Scope,
		CodeChallenge:       arg.CodeChallenge,
		CodeChallengeMethod: arg.CodeChallengeMethod,
		RedirectURI:         arg.RedirectURI,
		CodeFamily:          arg.CodeFamily,
		ExpiresAt:           arg.ExpiresAt,
		Used:                false,
		CreatedAt:           now,
	}
	m.Authz[c.Code] = c
	return c, nil
}

func (m *MockQuerier) MarkAuthorizationCodeUsed(ctx context.Context, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.Authz[code]
	if !ok {
		return fmt.Errorf("authorization code not found")
	}
	c.Used = true
	m.Authz[code] = c
	return nil
}

func (m *MockQuerier) ListAuthorizationCodesByClient(ctx context.Context, clientID string) ([]AuthorizationCode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]AuthorizationCode, 0)
	for _, c := range m.Authz {
		if c.ClientID == clientID {
			res = append(res, c)
		}
	}
	return res, nil
}

func (m *MockQuerier) ListAuthorizationCodesByUser(ctx context.Context, userID pgtype.UUID) ([]AuthorizationCode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]AuthorizationCode, 0)
	for _, c := range m.Authz {
		if c.UserID.String() == userID.String() {
			res = append(res, c)
		}
	}
	return res, nil
}

func (m *MockQuerier) DeleteExpiredAuthorizationCodes(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for id, c := range m.Authz {
		if c.ExpiresAt.Before(now) || c.ExpiresAt.Equal(now) {
			delete(m.Authz, id)
		}
	}
	return nil
}

func (m *MockQuerier) DeleteAuthorizationCode(ctx context.Context, code string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.Authz[code]; !ok {
		return fmt.Errorf("authorization code not found")
	}
	delete(m.Authz, code)
	return nil
}

func (m *MockQuerier) GetToken(ctx context.Context, tokenID pgtype.UUID) (Token, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.Tokens[tokenID.String()]
	if !ok {
		return Token{}, fmt.Errorf("token not found")
	}
	return t, nil
}

func (m *MockQuerier) GetTokenByJTI(ctx context.Context, jti string) (Token, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, t := range m.Tokens {
		if t.JTI == jti {
			return t, nil
		}
	}
	return Token{}, fmt.Errorf("token not found")
}

func (m *MockQuerier) ListTokensByMerchant(ctx context.Context, merchantID string) ([]Token, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Token, 0)
	for _, t := range m.Tokens {
		if t.MerchantID == merchantID {
			res = append(res, t)
		}
	}
	return res, nil
}

func (m *MockQuerier) ListTokensByUser(ctx context.Context, userPairwiseID string) ([]Token, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Token, 0)
	for _, t := range m.Tokens {
		if t.UserPairwiseID == userPairwiseID {
			res = append(res, t)
		}
	}
	return res, nil
}

func (m *MockQuerier) ListActiveTokensByUser(ctx context.Context, userPairwiseID string) ([]Token, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now()
	res := make([]Token, 0)
	for _, t := range m.Tokens {
		if t.UserPairwiseID == userPairwiseID && t.RevokedAt == nil && t.ExpiresAt.After(now) {
			res = append(res, t)
		}
	}
	return res, nil
}

func (m *MockQuerier) CreateToken(ctx context.Context, arg CreateTokenParams) (Token, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := Token{
		JTI:            arg.JTI,
		MerchantID:     arg.MerchantID,
		UserPairwiseID: arg.UserPairwiseID,
		IssuedAt:       time.Now(),
		ExpiresAt:      arg.ExpiresAt,
	}
	t.TokenID = stringToUUID(fmt.Sprintf("tok_%d", len(m.Tokens)+1))
	m.Tokens[t.TokenID.String()] = t
	return t, nil
}

func (m *MockQuerier) RevokeToken(ctx context.Context, jti string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, t := range m.Tokens {
		if t.JTI == jti {
			now := time.Now()
			t.RevokedAt = &now
			m.Tokens[id] = t
			return nil
		}
	}
	return fmt.Errorf("token not found")
}

func (m *MockQuerier) RevokeAllUserTokensForMerchant(ctx context.Context, arg RevokeAllUserTokensForMerchantParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for id, t := range m.Tokens {
		if t.UserPairwiseID == arg.UserPairwiseID && t.MerchantID == arg.MerchantID && t.RevokedAt == nil {
			t.RevokedAt = &now
			m.Tokens[id] = t
		}
	}
	return nil
}

func (m *MockQuerier) DeleteExpiredTokens(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	for id, t := range m.Tokens {
		if t.ExpiresAt.Before(now) || t.ExpiresAt.Equal(now) {
			delete(m.Tokens, id)
		}
	}
	return nil
}

func (m *MockQuerier) GetConsent(ctx context.Context, id pgtype.UUID) (Consent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.Consents[id.String()]
	if !ok {
		return Consent{}, fmt.Errorf("consent not found")
	}
	return c, nil
}

func (m *MockQuerier) GetActiveConsent(ctx context.Context, arg GetActiveConsentParams) (Consent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, c := range m.Consents {
		if c.UserID.String() == arg.UserID.String() && c.MerchantID == arg.MerchantID && c.RevokedAt == nil {
			return c, nil
		}
	}
	return Consent{}, fmt.Errorf("no active consent")
}

func (m *MockQuerier) ListConsentsByUser(ctx context.Context, userID pgtype.UUID) ([]Consent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Consent, 0)
	for _, c := range m.Consents {
		if c.UserID.String() == userID.String() {
			res = append(res, c)
		}
	}
	return res, nil
}

func (m *MockQuerier) ListActiveConsentsByUser(ctx context.Context, userID pgtype.UUID) ([]Consent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Consent, 0)
	for _, c := range m.Consents {
		if c.UserID.String() == userID.String() && c.RevokedAt == nil {
			res = append(res, c)
		}
	}
	return res, nil
}

func (m *MockQuerier) ListConsentsByMerchant(ctx context.Context, merchantID string) ([]Consent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Consent, 0)
	for _, c := range m.Consents {
		if c.MerchantID == merchantID {
			res = append(res, c)
		}
	}
	return res, nil
}

func (m *MockQuerier) CreateConsent(ctx context.Context, arg CreateConsentParams) (Consent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := Consent{
		UserID:        arg.UserID,
		MerchantID:    arg.MerchantID,
		ScopesGranted: arg.ScopesGranted,
		GrantedAt:     time.Now(),
	}
	c.ID = stringToUUID(fmt.Sprintf("con_%d", len(m.Consents)+1))
	m.Consents[c.ID.String()] = c
	return c, nil
}

func (m *MockQuerier) RevokeConsent(ctx context.Context, arg RevokeConsentParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, c := range m.Consents {
		if c.UserID.String() == arg.UserID.String() && c.MerchantID == arg.MerchantID && c.RevokedAt == nil {
			now := time.Now()
			c.RevokedAt = &now
			m.Consents[id] = c
			return nil
		}
	}
	return fmt.Errorf("no active consent found")
}

func (m *MockQuerier) DeleteConsent(ctx context.Context, id pgtype.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := id.String()
	if _, ok := m.Consents[key]; !ok {
		return fmt.Errorf("consent not found")
	}
	delete(m.Consents, key)
	return nil
}

func (m *MockQuerier) GetAuditLog(ctx context.Context, id pgtype.UUID) (AuditLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.Audits[id.String()]
	if !ok {
		return AuditLog{}, fmt.Errorf("audit log not found")
	}
	return a, nil
}

func (m *MockQuerier) ListAuditLogsByActor(ctx context.Context, actor string) ([]AuditLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]AuditLog, 0)
	for _, a := range m.Audits {
		if a.Actor == actor {
			res = append(res, a)
		}
	}
	return res, nil
}

func (m *MockQuerier) ListAuditLogsByUser(ctx context.Context, userID pgtype.UUID) ([]AuditLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]AuditLog, 0)
	for _, a := range m.Audits {
		if a.UserID != nil && a.UserID.String() == userID.String() {
			res = append(res, a)
		}
	}
	return res, nil
}

func (m *MockQuerier) ListAuditLogsByMerchant(ctx context.Context, merchantID string) ([]AuditLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]AuditLog, 0)
	for _, a := range m.Audits {
		if a.MerchantID != nil && *a.MerchantID == merchantID {
			res = append(res, a)
		}
	}
	return res, nil
}

func (m *MockQuerier) ListAuditLogsByAction(ctx context.Context, action string) ([]AuditLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]AuditLog, 0)
	for _, a := range m.Audits {
		if a.Action == action {
			res = append(res, a)
		}
	}
	return res, nil
}

func (m *MockQuerier) ListAuditLogsByTimeRange(ctx context.Context, arg ListAuditLogsByTimeRangeParams) ([]AuditLog, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]AuditLog, 0)
	for _, a := range m.Audits {
		if (a.OccurredAt.Equal(arg.From) || a.OccurredAt.After(arg.From)) &&
			(a.OccurredAt.Equal(arg.To) || a.OccurredAt.Before(arg.To)) {
			res = append(res, a)
		}
	}
	return res, nil
}

func (m *MockQuerier) CreateAuditLog(ctx context.Context, arg CreateAuditLogParams) (AuditLog, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := AuditLog{
		Actor:      arg.Actor,
		Action:     arg.Action,
		Target:     arg.Target,
		MerchantID: arg.MerchantID,
		UserID:     arg.UserID,
		Metadata:   arg.Metadata,
		OccurredAt: time.Now(),
	}
	a.ID = stringToUUID(fmt.Sprintf("aud_%d", len(m.Audits)+1))
	m.Audits[a.ID.String()] = a
	return a, nil
}

func (m *MockQuerier) GetAdminUser(ctx context.Context, id pgtype.UUID) (AdminUser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.Admins[id.String()]
	if !ok {
		return AdminUser{}, fmt.Errorf("admin user not found")
	}
	return a, nil
}

func (m *MockQuerier) GetAdminUserByEmail(ctx context.Context, email string) (AdminUser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, a := range m.Admins {
		if a.Email == email {
			return a, nil
		}
	}
	return AdminUser{}, fmt.Errorf("admin user not found")
}

func (m *MockQuerier) ListAdminUsers(ctx context.Context) ([]AdminUser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]AdminUser, 0, len(m.Admins))
	for _, a := range m.Admins {
		res = append(res, a)
	}
	return res, nil
}

func (m *MockQuerier) CreateAdminUser(ctx context.Context, arg CreateAdminUserParams) (AdminUser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a := AdminUser{
		Email:        arg.Email,
		PasswordHash: arg.PasswordHash,
		CreatedAt:    time.Now(),
	}
	a.ID = stringToUUID(fmt.Sprintf("adm_%d", len(m.Admins)+1))
	m.Admins[a.ID.String()] = a
	return a, nil
}

func (m *MockQuerier) DeleteAdminUser(ctx context.Context, id pgtype.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := id.String()
	if _, ok := m.Admins[key]; !ok {
		return fmt.Errorf("admin user not found")
	}
	delete(m.Admins, key)
	return nil
}

func (m *MockQuerier) GetRole(ctx context.Context, id pgtype.UUID) (Role, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.Roles[id.String()]
	if !ok {
		return Role{}, fmt.Errorf("role not found")
	}
	return r, nil
}

func (m *MockQuerier) GetRoleByName(ctx context.Context, name string) (Role, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, r := range m.Roles {
		if r.Name == name {
			return r, nil
		}
	}
	return Role{}, fmt.Errorf("role not found")
}

func (m *MockQuerier) ListRoles(ctx context.Context) ([]Role, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Role, 0, len(m.Roles))
	for _, r := range m.Roles {
		res = append(res, r)
	}
	return res, nil
}

func (m *MockQuerier) CreateRole(ctx context.Context, arg CreateRoleParams) (Role, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := Role{
		Name:        arg.Name,
		Description: arg.Description,
		CreatedAt:   time.Now(),
	}
	r.ID = stringToUUID(fmt.Sprintf("role_%d", len(m.Roles)+1))
	m.Roles[r.ID.String()] = r
	return r, nil
}

func (m *MockQuerier) DeleteRole(ctx context.Context, id pgtype.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := id.String()
	if _, ok := m.Roles[key]; !ok {
		return fmt.Errorf("role not found")
	}
	delete(m.Roles, key)
	return nil
}

func (m *MockQuerier) AssignRoleToAdmin(ctx context.Context, arg AssignRoleToAdminParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	adminKey := arg.AdminUserID.String()
	if _, ok := m.Admins[adminKey]; !ok {
		return fmt.Errorf("admin user not found")
	}
	roleKey := arg.RoleID.String()
	if _, ok := m.Roles[roleKey]; !ok {
		return fmt.Errorf("role not found")
	}
	if m.AdminRoles[adminKey] == nil {
		m.AdminRoles[adminKey] = make(map[string]bool)
	}
	m.AdminRoles[adminKey][roleKey] = true
	return nil
}

func (m *MockQuerier) RemoveRoleFromAdmin(ctx context.Context, arg RemoveRoleFromAdminParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	adminKey := arg.AdminUserID.String()
	if m.AdminRoles[adminKey] != nil {
		delete(m.AdminRoles[adminKey], arg.RoleID.String())
	}
	return nil
}

func (m *MockQuerier) ListRolesByAdmin(ctx context.Context, adminUserID pgtype.UUID) ([]Role, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Role, 0)
	adminKey := adminUserID.String()
	if m.AdminRoles[adminKey] != nil {
		for rid := range m.AdminRoles[adminKey] {
			if r, ok := m.Roles[rid]; ok {
				res = append(res, r)
			}
		}
	}
	return res, nil
}

func (m *MockQuerier) ListAdminsByRole(ctx context.Context, roleID pgtype.UUID) ([]AdminUser, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]AdminUser, 0)
	roleKey := roleID.String()
	for adminID, roles := range m.AdminRoles {
		if roles[roleKey] {
			if a, ok := m.Admins[adminID]; ok {
				res = append(res, a)
			}
		}
	}
	return res, nil
}

func (m *MockQuerier) GetNotification(ctx context.Context, id pgtype.UUID) (Notification, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.Notifs[id.String()]
	if !ok {
		return Notification{}, fmt.Errorf("notification not found")
	}
	return n, nil
}

func (m *MockQuerier) ListNotificationsByUser(ctx context.Context, userID pgtype.UUID) ([]Notification, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Notification, 0)
	for _, n := range m.Notifs {
		if n.UserID.String() == userID.String() {
			res = append(res, n)
		}
	}
	return res, nil
}

func (m *MockQuerier) ListUnreadNotificationsByUser(ctx context.Context, userID pgtype.UUID) ([]Notification, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Notification, 0)
	for _, n := range m.Notifs {
		if n.UserID.String() == userID.String() && n.ReadAt == nil {
			res = append(res, n)
		}
	}
	return res, nil
}

func (m *MockQuerier) ListNotificationsByType(ctx context.Context, notifType string) ([]Notification, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]Notification, 0)
	for _, n := range m.Notifs {
		if n.Type == notifType {
			res = append(res, n)
		}
	}
	return res, nil
}

func (m *MockQuerier) CreateNotification(ctx context.Context, arg CreateNotificationParams) (Notification, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := Notification{
		UserID:  arg.UserID,
		Type:    arg.Type,
		Payload: arg.Payload,
		Channel: arg.Channel,
		SentAt:  time.Now(),
	}
	n.ID = stringToUUID(fmt.Sprintf("notif_%d", len(m.Notifs)+1))
	m.Notifs[n.ID.String()] = n
	return n, nil
}

func (m *MockQuerier) MarkNotificationRead(ctx context.Context, id pgtype.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := id.String()
	n, ok := m.Notifs[key]
	if !ok {
		return fmt.Errorf("notification not found")
	}
	now := time.Now()
	n.ReadAt = &now
	m.Notifs[key] = n
	return nil
}

func (m *MockQuerier) DeleteNotification(ctx context.Context, id pgtype.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := id.String()
	if _, ok := m.Notifs[key]; !ok {
		return fmt.Errorf("notification not found")
	}
	delete(m.Notifs, key)
	return nil
}

func (m *MockQuerier) DeleteOldNotifications(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cutoff := time.Now().AddDate(0, 0, -90)
	for id, n := range m.Notifs {
		if n.SentAt.Before(cutoff) {
			delete(m.Notifs, id)
		}
	}
	return nil
}

func NewMockRepos() *repo.Repositories {
	mq := NewMockQuerier()
	return &repo.Repositories{
		Users:              NewUserRepo(mq),
		AgeAssertions:      NewAgeAssertionRepo(mq),
		Merchants:          NewMerchantRepo(mq),
		AuthorizationCodes: NewAuthorizationCodeRepo(mq),
		Tokens:             NewTokenRepo(mq),
		Consents:           NewConsentRepo(mq),
		AuditLogs:          NewAuditLogRepo(mq),
		AdminUsers:         NewAdminUserRepo(mq),
		Roles:              NewRoleRepo(mq),
		Notifications:      NewNotificationRepo(mq),
	}
}
