package repository

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/coleYab/troth/internal/domain"
)

type mockStore struct {
	mu       sync.RWMutex
	users    map[string]*domain.User
	ageAs    map[string]*domain.AgeAssertion
	merch    map[string]*domain.Merchant
	authz    map[string]*domain.AuthorizationCode
	tokens   map[string]*domain.Token
	consents map[string]*domain.Consent
	audits   map[string]*domain.AuditLog
	admins   map[string]*domain.AdminUser
	roles    map[string]*domain.Role
	notifs   map[string]*domain.Notification

	adminRoles map[string]map[string]bool
	devApps    map[string]*domain.DeveloperApp
	jobs       map[string]*domain.NotificationJob
	attempts   map[string]*domain.DeliveryAttempt
}

func newMockStore() *mockStore {
	return &mockStore{
		users:      make(map[string]*domain.User),
		ageAs:      make(map[string]*domain.AgeAssertion),
		merch:      make(map[string]*domain.Merchant),
		authz:      make(map[string]*domain.AuthorizationCode),
		tokens:     make(map[string]*domain.Token),
		consents:   make(map[string]*domain.Consent),
		audits:     make(map[string]*domain.AuditLog),
		admins:     make(map[string]*domain.AdminUser),
		roles:      make(map[string]*domain.Role),
		notifs:     make(map[string]*domain.Notification),
		adminRoles: make(map[string]map[string]bool),
		devApps:    make(map[string]*domain.DeveloperApp),
		jobs:       make(map[string]*domain.NotificationJob),
		attempts:   make(map[string]*domain.DeliveryAttempt),
	}
}

type mockUserRepo struct {
	store      *mockStore
	CreateUserError error
}

func (r *mockUserRepo) Get(_ context.Context, id string) (*domain.User, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	u, ok := r.store.users[id]
	if !ok {
		return nil, fmt.Errorf("user not found")
	}
	return u, nil
}

func (r *mockUserRepo) GetByPairwiseSubjectID(_ context.Context, pairwiseID string) (*domain.User, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	for _, u := range r.store.users {
		if u.PairwiseSubjectID == pairwiseID {
			return u, nil
		}
	}
	return nil, fmt.Errorf("user not found")
}

func (r *mockUserRepo) List(_ context.Context) ([]*domain.User, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.User, 0, len(r.store.users))
	for _, u := range r.store.users {
		res = append(res, u)
	}
	return res, nil
}

func (r *mockUserRepo) Create(_ context.Context, pairwiseSubjectID, esignetSubjectRef string, authMethods []string) (*domain.User, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if r.CreateUserError != nil {
		return nil, r.CreateUserError
	}
	for _, u := range r.store.users {
		if u.PairwiseSubjectID == pairwiseSubjectID {
			return nil, fmt.Errorf("duplicate pairwise_subject_id")
		}
	}
	u := &domain.User{
		ID:                fmt.Sprintf("usr_%d", len(r.store.users)+1),
		PairwiseSubjectID: pairwiseSubjectID,
		EsignetSubjectRef: esignetSubjectRef,
		AuthMethods:       authMethods,
		CreatedAt:         time.Now(),
		UpdatedAt:         time.Now(),
	}
	r.store.users[u.ID] = u
	return u, nil
}

func (r *mockUserRepo) UpdateAuthMethods(_ context.Context, id string, authMethods []string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	u, ok := r.store.users[id]
	if !ok {
		return fmt.Errorf("user not found")
	}
	u.AuthMethods = authMethods
	u.UpdatedAt = time.Now()
	return nil
}

func (r *mockUserRepo) Delete(_ context.Context, id string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, ok := r.store.users[id]; !ok {
		return fmt.Errorf("user not found")
	}
	delete(r.store.users, id)
	return nil
}

func (r *mockUserRepo) Anonymize(_ context.Context, id string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	u, ok := r.store.users[id]
	if !ok {
		return fmt.Errorf("user not found")
	}
	u.PairwiseSubjectID = "anonymized_" + u.ID
	u.EsignetSubjectRef = ""
	u.AuthMethods = nil
	u.UpdatedAt = time.Now()
	return nil
}

type mockAgeAssertionRepo struct {
	store                     *mockStore
	CreateAgeAssertionError   error
}

func (r *mockAgeAssertionRepo) Get(_ context.Context, id string) (*domain.AgeAssertion, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	a, ok := r.store.ageAs[id]
	if !ok {
		return nil, fmt.Errorf("age assertion not found")
	}
	return a, nil
}

func (r *mockAgeAssertionRepo) GetActiveByUser(_ context.Context, userID string) (*domain.AgeAssertion, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	var latest *domain.AgeAssertion
	for _, a := range r.store.ageAs {
		if a.UserID == userID && a.ExpiresAt.After(time.Now()) {
			if latest == nil || a.IssuedAt.After(latest.IssuedAt) {
				latest = a
			}
		}
	}
	if latest == nil {
		return nil, fmt.Errorf("no active age assertion")
	}
	return latest, nil
}

func (r *mockAgeAssertionRepo) ListByUser(_ context.Context, userID string) ([]*domain.AgeAssertion, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.AgeAssertion, 0)
	for _, a := range r.store.ageAs {
		if a.UserID == userID {
			res = append(res, a)
		}
	}
	return res, nil
}

func (r *mockAgeAssertionRepo) Create(_ context.Context, userID string, is18Plus bool, sourceClaimRef string, expiresAt time.Time) (*domain.AgeAssertion, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if r.CreateAgeAssertionError != nil {
		return nil, r.CreateAgeAssertionError
	}
	a := &domain.AgeAssertion{
		ID:             fmt.Sprintf("aa_%d", len(r.store.ageAs)+1),
		UserID:         userID,
		Is18Plus:       is18Plus,
		SourceClaimRef: sourceClaimRef,
		IssuedAt:       time.Now(),
		ExpiresAt:      expiresAt,
	}
	r.store.ageAs[a.ID] = a
	return a, nil
}

func (r *mockAgeAssertionRepo) DeleteExpired(_ context.Context) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	now := time.Now()
	for id, a := range r.store.ageAs {
		if a.ExpiresAt.Before(now) || a.ExpiresAt.Equal(now) {
			delete(r.store.ageAs, id)
		}
	}
	return nil
}

func (r *mockAgeAssertionRepo) DeleteByUser(_ context.Context, userID string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	for id, a := range r.store.ageAs {
		if a.UserID == userID {
			delete(r.store.ageAs, id)
		}
	}
	return nil
}

type mockMerchantRepo struct{ store *mockStore }

func (r *mockMerchantRepo) Get(_ context.Context, clientID string) (*domain.Merchant, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	m, ok := r.store.merch[clientID]
	if !ok {
		return nil, fmt.Errorf("merchant not found")
	}
	return m, nil
}

func (r *mockMerchantRepo) ListByStatus(_ context.Context, status string) ([]*domain.Merchant, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.Merchant, 0)
	for _, m := range r.store.merch {
		if status == "" || m.Status == status {
			res = append(res, m)
		}
	}
	return res, nil
}

func (r *mockMerchantRepo) ListByUser(_ context.Context, userID string) ([]*domain.Merchant, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	seen := make(map[string]bool)
	res := make([]*domain.Merchant, 0)
	for _, c := range r.store.consents {
		if c.UserID == userID {
			if m, ok := r.store.merch[c.MerchantID]; ok && !seen[m.ClientID] {
				res = append(res, m)
				seen[m.ClientID] = true
			}
		}
	}
	return res, nil
}

func (r *mockMerchantRepo) Create(_ context.Context, clientID, clientSecretHash, name string, redirectURIs []string, rateLimitTier string) (*domain.Merchant, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, ok := r.store.merch[clientID]; ok {
		return nil, fmt.Errorf("duplicate client_id")
	}
	m := &domain.Merchant{
		ClientID:        clientID,
		ClientSecretHash: clientSecretHash,
		Name:            name,
		Status:          "pending",
		RedirectURIs:    redirectURIs,
		RateLimitTier:   rateLimitTier,
		CreatedAt:       time.Now(),
		UpdatedAt:       time.Now(),
	}
	r.store.merch[m.ClientID] = m
	return m, nil
}

func (r *mockMerchantRepo) UpdateStatus(_ context.Context, clientID, status string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	m, ok := r.store.merch[clientID]
	if !ok {
		return fmt.Errorf("merchant not found")
	}
	m.Status = status
	m.UpdatedAt = time.Now()
	return nil
}

func (r *mockMerchantRepo) Update(_ context.Context, clientID, name string, redirectURIs []string, rateLimitTier string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	m, ok := r.store.merch[clientID]
	if !ok {
		return fmt.Errorf("merchant not found")
	}
	m.Name = name
	m.RedirectURIs = redirectURIs
	m.RateLimitTier = rateLimitTier
	m.UpdatedAt = time.Now()
	return nil
}

func (r *mockMerchantRepo) Delete(_ context.Context, clientID string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, ok := r.store.merch[clientID]; !ok {
		return fmt.Errorf("merchant not found")
	}
	delete(r.store.merch, clientID)
	return nil
}

type mockAuthzCodeRepo struct{ store *mockStore }

func (r *mockAuthzCodeRepo) Get(_ context.Context, code string) (*domain.AuthorizationCode, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	c, ok := r.store.authz[code]
	if !ok {
		return nil, fmt.Errorf("authorization code not found")
	}
	return c, nil
}

func (r *mockAuthzCodeRepo) Create(_ context.Context, code, clientID, userID, scope, codeChallenge string, codeChallengeMethod domain.CodeChallengeMethod, redirectURI, codeFamily string, expiresAt time.Time) (*domain.AuthorizationCode, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	c := &domain.AuthorizationCode{
		Code:               code,
		ClientID:           clientID,
		UserID:             userID,
		Scope:              scope,
		CodeChallenge:      codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		RedirectURI:        redirectURI,
		CodeFamily:         codeFamily,
		ExpiresAt:          expiresAt,
		Used:               false,
		CreatedAt:          time.Now(),
	}
	r.store.authz[c.Code] = c
	return c, nil
}

func (r *mockAuthzCodeRepo) MarkUsed(_ context.Context, code string, redeemedAt time.Time) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	c, ok := r.store.authz[code]
	if !ok {
		return fmt.Errorf("authorization code not found")
	}
	c.Used = true
	c.RedeemedAt = &redeemedAt
	return nil
}

func (r *mockAuthzCodeRepo) RevokeFamily(_ context.Context, codeFamily string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	for _, c := range r.store.authz {
		if c.CodeFamily == codeFamily {
			c.Used = true
		}
	}
	return nil
}

func (r *mockAuthzCodeRepo) ListByClient(_ context.Context, clientID string) ([]*domain.AuthorizationCode, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.AuthorizationCode, 0)
	for _, c := range r.store.authz {
		if c.ClientID == clientID {
			res = append(res, c)
		}
	}
	return res, nil
}

func (r *mockAuthzCodeRepo) ListByUser(_ context.Context, userID string) ([]*domain.AuthorizationCode, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.AuthorizationCode, 0)
	for _, c := range r.store.authz {
		if c.UserID == userID {
			res = append(res, c)
		}
	}
	return res, nil
}

func (r *mockAuthzCodeRepo) DeleteExpired(_ context.Context) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	now := time.Now()
	for id, c := range r.store.authz {
		if c.ExpiresAt.Before(now) || c.ExpiresAt.Equal(now) {
			delete(r.store.authz, id)
		}
	}
	return nil
}

func (r *mockAuthzCodeRepo) Delete(_ context.Context, code string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, ok := r.store.authz[code]; !ok {
		return fmt.Errorf("authorization code not found")
	}
	delete(r.store.authz, code)
	return nil
}

func (r *mockAuthzCodeRepo) DeleteByUser(_ context.Context, userID string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	for id, c := range r.store.authz {
		if c.UserID == userID {
			delete(r.store.authz, id)
		}
	}
	return nil
}

type mockTokenRepo struct{ store *mockStore }

func (r *mockTokenRepo) Get(_ context.Context, tokenID string) (*domain.Token, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	t, ok := r.store.tokens[tokenID]
	if !ok {
		return nil, fmt.Errorf("token not found")
	}
	return t, nil
}

func (r *mockTokenRepo) GetByJTI(_ context.Context, jti string) (*domain.Token, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	for _, t := range r.store.tokens {
		if t.JTI == jti {
			return t, nil
		}
	}
	return nil, fmt.Errorf("token not found")
}

func (r *mockTokenRepo) ListByMerchant(_ context.Context, merchantID string) ([]*domain.Token, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.Token, 0)
	for _, t := range r.store.tokens {
		if t.MerchantID == merchantID {
			res = append(res, t)
		}
	}
	return res, nil
}

func (r *mockTokenRepo) ListByUser(_ context.Context, userPairwiseID string) ([]*domain.Token, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.Token, 0)
	for _, t := range r.store.tokens {
		if t.UserPairwiseID == userPairwiseID {
			res = append(res, t)
		}
	}
	return res, nil
}

func (r *mockTokenRepo) ListActiveByUser(_ context.Context, userPairwiseID string) ([]*domain.Token, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	now := time.Now()
	res := make([]*domain.Token, 0)
	for _, t := range r.store.tokens {
		if t.UserPairwiseID == userPairwiseID && t.RevokedAt == nil && t.ExpiresAt.After(now) {
			res = append(res, t)
		}
	}
	return res, nil
}

func (r *mockTokenRepo) Create(_ context.Context, jti, merchantID, userPairwiseID string, expiresAt time.Time) (*domain.Token, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	t := &domain.Token{
		TokenID:         fmt.Sprintf("tok_%d", len(r.store.tokens)+1),
		JTI:             jti,
		MerchantID:      merchantID,
		UserPairwiseID:  userPairwiseID,
		IssuedAt:        time.Now(),
		ExpiresAt:       expiresAt,
	}
	r.store.tokens[t.TokenID] = t
	return t, nil
}

func (r *mockTokenRepo) Revoke(_ context.Context, jti string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	for _, t := range r.store.tokens {
		if t.JTI == jti {
			now := time.Now()
			t.RevokedAt = &now
			return nil
		}
	}
	return fmt.Errorf("token not found")
}

func (r *mockTokenRepo) RevokeAllUserTokensForMerchant(_ context.Context, userPairwiseID, merchantID string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	now := time.Now()
	for _, t := range r.store.tokens {
		if t.MerchantID != merchantID || t.RevokedAt != nil {
			continue
		}
		if userPairwiseID == "" || t.UserPairwiseID == userPairwiseID {
			t.RevokedAt = &now
		}
	}
	return nil
}

func (r *mockTokenRepo) Delete(_ context.Context, jti string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	for id, t := range r.store.tokens {
		if t.JTI == jti {
			delete(r.store.tokens, id)
			return nil
		}
	}
	return fmt.Errorf("token not found")
}

func (r *mockTokenRepo) DeleteExpired(_ context.Context) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	now := time.Now()
	for id, t := range r.store.tokens {
		if t.ExpiresAt.Before(now) || t.ExpiresAt.Equal(now) {
			delete(r.store.tokens, id)
		}
	}
	return nil
}

type mockConsentRepo struct {
	store              *mockStore
	CreateConsentError error
}

func (r *mockConsentRepo) Get(_ context.Context, id string) (*domain.Consent, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	c, ok := r.store.consents[id]
	if !ok {
		return nil, fmt.Errorf("consent not found")
	}
	return c, nil
}

func (r *mockConsentRepo) GetActive(_ context.Context, userID, merchantID string) (*domain.Consent, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	for _, c := range r.store.consents {
		if c.UserID == userID && c.MerchantID == merchantID && c.RevokedAt == nil {
			return c, nil
		}
	}
	return nil, fmt.Errorf("no active consent")
}

func (r *mockConsentRepo) ListByUser(_ context.Context, userID string) ([]*domain.Consent, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.Consent, 0)
	for _, c := range r.store.consents {
		if c.UserID == userID {
			res = append(res, c)
		}
	}
	return res, nil
}

func (r *mockConsentRepo) ListActiveByUser(_ context.Context, userID string) ([]*domain.Consent, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.Consent, 0)
	for _, c := range r.store.consents {
		if c.UserID == userID && c.RevokedAt == nil {
			res = append(res, c)
		}
	}
	return res, nil
}

func (r *mockConsentRepo) ListByMerchant(_ context.Context, merchantID string) ([]*domain.Consent, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.Consent, 0)
	for _, c := range r.store.consents {
		if c.MerchantID == merchantID {
			res = append(res, c)
		}
	}
	return res, nil
}

func (r *mockConsentRepo) Create(_ context.Context, userID, merchantID string, scopesGranted []string) (*domain.Consent, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if r.CreateConsentError != nil {
		return nil, r.CreateConsentError
	}
	c := &domain.Consent{
		ID:             fmt.Sprintf("con_%d", len(r.store.consents)+1),
		UserID:         userID,
		MerchantID:     merchantID,
		ScopesGranted:  scopesGranted,
		GrantedAt:      time.Now(),
	}
	r.store.consents[c.ID] = c
	return c, nil
}

func (r *mockConsentRepo) Revoke(_ context.Context, userID, merchantID string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	for _, c := range r.store.consents {
		if c.UserID == userID && c.MerchantID == merchantID && c.RevokedAt == nil {
			now := time.Now()
			c.RevokedAt = &now
			return nil
		}
	}
	return fmt.Errorf("no active consent found")
}

func (r *mockConsentRepo) Delete(_ context.Context, id string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, ok := r.store.consents[id]; !ok {
		return fmt.Errorf("consent not found")
	}
	delete(r.store.consents, id)
	return nil
}

func (r *mockConsentRepo) DeleteByUser(_ context.Context, userID string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	for id, c := range r.store.consents {
		if c.UserID == userID {
			delete(r.store.consents, id)
		}
	}
	return nil
}

type mockAuditLogRepo struct {
	store            *mockStore
	CreateAuditError error
}

func (r *mockAuditLogRepo) Get(_ context.Context, id string) (*domain.AuditLog, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	a, ok := r.store.audits[id]
	if !ok {
		return nil, fmt.Errorf("audit log not found")
	}
	return a, nil
}

func (r *mockAuditLogRepo) ListByActor(_ context.Context, actor string) ([]*domain.AuditLog, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.AuditLog, 0)
	for _, a := range r.store.audits {
		if a.Actor == actor {
			res = append(res, a)
		}
	}
	return res, nil
}

func (r *mockAuditLogRepo) ListByUser(_ context.Context, userID string) ([]*domain.AuditLog, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.AuditLog, 0)
	for _, a := range r.store.audits {
		if a.UserID != nil && *a.UserID == userID {
			res = append(res, a)
		}
	}
	return res, nil
}

func (r *mockAuditLogRepo) ListByMerchant(_ context.Context, merchantID string) ([]*domain.AuditLog, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.AuditLog, 0)
	for _, a := range r.store.audits {
		if a.MerchantID != nil && *a.MerchantID == merchantID {
			res = append(res, a)
		}
	}
	return res, nil
}

func (r *mockAuditLogRepo) ListByAction(_ context.Context, action string) ([]*domain.AuditLog, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.AuditLog, 0)
	for _, a := range r.store.audits {
		if a.Action == action {
			res = append(res, a)
		}
	}
	return res, nil
}

func (r *mockAuditLogRepo) ListByTimeRange(_ context.Context, from, to time.Time) ([]*domain.AuditLog, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.AuditLog, 0)
	for _, a := range r.store.audits {
		if (a.OccurredAt.Equal(from) || a.OccurredAt.After(from)) &&
			(a.OccurredAt.Equal(to) || a.OccurredAt.Before(to)) {
			res = append(res, a)
		}
	}
	return res, nil
}

func (r *mockAuditLogRepo) Create(_ context.Context, actor, action, target string, merchantID, userID *string, metadata map[string]interface{}) (*domain.AuditLog, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if r.CreateAuditError != nil {
		return nil, r.CreateAuditError
	}
	a := &domain.AuditLog{
		ID:         fmt.Sprintf("aud_%d", len(r.store.audits)+1),
		Actor:      actor,
		Action:     action,
		Target:     target,
		MerchantID: merchantID,
		UserID:     userID,
		Metadata:   metadata,
		OccurredAt: time.Now(),
	}
	r.store.audits[a.ID] = a
	return a, nil
}

func (r *mockAuditLogRepo) DeleteByUser(_ context.Context, userID string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	for id, a := range r.store.audits {
		if a.UserID != nil && *a.UserID == userID {
			delete(r.store.audits, id)
		}
	}
	return nil
}

type mockAdminUserRepo struct{ store *mockStore }

func (r *mockAdminUserRepo) Get(_ context.Context, id string) (*domain.AdminUser, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	a, ok := r.store.admins[id]
	if !ok {
		return nil, fmt.Errorf("admin user not found")
	}
	return a, nil
}

func (r *mockAdminUserRepo) GetByEmail(_ context.Context, email string) (*domain.AdminUser, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	for _, a := range r.store.admins {
		if a.Email == email {
			return a, nil
		}
	}
	return nil, fmt.Errorf("admin user not found")
}

func (r *mockAdminUserRepo) List(_ context.Context) ([]*domain.AdminUser, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.AdminUser, 0, len(r.store.admins))
	for _, a := range r.store.admins {
		res = append(res, a)
	}
	return res, nil
}

func (r *mockAdminUserRepo) Create(_ context.Context, email, passwordHash string) (*domain.AdminUser, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	a := &domain.AdminUser{
		ID:           fmt.Sprintf("adm_%d", len(r.store.admins)+1),
		Email:        email,
		PasswordHash: passwordHash,
		CreatedAt:    time.Now(),
	}
	r.store.admins[a.ID] = a
	return a, nil
}

func (r *mockAdminUserRepo) Delete(_ context.Context, id string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, ok := r.store.admins[id]; !ok {
		return fmt.Errorf("admin user not found")
	}
	delete(r.store.admins, id)
	delete(r.store.adminRoles, id)
	return nil
}

type mockRoleRepo struct{ store *mockStore }

func (r *mockRoleRepo) Get(_ context.Context, id string) (*domain.Role, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	role, ok := r.store.roles[id]
	if !ok {
		return nil, fmt.Errorf("role not found")
	}
	return role, nil
}

func (r *mockRoleRepo) GetByName(_ context.Context, name string) (*domain.Role, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	for _, role := range r.store.roles {
		if role.Name == name {
			return role, nil
		}
	}
	return nil, fmt.Errorf("role not found")
}

func (r *mockRoleRepo) List(_ context.Context) ([]*domain.Role, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.Role, 0, len(r.store.roles))
	for _, role := range r.store.roles {
		res = append(res, role)
	}
	return res, nil
}

func (r *mockRoleRepo) Create(_ context.Context, name, description string) (*domain.Role, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	role := &domain.Role{
		ID:          fmt.Sprintf("role_%d", len(r.store.roles)+1),
		Name:        name,
		Description: description,
		CreatedAt:   time.Now(),
	}
	r.store.roles[role.ID] = role
	return role, nil
}

func (r *mockRoleRepo) Delete(_ context.Context, id string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, ok := r.store.roles[id]; !ok {
		return fmt.Errorf("role not found")
	}
	delete(r.store.roles, id)
	return nil
}

func (r *mockRoleRepo) AssignToAdmin(_ context.Context, adminUserID, roleID string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, ok := r.store.admins[adminUserID]; !ok {
		return fmt.Errorf("admin user not found")
	}
	if _, ok := r.store.roles[roleID]; !ok {
		return fmt.Errorf("role not found")
	}
	if r.store.adminRoles[adminUserID] == nil {
		r.store.adminRoles[adminUserID] = make(map[string]bool)
	}
	r.store.adminRoles[adminUserID][roleID] = true
	return nil
}

func (r *mockRoleRepo) RemoveFromAdmin(_ context.Context, adminUserID, roleID string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if r.store.adminRoles[adminUserID] != nil {
		delete(r.store.adminRoles[adminUserID], roleID)
	}
	return nil
}

func (r *mockRoleRepo) ListByAdmin(_ context.Context, adminUserID string) ([]*domain.Role, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.Role, 0)
	if r.store.adminRoles[adminUserID] != nil {
		for rid := range r.store.adminRoles[adminUserID] {
			if role, ok := r.store.roles[rid]; ok {
				res = append(res, role)
			}
		}
	}
	return res, nil
}

func (r *mockRoleRepo) ListAdminsByRole(_ context.Context, roleID string) ([]*domain.AdminUser, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.AdminUser, 0)
	for adminID, roles := range r.store.adminRoles {
		if roles[roleID] {
			if admin, ok := r.store.admins[adminID]; ok {
				res = append(res, admin)
			}
		}
	}
	return res, nil
}

type mockNotifRepo struct{ store *mockStore }

func (r *mockNotifRepo) Get(_ context.Context, id string) (*domain.Notification, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	n, ok := r.store.notifs[id]
	if !ok {
		return nil, fmt.Errorf("notification not found")
	}
	return n, nil
}

func (r *mockNotifRepo) ListByUser(_ context.Context, userID string) ([]*domain.Notification, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.Notification, 0)
	for _, n := range r.store.notifs {
		if n.UserID == userID {
			res = append(res, n)
		}
	}
	return res, nil
}

func (r *mockNotifRepo) ListUnreadByUser(_ context.Context, userID string) ([]*domain.Notification, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.Notification, 0)
	for _, n := range r.store.notifs {
		if n.UserID == userID && n.ReadAt == nil {
			res = append(res, n)
		}
	}
	return res, nil
}

func (r *mockNotifRepo) ListByType(_ context.Context, notifType string) ([]*domain.Notification, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.Notification, 0)
	for _, n := range r.store.notifs {
		if n.Type == notifType {
			res = append(res, n)
		}
	}
	return res, nil
}

func (r *mockNotifRepo) Create(_ context.Context, userID, notifType, channel string, payload map[string]interface{}) (*domain.Notification, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	n := &domain.Notification{
		ID:      fmt.Sprintf("notif_%d", len(r.store.notifs)+1),
		UserID:  userID,
		Type:    notifType,
		Payload: payload,
		Channel: channel,
		SentAt:  time.Now(),
	}
	r.store.notifs[n.ID] = n
	return n, nil
}

func (r *mockNotifRepo) MarkRead(_ context.Context, id string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	n, ok := r.store.notifs[id]
	if !ok {
		return fmt.Errorf("notification not found")
	}
	now := time.Now()
	n.ReadAt = &now
	return nil
}

func (r *mockNotifRepo) Delete(_ context.Context, id string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, ok := r.store.notifs[id]; !ok {
		return fmt.Errorf("notification not found")
	}
	delete(r.store.notifs, id)
	return nil
}

func (r *mockNotifRepo) DeleteByUser(_ context.Context, userID string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	for id, n := range r.store.notifs {
		if n.UserID == userID {
			delete(r.store.notifs, id)
		}
	}
	return nil
}

func (r *mockNotifRepo) DeleteOld(_ context.Context) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	cutoff := time.Now().AddDate(0, 0, -90)
	for id, n := range r.store.notifs {
		if n.SentAt.Before(cutoff) {
			delete(r.store.notifs, id)
		}
	}
	return nil
}

type mockDevAppRepo struct{ store *mockStore }

func (r *mockDevAppRepo) Get(_ context.Context, id string) (*domain.DeveloperApp, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	a, ok := r.store.devApps[id]
	if !ok {
		return nil, fmt.Errorf("developer app not found")
	}
	return a, nil
}

func (r *mockDevAppRepo) GetByClientID(_ context.Context, clientID string) (*domain.DeveloperApp, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	for _, a := range r.store.devApps {
		if a.ClientID == clientID {
			return a, nil
		}
	}
	return nil, fmt.Errorf("developer app not found")
}

func (r *mockDevAppRepo) List(_ context.Context) ([]*domain.DeveloperApp, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	res := make([]*domain.DeveloperApp, 0, len(r.store.devApps))
	for _, a := range r.store.devApps {
		res = append(res, a)
	}
	return res, nil
}

func (r *mockDevAppRepo) Create(_ context.Context, name, clientID, clientSecretHash string, redirectURIs []string) (*domain.DeveloperApp, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	for _, a := range r.store.devApps {
		if a.ClientID == clientID {
			return nil, fmt.Errorf("duplicate client_id")
		}
	}
	a := &domain.DeveloperApp{
		ID:               fmt.Sprintf("dev_%d", len(r.store.devApps)+1),
		Name:             name,
		ClientID:         clientID,
		ClientSecretHash: clientSecretHash,
		RedirectURIs:     redirectURIs,
		Status:           "active",
		CreatedAt:        time.Now(),
		UpdatedAt:        time.Now(),
	}
	r.store.devApps[a.ID] = a
	return a, nil
}

func (r *mockDevAppRepo) Update(_ context.Context, id, name string, redirectURIs []string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	a, ok := r.store.devApps[id]
	if !ok {
		return fmt.Errorf("developer app not found")
	}
	a.Name = name
	a.RedirectURIs = redirectURIs
	a.UpdatedAt = time.Now()
	return nil
}

func (r *mockDevAppRepo) SetSandboxProfile(_ context.Context, id, profile string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	a, ok := r.store.devApps[id]
	if !ok {
		return fmt.Errorf("developer app not found")
	}
	a.SandboxProfile = profile
	a.UpdatedAt = time.Now()
	return nil
}

func (r *mockDevAppRepo) UpdateStatus(_ context.Context, id, status string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	a, ok := r.store.devApps[id]
	if !ok {
		return fmt.Errorf("developer app not found")
	}
	a.Status = status
	a.UpdatedAt = time.Now()
	return nil
}

func (r *mockDevAppRepo) Delete(_ context.Context, id string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	if _, ok := r.store.devApps[id]; !ok {
		return fmt.Errorf("developer app not found")
	}
	delete(r.store.devApps, id)
	return nil
}

type mockJobRepo struct {
	store *mockStore
}

func (r *mockJobRepo) Get(_ context.Context, id string) (*domain.NotificationJob, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	j, ok := r.store.jobs[id]
	if !ok {
		return nil, fmt.Errorf("job not found")
	}
	return j, nil
}

func (r *mockJobRepo) Create(_ context.Context, userID, merchantID string, provider domain.ProviderType, payload map[string]interface{}) (*domain.NotificationJob, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	j := &domain.NotificationJob{
		ID:          fmt.Sprintf("job_%d", len(r.store.jobs)+1),
		UserID:      userID,
		MerchantID:  merchantID,
		Provider:    provider,
		Payload:     payload,
		Status:      domain.JobStatusQueued,
		MaxRetries:  3,
		ScheduledAt: time.Now(),
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}
	r.store.jobs[j.ID] = j
	return j, nil
}

func (r *mockJobRepo) ClaimPending(_ context.Context, batchSize int) ([]*domain.NotificationJob, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	var pending []*domain.NotificationJob
	for _, j := range r.store.jobs {
		if j.Status == domain.JobStatusQueued && !j.ScheduledAt.After(time.Now()) {
			j.Status = domain.JobStatusProcessing
			j.UpdatedAt = time.Now()
			pending = append(pending, j)
		}
		if len(pending) >= batchSize {
			break
		}
	}
	return pending, nil
}

func (r *mockJobRepo) Complete(_ context.Context, id string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	j, ok := r.store.jobs[id]
	if !ok {
		return fmt.Errorf("job not found")
	}
	j.Status = domain.JobStatusSent
	j.UpdatedAt = time.Now()
	return nil
}

func (r *mockJobRepo) Fail(_ context.Context, id string, lastError string) error {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	j, ok := r.store.jobs[id]
	if !ok {
		return fmt.Errorf("job not found")
	}
	j.RetryCount++
	j.LastError = lastError
	if j.RetryCount >= j.MaxRetries {
		j.Status = domain.JobStatusFailed
	} else {
		j.Status = domain.JobStatusQueued
		j.ScheduledAt = time.Now().Add(time.Duration(j.RetryCount) * time.Minute)
	}
	j.UpdatedAt = time.Now()
	return nil
}

func (r *mockJobRepo) RecordAttempt(_ context.Context, jobID string, provider domain.ProviderType, status domain.JobStatus, errMsg string) (*domain.DeliveryAttempt, error) {
	r.store.mu.Lock()
	defer r.store.mu.Unlock()
	a := &domain.DeliveryAttempt{
		ID:           fmt.Sprintf("att_%d", len(r.store.attempts)+1),
		JobID:        jobID,
		Provider:     provider,
		Status:       status,
		ErrorMessage: errMsg,
		AttemptedAt:  time.Now(),
	}
	r.store.attempts[a.ID] = a
	return a, nil
}

func (r *mockJobRepo) ListByUser(_ context.Context, userID string) ([]*domain.NotificationJob, error) {
	r.store.mu.RLock()
	defer r.store.mu.RUnlock()
	var res []*domain.NotificationJob
	for _, j := range r.store.jobs {
		if j.UserID == userID {
			res = append(res, j)
		}
	}
	return res, nil
}

func NewMockRepositories() *Repositories {
	s := newMockStore()
	return &Repositories{
		Users:              &mockUserRepo{store: s},
		AgeAssertions:      &mockAgeAssertionRepo{store: s},
		Merchants:          &mockMerchantRepo{store: s},
		AuthorizationCodes: &mockAuthzCodeRepo{store: s},
		Tokens:             &mockTokenRepo{store: s},
		Consents:           &mockConsentRepo{store: s},
		AuditLogs:          &mockAuditLogRepo{store: s},
		AdminUsers:         &mockAdminUserRepo{store: s},
		Roles:              &mockRoleRepo{store: s},
		Notifications:      &mockNotifRepo{store: s},
		DeveloperApps:      &mockDevAppRepo{store: s},
		Jobs:               &mockJobRepo{store: s},
	}
}

// MockCreateUserError sets an error on the mock user repository's Create method.
func MockCreateUserError(repos *Repositories, err error) {
	if r, ok := repos.Users.(*mockUserRepo); ok {
		r.CreateUserError = err
	}
}

// MockCreateAgeAssertionError sets an error on the mock age assertion repository's Create method.
func MockCreateAgeAssertionError(repos *Repositories, err error) {
	if r, ok := repos.AgeAssertions.(*mockAgeAssertionRepo); ok {
		r.CreateAgeAssertionError = err
	}
}

// MockCreateConsentError sets an error on the mock consent repository's Create method.
func MockCreateConsentError(repos *Repositories, err error) {
	if r, ok := repos.Consents.(*mockConsentRepo); ok {
		r.CreateConsentError = err
	}
}

// MockCreateAuditError sets an error on the mock audit log repository's Create method.
func MockCreateAuditError(repos *Repositories, err error) {
	if r, ok := repos.AuditLogs.(*mockAuditLogRepo); ok {
		r.CreateAuditError = err
	}
}
