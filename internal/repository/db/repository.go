package db

import (
	"context"
	"time"

	"github.com/coleYab/troth/internal/domain"
	"github.com/jackc/pgx/v5/pgtype"
)

type UserRepo struct {
	q Querier
}

func NewUserRepo(q Querier) *UserRepo {
	return &UserRepo{q: q}
}

func (r *UserRepo) Get(ctx context.Context, id string) (*domain.User, error) {
	u, err := r.q.GetUser(ctx, stringToUUID(id))
	if err != nil {
		return nil, err
	}
	return UserRowToDomain(u), nil
}

func (r *UserRepo) GetByPairwiseSubjectID(ctx context.Context, pairwiseID string) (*domain.User, error) {
	u, err := r.q.GetUserByPairwiseSubjectID(ctx, pairwiseID)
	if err != nil {
		return nil, err
	}
	return UserRowToDomain(u), nil
}

func (r *UserRepo) List(ctx context.Context) ([]*domain.User, error) {
	users, err := r.q.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.User, len(users))
	for i := range users {
		res[i] = UserRowToDomain(users[i])
	}
	return res, nil
}

func (r *UserRepo) Create(ctx context.Context, pairwiseSubjectID, esignetSubjectRef string, authMethods []string) (*domain.User, error) {
	u, err := r.q.CreateUser(ctx, CreateUserParams{
		PairwiseSubjectID: pairwiseSubjectID,
		EsignetSubjectRef: esignetSubjectRef,
		AuthMethods:       authMethods,
	})
	if err != nil {
		return nil, err
	}
	return UserRowToDomain(u), nil
}

func (r *UserRepo) UpdateAuthMethods(ctx context.Context, id string, authMethods []string) error {
	return r.q.UpdateUserAuthMethods(ctx, UpdateUserAuthMethodsParams{
		ID:          stringToUUID(id),
		AuthMethods: authMethods,
	})
}

func (r *UserRepo) Delete(ctx context.Context, id string) error {
	return r.q.DeleteUser(ctx, stringToUUID(id))
}

func (r *UserRepo) Anonymize(_ context.Context, _ string) error {
	return nil
}

type AgeAssertionRepo struct {
	q Querier
}

func NewAgeAssertionRepo(q Querier) *AgeAssertionRepo {
	return &AgeAssertionRepo{q: q}
}

func (r *AgeAssertionRepo) Get(ctx context.Context, id string) (*domain.AgeAssertion, error) {
	a, err := r.q.GetAgeAssertion(ctx, stringToUUID(id))
	if err != nil {
		return nil, err
	}
	return AgeAssertionRowToDomain(a), nil
}

func (r *AgeAssertionRepo) GetActiveByUser(ctx context.Context, userID string) (*domain.AgeAssertion, error) {
	a, err := r.q.GetActiveAgeAssertionByUser(ctx, stringToUUID(userID))
	if err != nil {
		return nil, err
	}
	return AgeAssertionRowToDomain(a), nil
}

func (r *AgeAssertionRepo) ListByUser(ctx context.Context, userID string) ([]*domain.AgeAssertion, error) {
	rows, err := r.q.ListAgeAssertionsByUser(ctx, stringToUUID(userID))
	if err != nil {
		return nil, err
	}
	res := make([]*domain.AgeAssertion, len(rows))
	for i := range rows {
		res[i] = AgeAssertionRowToDomain(rows[i])
	}
	return res, nil
}

func (r *AgeAssertionRepo) Create(ctx context.Context, userID string, is18Plus bool, sourceClaimRef string, expiresAt time.Time) (*domain.AgeAssertion, error) {
	a, err := r.q.CreateAgeAssertion(ctx, CreateAgeAssertionParams{
		UserID:         stringToUUID(userID),
		Is18Plus:       is18Plus,
		SourceClaimRef: sourceClaimRef,
		ExpiresAt:      expiresAt,
	})
	if err != nil {
		return nil, err
	}
	return AgeAssertionRowToDomain(a), nil
}

func (r *AgeAssertionRepo) DeleteExpired(ctx context.Context) error {
	return r.q.DeleteExpiredAgeAssertions(ctx)
}

func (r *AgeAssertionRepo) DeleteByUser(_ context.Context, _ string) error {
	return nil
}

type MerchantRepo struct {
	q Querier
}

func NewMerchantRepo(q Querier) *MerchantRepo {
	return &MerchantRepo{q: q}
}

func (r *MerchantRepo) Get(ctx context.Context, clientID string) (*domain.Merchant, error) {
	m, err := r.q.GetMerchant(ctx, clientID)
	if err != nil {
		return nil, err
	}
	return MerchantRowToDomain(m), nil
}

func (r *MerchantRepo) ListByStatus(ctx context.Context, status string) ([]*domain.Merchant, error) {
	rows, err := r.q.ListMerchantsByStatus(ctx, status)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Merchant, len(rows))
	for i := range rows {
		res[i] = MerchantRowToDomain(rows[i])
	}
	return res, nil
}

func (r *MerchantRepo) ListByUser(ctx context.Context, userID string) ([]*domain.Merchant, error) {
	rows, err := r.q.ListMerchantsByUser(ctx, stringToUUID(userID))
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Merchant, len(rows))
	for i := range rows {
		res[i] = MerchantRowToDomain(rows[i])
	}
	return res, nil
}

func (r *MerchantRepo) Create(ctx context.Context, clientID, clientSecretHash, name string, redirectURIs []string, rateLimitTier string) (*domain.Merchant, error) {
	m, err := r.q.CreateMerchant(ctx, CreateMerchantParams{
		ClientID:        clientID,
		ClientSecretHash: clientSecretHash,
		Name:            name,
		RedirectURIs:    redirectURIs,
		RateLimitTier:   rateLimitTier,
	})
	if err != nil {
		return nil, err
	}
	return MerchantRowToDomain(m), nil
}

func (r *MerchantRepo) UpdateStatus(ctx context.Context, clientID, status string) error {
	return r.q.UpdateMerchantStatus(ctx, UpdateMerchantStatusParams{
		ClientID: clientID,
		Status:   status,
	})
}

func (r *MerchantRepo) Update(ctx context.Context, clientID, name string, redirectURIs []string, rateLimitTier string) error {
	return r.q.UpdateMerchant(ctx, UpdateMerchantParams{
		ClientID:      clientID,
		Name:          name,
		RedirectURIs:  redirectURIs,
		RateLimitTier: rateLimitTier,
	})
}

func (r *MerchantRepo) Delete(ctx context.Context, clientID string) error {
	return r.q.DeleteMerchant(ctx, clientID)
}

type AuthorizationCodeRepo struct {
	q Querier
}

func NewAuthorizationCodeRepo(q Querier) *AuthorizationCodeRepo {
	return &AuthorizationCodeRepo{q: q}
}

func (r *AuthorizationCodeRepo) Get(ctx context.Context, code string) (*domain.AuthorizationCode, error) {
	a, err := r.q.GetAuthorizationCode(ctx, code)
	if err != nil {
		return nil, err
	}
	return AuthorizationCodeRowToDomain(a), nil
}

func (r *AuthorizationCodeRepo) Create(ctx context.Context, code, clientID, userID, scope, codeChallenge string, codeChallengeMethod domain.CodeChallengeMethod, redirectURI, codeFamily string, expiresAt time.Time) (*domain.AuthorizationCode, error) {
	a, err := r.q.CreateAuthorizationCode(ctx, CreateAuthorizationCodeParams{
		Code:                code,
		ClientID:            clientID,
		UserID:              stringToUUID(userID),
		Scope:               scope,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: string(codeChallengeMethod),
		RedirectURI:         redirectURI,
		CodeFamily:          codeFamily,
		ExpiresAt:           expiresAt,
	})
	if err != nil {
		return nil, err
	}
	return AuthorizationCodeRowToDomain(a), nil
}

func (r *AuthorizationCodeRepo) MarkUsed(ctx context.Context, code string, redeemedAt time.Time) error {
	return r.q.MarkAuthorizationCodeUsed(ctx, code)
}

func (r *AuthorizationCodeRepo) RevokeFamily(ctx context.Context, codeFamily string) error {
	return nil
}

func (r *AuthorizationCodeRepo) ListByClient(ctx context.Context, clientID string) ([]*domain.AuthorizationCode, error) {
	rows, err := r.q.ListAuthorizationCodesByClient(ctx, clientID)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.AuthorizationCode, len(rows))
	for i := range rows {
		res[i] = AuthorizationCodeRowToDomain(rows[i])
	}
	return res, nil
}

func (r *AuthorizationCodeRepo) ListByUser(ctx context.Context, userID string) ([]*domain.AuthorizationCode, error) {
	rows, err := r.q.ListAuthorizationCodesByUser(ctx, stringToUUID(userID))
	if err != nil {
		return nil, err
	}
	res := make([]*domain.AuthorizationCode, len(rows))
	for i := range rows {
		res[i] = AuthorizationCodeRowToDomain(rows[i])
	}
	return res, nil
}

func (r *AuthorizationCodeRepo) DeleteExpired(ctx context.Context) error {
	return r.q.DeleteExpiredAuthorizationCodes(ctx)
}

func (r *AuthorizationCodeRepo) Delete(ctx context.Context, code string) error {
	return r.q.DeleteAuthorizationCode(ctx, code)
}

func (r *AuthorizationCodeRepo) DeleteByUser(_ context.Context, _ string) error {
	return nil
}

type TokenRepo struct {
	q Querier
}

func NewTokenRepo(q Querier) *TokenRepo {
	return &TokenRepo{q: q}
}

func (r *TokenRepo) Get(ctx context.Context, tokenID string) (*domain.Token, error) {
	t, err := r.q.GetToken(ctx, stringToUUID(tokenID))
	if err != nil {
		return nil, err
	}
	return TokenRowToDomain(t), nil
}

func (r *TokenRepo) GetByJTI(ctx context.Context, jti string) (*domain.Token, error) {
	t, err := r.q.GetTokenByJTI(ctx, jti)
	if err != nil {
		return nil, err
	}
	return TokenRowToDomain(t), nil
}

func (r *TokenRepo) ListByMerchant(ctx context.Context, merchantID string) ([]*domain.Token, error) {
	rows, err := r.q.ListTokensByMerchant(ctx, merchantID)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Token, len(rows))
	for i := range rows {
		res[i] = TokenRowToDomain(rows[i])
	}
	return res, nil
}

func (r *TokenRepo) ListByUser(ctx context.Context, userPairwiseID string) ([]*domain.Token, error) {
	rows, err := r.q.ListTokensByUser(ctx, userPairwiseID)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Token, len(rows))
	for i := range rows {
		res[i] = TokenRowToDomain(rows[i])
	}
	return res, nil
}

func (r *TokenRepo) ListActiveByUser(ctx context.Context, userPairwiseID string) ([]*domain.Token, error) {
	rows, err := r.q.ListActiveTokensByUser(ctx, userPairwiseID)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Token, len(rows))
	for i := range rows {
		res[i] = TokenRowToDomain(rows[i])
	}
	return res, nil
}

func (r *TokenRepo) Create(ctx context.Context, jti, merchantID, userPairwiseID string, expiresAt time.Time) (*domain.Token, error) {
	t, err := r.q.CreateToken(ctx, CreateTokenParams{
		JTI:            jti,
		MerchantID:     merchantID,
		UserPairwiseID: userPairwiseID,
		ExpiresAt:      expiresAt,
	})
	if err != nil {
		return nil, err
	}
	return TokenRowToDomain(t), nil
}

func (r *TokenRepo) Revoke(ctx context.Context, jti string) error {
	return r.q.RevokeToken(ctx, jti)
}

func (r *TokenRepo) RevokeAllUserTokensForMerchant(ctx context.Context, userPairwiseID, merchantID string) error {
	return r.q.RevokeAllUserTokensForMerchant(ctx, RevokeAllUserTokensForMerchantParams{
		UserPairwiseID: userPairwiseID,
		MerchantID:     merchantID,
	})
}

func (r *TokenRepo) DeleteExpired(ctx context.Context) error {
	return r.q.DeleteExpiredTokens(ctx)
}

func (r *TokenRepo) Delete(_ context.Context, _ string) error {
	return nil
}

type ConsentRepo struct {
	q Querier
}

func NewConsentRepo(q Querier) *ConsentRepo {
	return &ConsentRepo{q: q}
}

func (r *ConsentRepo) Get(ctx context.Context, id string) (*domain.Consent, error) {
	c, err := r.q.GetConsent(ctx, stringToUUID(id))
	if err != nil {
		return nil, err
	}
	return ConsentRowToDomain(c), nil
}

func (r *ConsentRepo) GetActive(ctx context.Context, userID, merchantID string) (*domain.Consent, error) {
	c, err := r.q.GetActiveConsent(ctx, GetActiveConsentParams{
		UserID:     stringToUUID(userID),
		MerchantID: merchantID,
	})
	if err != nil {
		return nil, err
	}
	return ConsentRowToDomain(c), nil
}

func (r *ConsentRepo) ListByUser(ctx context.Context, userID string) ([]*domain.Consent, error) {
	rows, err := r.q.ListConsentsByUser(ctx, stringToUUID(userID))
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Consent, len(rows))
	for i := range rows {
		res[i] = ConsentRowToDomain(rows[i])
	}
	return res, nil
}

func (r *ConsentRepo) ListActiveByUser(ctx context.Context, userID string) ([]*domain.Consent, error) {
	rows, err := r.q.ListActiveConsentsByUser(ctx, stringToUUID(userID))
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Consent, len(rows))
	for i := range rows {
		res[i] = ConsentRowToDomain(rows[i])
	}
	return res, nil
}

func (r *ConsentRepo) ListByMerchant(ctx context.Context, merchantID string) ([]*domain.Consent, error) {
	rows, err := r.q.ListConsentsByMerchant(ctx, merchantID)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Consent, len(rows))
	for i := range rows {
		res[i] = ConsentRowToDomain(rows[i])
	}
	return res, nil
}

func (r *ConsentRepo) Create(ctx context.Context, userID, merchantID string, scopesGranted []string) (*domain.Consent, error) {
	c, err := r.q.CreateConsent(ctx, CreateConsentParams{
		UserID:        stringToUUID(userID),
		MerchantID:    merchantID,
		ScopesGranted: scopesGranted,
	})
	if err != nil {
		return nil, err
	}
	return ConsentRowToDomain(c), nil
}

func (r *ConsentRepo) Revoke(ctx context.Context, userID, merchantID string) error {
	return r.q.RevokeConsent(ctx, RevokeConsentParams{
		UserID:     stringToUUID(userID),
		MerchantID: merchantID,
	})
}

func (r *ConsentRepo) Delete(ctx context.Context, id string) error {
	return r.q.DeleteConsent(ctx, stringToUUID(id))
}

func (r *ConsentRepo) DeleteByUser(_ context.Context, _ string) error {
	return nil
}

type AuditLogRepo struct {
	q Querier
}

func NewAuditLogRepo(q Querier) *AuditLogRepo {
	return &AuditLogRepo{q: q}
}

func (r *AuditLogRepo) Get(ctx context.Context, id string) (*domain.AuditLog, error) {
	a, err := r.q.GetAuditLog(ctx, stringToUUID(id))
	if err != nil {
		return nil, err
	}
	return AuditLogRowToDomain(a), nil
}

func (r *AuditLogRepo) ListByActor(ctx context.Context, actor string) ([]*domain.AuditLog, error) {
	rows, err := r.q.ListAuditLogsByActor(ctx, actor)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.AuditLog, len(rows))
	for i := range rows {
		res[i] = AuditLogRowToDomain(rows[i])
	}
	return res, nil
}

func (r *AuditLogRepo) ListByUser(ctx context.Context, userID string) ([]*domain.AuditLog, error) {
	rows, err := r.q.ListAuditLogsByUser(ctx, stringToUUID(userID))
	if err != nil {
		return nil, err
	}
	res := make([]*domain.AuditLog, len(rows))
	for i := range rows {
		res[i] = AuditLogRowToDomain(rows[i])
	}
	return res, nil
}

func (r *AuditLogRepo) ListByMerchant(ctx context.Context, merchantID string) ([]*domain.AuditLog, error) {
	rows, err := r.q.ListAuditLogsByMerchant(ctx, merchantID)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.AuditLog, len(rows))
	for i := range rows {
		res[i] = AuditLogRowToDomain(rows[i])
	}
	return res, nil
}

func (r *AuditLogRepo) ListByAction(ctx context.Context, action string) ([]*domain.AuditLog, error) {
	rows, err := r.q.ListAuditLogsByAction(ctx, action)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.AuditLog, len(rows))
	for i := range rows {
		res[i] = AuditLogRowToDomain(rows[i])
	}
	return res, nil
}

func (r *AuditLogRepo) ListByTimeRange(ctx context.Context, from, to time.Time) ([]*domain.AuditLog, error) {
	rows, err := r.q.ListAuditLogsByTimeRange(ctx, ListAuditLogsByTimeRangeParams{From: from, To: to})
	if err != nil {
		return nil, err
	}
	res := make([]*domain.AuditLog, len(rows))
	for i := range rows {
		res[i] = AuditLogRowToDomain(rows[i])
	}
	return res, nil
}

func (r *AuditLogRepo) Create(ctx context.Context, actor, action, target string, merchantID, userID *string, metadata map[string]interface{}) (*domain.AuditLog, error) {
	var userUUID *pgtype.UUID
	if userID != nil {
		u := stringToUUID(*userID)
		userUUID = &u
	}

	var raw []byte
	if metadata != nil {
		var err error
		raw, err = marshalMetadata(metadata)
		if err != nil {
			return nil, err
		}
	}

	a, err := r.q.CreateAuditLog(ctx, CreateAuditLogParams{
		Actor:      actor,
		Action:     action,
		Target:     target,
		MerchantID: merchantID,
		UserID:     userUUID,
		Metadata:   raw,
	})
	if err != nil {
		return nil, err
	}
	return AuditLogRowToDomain(a), nil
}

func (r *AuditLogRepo) DeleteByUser(_ context.Context, _ string) error {
	return nil
}

type AdminUserRepo struct {
	q Querier
}

func NewAdminUserRepo(q Querier) *AdminUserRepo {
	return &AdminUserRepo{q: q}
}

func (r *AdminUserRepo) Get(ctx context.Context, id string) (*domain.AdminUser, error) {
	a, err := r.q.GetAdminUser(ctx, stringToUUID(id))
	if err != nil {
		return nil, err
	}
	return AdminUserRowToDomain(a), nil
}

func (r *AdminUserRepo) GetByEmail(ctx context.Context, email string) (*domain.AdminUser, error) {
	a, err := r.q.GetAdminUserByEmail(ctx, email)
	if err != nil {
		return nil, err
	}
	return AdminUserRowToDomain(a), nil
}

func (r *AdminUserRepo) List(ctx context.Context) ([]*domain.AdminUser, error) {
	rows, err := r.q.ListAdminUsers(ctx)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.AdminUser, len(rows))
	for i := range rows {
		res[i] = AdminUserRowToDomain(rows[i])
	}
	return res, nil
}

func (r *AdminUserRepo) Create(ctx context.Context, email, passwordHash string) (*domain.AdminUser, error) {
	a, err := r.q.CreateAdminUser(ctx, CreateAdminUserParams{
		Email:        email,
		PasswordHash: passwordHash,
	})
	if err != nil {
		return nil, err
	}
	return AdminUserRowToDomain(a), nil
}

func (r *AdminUserRepo) Delete(ctx context.Context, id string) error {
	return r.q.DeleteAdminUser(ctx, stringToUUID(id))
}

type RoleRepo struct {
	q Querier
}

func NewRoleRepo(q Querier) *RoleRepo {
	return &RoleRepo{q: q}
}

func (r *RoleRepo) Get(ctx context.Context, id string) (*domain.Role, error) {
	role, err := r.q.GetRole(ctx, stringToUUID(id))
	if err != nil {
		return nil, err
	}
	return RoleRowToDomain(role), nil
}

func (r *RoleRepo) GetByName(ctx context.Context, name string) (*domain.Role, error) {
	role, err := r.q.GetRoleByName(ctx, name)
	if err != nil {
		return nil, err
	}
	return RoleRowToDomain(role), nil
}

func (r *RoleRepo) List(ctx context.Context) ([]*domain.Role, error) {
	rows, err := r.q.ListRoles(ctx)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Role, len(rows))
	for i := range rows {
		res[i] = RoleRowToDomain(rows[i])
	}
	return res, nil
}

func (r *RoleRepo) Create(ctx context.Context, name, description string) (*domain.Role, error) {
	role, err := r.q.CreateRole(ctx, CreateRoleParams{
		Name:        name,
		Description: description,
	})
	if err != nil {
		return nil, err
	}
	return RoleRowToDomain(role), nil
}

func (r *RoleRepo) Delete(ctx context.Context, id string) error {
	return r.q.DeleteRole(ctx, stringToUUID(id))
}

func (r *RoleRepo) AssignToAdmin(ctx context.Context, adminUserID, roleID string) error {
	return r.q.AssignRoleToAdmin(ctx, AssignRoleToAdminParams{
		AdminUserID: stringToUUID(adminUserID),
		RoleID:      stringToUUID(roleID),
	})
}

func (r *RoleRepo) RemoveFromAdmin(ctx context.Context, adminUserID, roleID string) error {
	return r.q.RemoveRoleFromAdmin(ctx, RemoveRoleFromAdminParams{
		AdminUserID: stringToUUID(adminUserID),
		RoleID:      stringToUUID(roleID),
	})
}

func (r *RoleRepo) ListByAdmin(ctx context.Context, adminUserID string) ([]*domain.Role, error) {
	rows, err := r.q.ListRolesByAdmin(ctx, stringToUUID(adminUserID))
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Role, len(rows))
	for i := range rows {
		res[i] = RoleRowToDomain(rows[i])
	}
	return res, nil
}

func (r *RoleRepo) ListAdminsByRole(ctx context.Context, roleID string) ([]*domain.AdminUser, error) {
	rows, err := r.q.ListAdminsByRole(ctx, stringToUUID(roleID))
	if err != nil {
		return nil, err
	}
	res := make([]*domain.AdminUser, len(rows))
	for i := range rows {
		res[i] = AdminUserRowToDomain(rows[i])
	}
	return res, nil
}

type NotificationRepo struct {
	q Querier
}

func NewNotificationRepo(q Querier) *NotificationRepo {
	return &NotificationRepo{q: q}
}

func (r *NotificationRepo) Get(ctx context.Context, id string) (*domain.Notification, error) {
	n, err := r.q.GetNotification(ctx, stringToUUID(id))
	if err != nil {
		return nil, err
	}
	return NotificationRowToDomain(n), nil
}

func (r *NotificationRepo) ListByUser(ctx context.Context, userID string) ([]*domain.Notification, error) {
	rows, err := r.q.ListNotificationsByUser(ctx, stringToUUID(userID))
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Notification, len(rows))
	for i := range rows {
		res[i] = NotificationRowToDomain(rows[i])
	}
	return res, nil
}

func (r *NotificationRepo) ListUnreadByUser(ctx context.Context, userID string) ([]*domain.Notification, error) {
	rows, err := r.q.ListUnreadNotificationsByUser(ctx, stringToUUID(userID))
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Notification, len(rows))
	for i := range rows {
		res[i] = NotificationRowToDomain(rows[i])
	}
	return res, nil
}

func (r *NotificationRepo) ListByType(ctx context.Context, notifType string) ([]*domain.Notification, error) {
	rows, err := r.q.ListNotificationsByType(ctx, notifType)
	if err != nil {
		return nil, err
	}
	res := make([]*domain.Notification, len(rows))
	for i := range rows {
		res[i] = NotificationRowToDomain(rows[i])
	}
	return res, nil
}

func (r *NotificationRepo) Create(ctx context.Context, userID, notifType, channel string, payload map[string]interface{}) (*domain.Notification, error) {
	var raw []byte
	if payload != nil {
		var err error
		raw, err = marshalMetadata(payload)
		if err != nil {
			return nil, err
		}
	}
	n, err := r.q.CreateNotification(ctx, CreateNotificationParams{
		UserID:  stringToUUID(userID),
		Type:    notifType,
		Payload: raw,
		Channel: channel,
	})
	if err != nil {
		return nil, err
	}
	return NotificationRowToDomain(n), nil
}

func (r *NotificationRepo) MarkRead(ctx context.Context, id string) error {
	return r.q.MarkNotificationRead(ctx, stringToUUID(id))
}

func (r *NotificationRepo) Delete(ctx context.Context, id string) error {
	return r.q.DeleteNotification(ctx, stringToUUID(id))
}

func (r *NotificationRepo) DeleteOld(ctx context.Context) error {
	return r.q.DeleteOldNotifications(ctx)
}

func (r *NotificationRepo) DeleteByUser(_ context.Context, _ string) error {
	return nil
}

type JobRepo struct {
	q Querier
}

func NewJobRepo(q Querier) *JobRepo {
	return &JobRepo{q: q}
}

func (r *JobRepo) Get(ctx context.Context, id string) (*domain.NotificationJob, error) {
	return nil, nil
}

func (r *JobRepo) Create(ctx context.Context, userID, merchantID string, provider domain.ProviderType, payload map[string]interface{}) (*domain.NotificationJob, error) {
	return nil, nil
}

func (r *JobRepo) ClaimPending(ctx context.Context, batchSize int) ([]*domain.NotificationJob, error) {
	return nil, nil
}

func (r *JobRepo) Complete(ctx context.Context, id string) error {
	return nil
}

func (r *JobRepo) Fail(ctx context.Context, id string, lastError string) error {
	return nil
}

func (r *JobRepo) RecordAttempt(ctx context.Context, jobID string, provider domain.ProviderType, status domain.JobStatus, errMsg string) (*domain.DeliveryAttempt, error) {
	return nil, nil
}

func (r *JobRepo) ListByUser(ctx context.Context, userID string) ([]*domain.NotificationJob, error) {
	return nil, nil
}
