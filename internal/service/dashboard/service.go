package dashboard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/coleYab/troth/internal/domain"
	"github.com/coleYab/troth/internal/repository"
	"github.com/coleYab/troth/internal/telemetry"
)

var (
	ErrUserNotFound      = errors.New("user not found")
	ErrMerchantNotFound  = errors.New("merchant not found")
	ErrConsentNotFound   = errors.New("no active consent for this merchant")
)

type LinkedApp struct {
	MerchantID   string   `json:"merchant_id"`
	MerchantName string   `json:"merchant_name"`
	Scopes       []string `json:"scopes"`
	GrantedAt    string   `json:"granted_at"`
}

type AuditEntry struct {
	ID         string `json:"id"`
	Action     string `json:"action"`
	Target     string `json:"target"`
	MerchantID string `json:"merchant_id,omitempty"`
	OccurredAt string `json:"occurred_at"`
}

type Service struct {
	repos                *repository.Repositories
	now                  func() time.Time
	legalHoldRetention   time.Duration
	metrics              *telemetry.Metrics
}

func NewService(repos *repository.Repositories, legalHoldRetentionDays int) *Service {
	return &Service{
		repos:              repos,
		now:                time.Now,
		legalHoldRetention: time.Duration(legalHoldRetentionDays) * 24 * time.Hour,
	}
}

func NewServiceWithMetrics(repos *repository.Repositories, legalHoldRetentionDays int, m *telemetry.Metrics) *Service {
	return &Service{
		repos:              repos,
		now:                time.Now,
		legalHoldRetention: time.Duration(legalHoldRetentionDays) * 24 * time.Hour,
		metrics:            m,
	}
}

func (s *Service) LinkedApps(ctx context.Context, userID string) ([]*LinkedApp, error) {
	consents, err := s.repos.Consents.ListActiveByUser(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list consents: %w", err)
	}

	apps := make([]*LinkedApp, 0, len(consents))
	for _, c := range consents {
		merchant, err := s.repos.Merchants.Get(ctx, c.MerchantID)
		if err != nil {
			slog.Warn("merchant not found for consent", "merchant_id", c.MerchantID)
			continue
		}

		apps = append(apps, &LinkedApp{
			MerchantID:   merchant.ClientID,
			MerchantName: merchant.Name,
			Scopes:       c.ScopesGranted,
			GrantedAt:    c.GrantedAt.Format(time.RFC3339),
		})
	}

	return apps, nil
}

func (s *Service) AuditHistory(ctx context.Context, userID string, cursor string, limit int) ([]*AuditEntry, string, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}

	logs, err := s.repos.AuditLogs.ListByUser(ctx, userID)
	if err != nil {
		return nil, "", fmt.Errorf("list audit logs: %w", err)
	}

	if cursor != "" {
		var filtered []*domain.AuditLog
		for _, l := range logs {
			if l.OccurredAt.Format(time.RFC3339Nano) < cursor {
				filtered = append(filtered, l)
			}
		}
		logs = filtered
	}

	// Sort descending by time
	for i := 0; i < len(logs); i++ {
		for j := i + 1; j < len(logs); j++ {
			if logs[i].OccurredAt.Before(logs[j].OccurredAt) {
				logs[i], logs[j] = logs[j], logs[i]
			}
		}
	}

	if len(logs) > limit {
		logs = logs[:limit]
	}

	entries := make([]*AuditEntry, 0, len(logs))
	for _, l := range logs {
		mid := ""
		if l.MerchantID != nil {
			mid = *l.MerchantID
		}
		entries = append(entries, &AuditEntry{
			ID:         l.ID,
			Action:     l.Action,
			Target:     l.Target,
			MerchantID: mid,
			OccurredAt: l.OccurredAt.Format(time.RFC3339Nano),
		})
	}

	nextCursor := ""
	if len(entries) > 0 {
		nextCursor = entries[len(entries)-1].OccurredAt
	}

	return entries, nextCursor, nil
}

func (s *Service) RevokeApp(ctx context.Context, userID, merchantID string) error {
	user, err := s.repos.Users.Get(ctx, userID)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrUserNotFound, userID)
	}

	_, err = s.repos.Merchants.Get(ctx, merchantID)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrMerchantNotFound, merchantID)
	}

	_, err = s.repos.Consents.GetActive(ctx, userID, merchantID)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrConsentNotFound, merchantID)
	}

	err = s.repos.Consents.Revoke(ctx, userID, merchantID)
	if err != nil {
		return fmt.Errorf("revoke consent: %w", err)
	}

	err = s.repos.Tokens.RevokeAllUserTokensForMerchant(ctx, user.PairwiseSubjectID, merchantID)
	if err != nil {
		return fmt.Errorf("revoke tokens: %w", err)
	}

	if s.metrics != nil {
		tokens, _ := s.repos.Tokens.ListActiveByUser(ctx, user.PairwiseSubjectID)
		for range tokens {
			s.metrics.TokenRevoked.Inc()
			s.metrics.ActiveSessions.Dec()
		}
	}

	merchantIDStr := merchantID
	_, err = s.repos.AuditLogs.Create(ctx, userID, "consent.revoke", merchantID, &merchantIDStr, &userID, map[string]interface{}{
		"reason": "user_revoked",
	})
	if err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}

	slog.Info("app revoked",
		"user_id", userID,
		"merchant_id", merchantID,
	)
	return nil
}

func (s *Service) DeleteAccount(ctx context.Context, userID string) error {
	user, err := s.repos.Users.Get(ctx, userID)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrUserNotFound, userID)
	}

	underLegalHold := false
	if s.legalHoldRetention > 0 {
		cutoff := s.now().Add(-s.legalHoldRetention)
		if user.CreatedAt.After(cutoff) {
			underLegalHold = true
		}
	}

	slog.Info("account deletion initiated",
		"user_id", userID,
		"under_legal_hold", underLegalHold,
	)

	err = s.repos.AgeAssertions.DeleteByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("delete age assertions: %w", err)
	}

	err = s.repos.Consents.DeleteByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("delete consents: %w", err)
	}

	err = s.repos.AuthorizationCodes.DeleteByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("delete authz codes: %w", err)
	}

	err = s.repos.Notifications.DeleteByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("delete notifications: %w", err)
	}

	err = s.repos.AuditLogs.DeleteByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("delete audit logs: %w", err)
	}

	// Revoke all tokens for this user
	tokens, err := s.repos.Tokens.ListActiveByUser(ctx, user.PairwiseSubjectID)
	if err == nil {
		for _, t := range tokens {
			s.repos.Tokens.Delete(ctx, t.JTI)
			if s.metrics != nil {
				s.metrics.TokenRevoked.Inc()
				s.metrics.ActiveSessions.Dec()
			}
		}
	}

	merchantIDStr := "account_deletion"
	action := "account.deleted"
	if underLegalHold {
		action = "account.anonymized"
	}
	auditLog, err := s.repos.AuditLogs.Create(ctx, userID, action, userID, &merchantIDStr, &userID, map[string]interface{}{
		"under_legal_hold": underLegalHold,
	})
	if err != nil {
		slog.Error("failed to write final audit record", "error", err)
	}
	_ = auditLog

	if underLegalHold {
		err = s.repos.Users.Anonymize(ctx, userID)
		if err != nil {
			return fmt.Errorf("anonymize user: %w", err)
		}
		slog.Info("user anonymized (legal hold)", "user_id", userID)
	} else {
		err = s.repos.Users.Delete(ctx, userID)
		if err != nil {
			return fmt.Errorf("delete user: %w", err)
		}
		slog.Info("user deleted", "user_id", userID)
	}

	return nil
}
