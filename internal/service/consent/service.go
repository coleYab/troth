package consent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/coleYab/troth/internal/domain"
	"github.com/coleYab/troth/internal/notification"
	"github.com/coleYab/troth/internal/repository"
)

var (
	ErrMerchantNotFound      = errors.New("merchant not found")
	ErrConsentNotPending     = errors.New("consent request is not pending")
	ErrAuthorizationExpired  = errors.New("authorization request has expired")
	ErrConsentAlreadyDenied  = errors.New("consent already denied for this authorization")
)

type Service struct {
	repos    *repository.Repositories
	now      func() time.Time
	notifSvc *notification.Service
}

func NewService(repos *repository.Repositories) *Service {
	return &Service{
		repos: repos,
		now:   time.Now,
	}
}

func NewServiceWithNotifier(repos *repository.Repositories, notifSvc *notification.Service) *Service {
	return &Service{
		repos:    repos,
		now:      time.Now,
		notifSvc: notifSvc,
	}
}

func (s *Service) Preview(ctx context.Context, merchantID string, requestedScopes []string) (*ConsentPreview, error) {
	merchant, err := s.repos.Merchants.Get(ctx, merchantID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMerchantNotFound, err)
	}

	preview := &ConsentPreview{
		MerchantName:    merchant.Name,
		MerchantID:      merchant.ClientID,
		RequestedScopes: requestedScopes,
		DOBNotIncluded:  true,
		FINNotIncluded:  true,
	}

	return preview, nil
}

func (s *Service) Approve(ctx context.Context, userID, merchantID string, scopes []string) (*domain.Consent, error) {
	merchant, err := s.repos.Merchants.Get(ctx, merchantID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMerchantNotFound, err)
	}
	_ = merchant

	if scopes == nil {
		scopes = []string{}
	}

	consent, err := s.repos.Consents.Create(ctx, userID, merchantID, scopes)
	if err != nil {
		return nil, fmt.Errorf("create consent: %w", err)
	}

	slog.Info("consent granted",
		"consent_id", consent.ID,
		"user_id", userID,
		"merchant_id", merchantID,
		"scopes", scopes,
	)

	if s.notifSvc != nil {
		isNew, _ := s.notifSvc.HasExistingJob(ctx, userID, merchantID, "consent")
		if !isNew {
			pushRecipient := userID
			smsRecipient := ""
			user, err := s.repos.Users.Get(ctx, userID)
			if err == nil {
				for _, m := range user.AuthMethods {
					if m == "push" {
						pushRecipient = user.ID
					}
					if m == "sms" {
						smsRecipient = user.ID
					}
				}
			}
			s.notifSvc.EnqueueJobs(ctx, userID, merchantID, "consent", pushRecipient, smsRecipient)
		}
	}

	return consent, nil
}

func (s *Service) Deny(ctx context.Context, userID, merchantID string) error {
	merchant, err := s.repos.Merchants.Get(ctx, merchantID)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrMerchantNotFound, err)
	}
	_ = merchant

	userIDStr := userID
	merchantIDStr := merchantID

	_, err = s.repos.AuditLogs.Create(ctx, userID, "consent:deny", "consent",
		&merchantIDStr,
		&userIDStr,
		map[string]interface{}{
			"merchant_id": merchantID,
			"user_id":     userID,
			"timestamp":   s.now().UTC().Format(time.RFC3339),
		},
	)
	if err != nil {
		return fmt.Errorf("log consent denial: %w", err)
	}

	slog.Info("consent denied",
		"user_id", userID,
		"merchant_id", merchantID,
	)

	return nil
}
