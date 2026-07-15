package notification

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/coleYab/troth/internal/domain"
	"github.com/coleYab/troth/internal/repository"
)

var (
	ErrNoPushDevice  = errors.New("user has no push device registered")
	ErrNoPhoneNumber = errors.New("user has no phone number registered")
)

type Service struct {
	repos *repository.Repositories
	now   func() time.Time
}

func NewService(repos *repository.Repositories) *Service {
	return &Service{
		repos: repos,
		now:   time.Now,
	}
}

func (s *Service) EnqueueJobs(ctx context.Context, userID, merchantID, notifType string, pushRecipient, smsRecipient string) ([]*domain.NotificationJob, error) {
	var jobs []*domain.NotificationJob

	payload := map[string]interface{}{
		"type":        notifType,
		"merchant_id": merchantID,
		"timestamp":   s.now().UTC().Format(time.RFC3339),
	}

	if pushRecipient != "" {
		pushPayload := copyPayload(payload)
		pushPayload["recipient"] = pushRecipient
		job, err := s.repos.Jobs.Create(ctx, userID, merchantID, domain.ProviderTypePush, pushPayload)
		if err != nil {
			return jobs, err
		}
		jobs = append(jobs, job)
	}

	if smsRecipient != "" {
		smsPayload := copyPayload(payload)
		smsPayload["recipient"] = smsRecipient
		job, err := s.repos.Jobs.Create(ctx, userID, merchantID, domain.ProviderTypeSMS, smsPayload)
		if err != nil {
			return jobs, err
		}
		jobs = append(jobs, job)
	}

	slog.Info("notification jobs enqueued",
		"user_id", userID,
		"merchant_id", merchantID,
		"type", notifType,
		"count", len(jobs),
	)

	return jobs, nil
}

func (s *Service) HasExistingJob(ctx context.Context, userID, merchantID, notifType string) (bool, error) {
	jobs, err := s.repos.Jobs.ListByUser(ctx, userID)
	if err != nil {
		return false, err
	}
	for _, j := range jobs {
		if j.MerchantID == merchantID && j.Status != domain.JobStatusFailed {
			if j.Payload != nil {
				if t, ok := j.Payload["type"].(string); ok && t == notifType {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

func copyPayload(p map[string]interface{}) map[string]interface{} {
	cp := make(map[string]interface{}, len(p))
	for k, v := range p {
		cp[k] = v
	}
	return cp
}
