package notification

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/coleYab/troth/internal/domain"
	"github.com/coleYab/troth/internal/repository"
)

func setupTest(t *testing.T) (*Service, *repository.Repositories) {
	t.Helper()
	repos := repository.NewMockRepositories()
	svc := NewService(repos)
	return svc, repos
}

func TestEnqueueJobs_AgeAssertionPush(t *testing.T) {
	svc, repos := setupTest(t)
	jobs, err := svc.EnqueueJobs(context.Background(), "user-1", "", "age_assertion", "push-token", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("expected 1 job, got %d", len(jobs))
	}
	if jobs[0].Provider != domain.ProviderTypePush {
		t.Errorf("expected push provider, got %s", jobs[0].Provider)
	}
	if jobs[0].Status != domain.JobStatusQueued {
		t.Errorf("expected queued status, got %s", jobs[0].Status)
	}

	stored, err := repos.Jobs.Get(context.Background(), jobs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.UserID != "user-1" {
		t.Errorf("expected user-1, got %s", stored.UserID)
	}
	if stored.Payload == nil {
		t.Fatal("expected non-nil payload")
	}
	if stored.Payload["type"] != "age_assertion" {
		t.Errorf("expected type age_assertion, got %v", stored.Payload["type"])
	}
	if stored.Payload["recipient"] != "push-token" {
		t.Errorf("expected recipient push-token, got %v", stored.Payload["recipient"])
	}
}

func TestEnqueueJobs_FanOutPushAndSMS(t *testing.T) {
	svc, _ := setupTest(t)
	jobs, err := svc.EnqueueJobs(context.Background(), "user-1", "merchant-1", "consent", "push-token", "+1234567890")
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 2 {
		t.Fatalf("expected 2 jobs (push + sms), got %d", len(jobs))
	}

	providers := make(map[domain.ProviderType]bool)
	for _, j := range jobs {
		providers[j.Provider] = true
	}
	if !providers[domain.ProviderTypePush] {
		t.Error("expected push job")
	}
	if !providers[domain.ProviderTypeSMS] {
		t.Error("expected sms job")
	}
}

func TestEnqueueJobs_OnlySMS(t *testing.T) {
	svc, _ := setupTest(t)
	jobs, err := svc.EnqueueJobs(context.Background(), "user-1", "merchant-1", "consent", "", "+1234567890")
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("expected 1 job, got %d", len(jobs))
	}
	if jobs[0].Provider != domain.ProviderTypeSMS {
		t.Errorf("expected sms provider, got %s", jobs[0].Provider)
	}
}

func TestEnqueueJobs_NoRecipients(t *testing.T) {
	svc, _ := setupTest(t)
	jobs, err := svc.EnqueueJobs(context.Background(), "user-1", "merchant-1", "consent", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 0 {
		t.Fatalf("expected 0 jobs, got %d", len(jobs))
	}
}

func TestHasExistingJob_True(t *testing.T) {
	svc, _ := setupTest(t)
	svc.EnqueueJobs(context.Background(), "user-1", "merchant-1", "consent", "push-token", "")

	exists, err := svc.HasExistingJob(context.Background(), "user-1", "merchant-1", "consent")
	if err != nil {
		t.Fatal(err)
	}
	if !exists {
		t.Error("expected existing job to be found")
	}
}

func TestHasExistingJob_False(t *testing.T) {
	svc, _ := setupTest(t)
	exists, err := svc.HasExistingJob(context.Background(), "user-1", "merchant-1", "consent")
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Error("expected no existing job")
	}
}

func TestHasExistingJob_DifferentMerchant(t *testing.T) {
	svc, _ := setupTest(t)
	svc.EnqueueJobs(context.Background(), "user-1", "merchant-1", "consent", "push-token", "")

	exists, err := svc.HasExistingJob(context.Background(), "user-1", "merchant-2", "consent")
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Error("expected no existing job for different merchant")
	}
}

func TestHasExistingJob_SkipsFailedJobs(t *testing.T) {
	svc, repos := setupTest(t)
	jobs, _ := svc.EnqueueJobs(context.Background(), "user-1", "merchant-1", "consent", "push-token", "")
	for i := 0; i < 3; i++ {
		repos.Jobs.Fail(context.Background(), jobs[0].ID, "mock failure")
	}

	stored, _ := repos.Jobs.Get(context.Background(), jobs[0].ID)
	if stored.Status != domain.JobStatusFailed {
		t.Fatalf("expected job to be failed after exhausting retries")
	}

	exists, err := svc.HasExistingJob(context.Background(), "user-1", "merchant-1", "consent")
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Error("expected no existing job when all jobs failed")
	}
}

func TestWorker_ProcessJob_Success(t *testing.T) {
	repos := repository.NewMockRepositories()
	var sent bool
	push := &MockPushSender{
		SendFunc: func(_ context.Context, _, _, _ string) error {
			sent = true
			return nil
		},
	}
	sender := NewNotificationSender(SenderConfig{PushProvider: push})
	disp := NewDispatcher(repos, sender, 1)
	disp.pollInterval = 10 * time.Millisecond
	disp.batchSize = 10

	job, _ := repos.Jobs.Create(context.Background(), "user-1", "merchant-1", domain.ProviderTypePush, map[string]interface{}{
		"type":      "consent",
		"recipient": "push-token",
	})

	disp.processJob(0, job)

	stored, _ := repos.Jobs.Get(context.Background(), job.ID)
	if stored.Status != domain.JobStatusSent {
		t.Errorf("expected sent status, got %s", stored.Status)
	}
	if !sent {
		t.Error("expected push sender to be called")
	}
}

func TestWorker_ProcessJob_FailureWithRetry(t *testing.T) {
	repos := repository.NewMockRepositories()
	push := &MockPushSender{
		SendFunc: func(_ context.Context, _, _, _ string) error {
			return errors.New("fcm timeout")
		},
	}
	sender := NewNotificationSender(SenderConfig{PushProvider: push})
	disp := NewDispatcher(repos, sender, 1)

	job, _ := repos.Jobs.Create(context.Background(), "user-1", "merchant-1", domain.ProviderTypePush, map[string]interface{}{
		"type":      "consent",
		"recipient": "push-token",
	})

	disp.processJob(0, job)

	stored, _ := repos.Jobs.Get(context.Background(), job.ID)
	if stored.RetryCount != 1 {
		t.Errorf("expected retry_count 1, got %d", stored.RetryCount)
	}
	if stored.Status != domain.JobStatusQueued {
		t.Errorf("expected queued for retry, got %s", stored.Status)
	}
	if stored.LastError != "fcm timeout" {
		t.Errorf("expected last_error 'fcm timeout', got %s", stored.LastError)
	}
	if stored.ScheduledAt.Before(time.Now()) {
		t.Error("expected scheduled_at to be in the future")
	}
}

func TestWorker_ProcessJob_FailureExhaustsRetries(t *testing.T) {
	repos := repository.NewMockRepositories()
	push := &MockPushSender{
		SendFunc: func(_ context.Context, _, _, _ string) error {
			return errors.New("permanent failure")
		},
	}
	sender := NewNotificationSender(SenderConfig{PushProvider: push})
	disp := NewDispatcher(repos, sender, 1)

	job, _ := repos.Jobs.Create(context.Background(), "user-1", "merchant-1", domain.ProviderTypePush, map[string]interface{}{
		"type":      "consent",
		"recipient": "push-token",
	})
	job.RetryCount = 2

	disp.processJob(0, job)

	stored, _ := repos.Jobs.Get(context.Background(), job.ID)
	if stored.Status != domain.JobStatusFailed {
		t.Errorf("expected failed status after exhausted retries, got %s", stored.Status)
	}
	if stored.LastError != "permanent failure" {
		t.Errorf("expected last_error 'permanent failure', got %s", stored.LastError)
	}
}

func TestWorker_ProcessJob_RecordsAttempt(t *testing.T) {
	repos := repository.NewMockRepositories()
	push := &MockPushSender{
		SendFunc: func(_ context.Context, _, _, _ string) error {
			return nil
		},
	}
	sender := NewNotificationSender(SenderConfig{PushProvider: push})
	disp := NewDispatcher(repos, sender, 1)

	job, _ := repos.Jobs.Create(context.Background(), "user-1", "merchant-1", domain.ProviderTypePush, map[string]interface{}{
		"type":      "consent",
		"recipient": "push-token",
	})

	disp.processJob(0, job)

	jobs, _ := repos.Jobs.ListByUser(context.Background(), "user-1")
	if len(jobs) != 1 {
		t.Fatalf("expected 1 job, got %d", len(jobs))
	}
	if jobs[0].Status != domain.JobStatusSent {
		t.Errorf("expected sent status, got %s", jobs[0].Status)
	}
}

func TestClaimPending_ReturnsOnlyQueued(t *testing.T) {
	repos := repository.NewMockRepositories()
	repos.Jobs.Create(context.Background(), "user-1", "merchant-1", domain.ProviderTypePush, nil)
	repos.Jobs.Create(context.Background(), "user-2", "merchant-2", domain.ProviderTypeSMS, nil)

	pending, err := repos.Jobs.ClaimPending(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 2 {
		t.Fatalf("expected 2 pending jobs, got %d", len(pending))
	}

	secondBatch, err := repos.Jobs.ClaimPending(context.Background(), 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(secondBatch) != 0 {
		t.Errorf("expected 0 pending jobs after claiming, got %d", len(secondBatch))
	}
}

func TestDispatcher_StartStop(t *testing.T) {
	repos := repository.NewMockRepositories()
	push := &MockPushSender{}
	sender := NewNotificationSender(SenderConfig{PushProvider: push})
	disp := NewDispatcher(repos, sender, 2)
	disp.pollInterval = 10 * time.Millisecond

	disp.Start()
	disp.Stop()
}

func TestCopyPayload(t *testing.T) {
	orig := map[string]interface{}{
		"type": "consent",
		"id":   42,
	}
	cp := copyPayload(orig)
	if len(cp) != len(orig) {
		t.Errorf("expected same length, got %d vs %d", len(cp), len(orig))
	}
	if cp["type"] != "consent" {
		t.Errorf("expected consent, got %v", cp["type"])
	}
	orig["type"] = "changed"
	if cp["type"] != "consent" {
		t.Error("copy should not be affected by original mutation")
	}
}
