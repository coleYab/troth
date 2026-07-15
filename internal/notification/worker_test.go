package notification

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coleYab/troth/internal/domain"
	"github.com/coleYab/troth/internal/repository"
)

func TestIntegration_WorkerJobLifecycle_Sent(t *testing.T) {
	repos := repository.NewMockRepositories()
	var sendCount atomic.Int32
	push := &MockPushSender{
		SendFunc: func(_ context.Context, _, _, _ string) error {
			sendCount.Add(1)
			return nil
		},
	}
	sender := NewNotificationSender(SenderConfig{PushProvider: push})
	disp := NewDispatcher(repos, sender, 1)
	disp.pollInterval = 50 * time.Millisecond
	disp.batchSize = 10

	repos.Jobs.Create(context.Background(), "user-1", "merchant-1", domain.ProviderTypePush,
		map[string]interface{}{"type": "consent", "recipient": "push-token"})

	disp.Start()
	time.Sleep(200 * time.Millisecond)
	disp.Stop()

	if n := sendCount.Load(); n != 1 {
		t.Errorf("expected 1 send, got %d", n)
	}

	jobs, _ := repos.Jobs.ListByUser(context.Background(), "user-1")
	if len(jobs) != 1 {
		t.Fatalf("expected 1 job, got %d", len(jobs))
	}
	if jobs[0].Status != domain.JobStatusSent {
		t.Errorf("expected status sent, got %s", jobs[0].Status)
	}
}

func TestIntegration_WorkerJobLifecycle_Failed(t *testing.T) {
	repos := repository.NewMockRepositories()
	var sendCount atomic.Int32
	push := &MockPushSender{
		SendFunc: func(_ context.Context, _, _, _ string) error {
			sendCount.Add(1)
			return errors.New("provider unreachable")
		},
	}
	sender := NewNotificationSender(SenderConfig{PushProvider: push})
	disp := NewDispatcher(repos, sender, 1)
	disp.pollInterval = 50 * time.Millisecond
	disp.batchSize = 10

	job, _ := repos.Jobs.Create(context.Background(), "user-1", "merchant-1", domain.ProviderTypePush,
		map[string]interface{}{"type": "consent", "recipient": "push-token"})
	job.RetryCount = 2 // one more attempt left

	disp.Start()
	time.Sleep(200 * time.Millisecond)
	disp.Stop()

	stored, _ := repos.Jobs.Get(context.Background(), job.ID)
	if stored.Status != domain.JobStatusFailed {
		t.Errorf("expected status failed after retries exhausted, got %s", stored.Status)
	}
	if stored.RetryCount < 2 {
		t.Errorf("expected retry_count >= 2, got %d", stored.RetryCount)
	}
}

func TestIntegration_WorkerMultipleJobs(t *testing.T) {
	repos := repository.NewMockRepositories()
	var sendCount atomic.Int32
	push := &MockPushSender{
		SendFunc: func(_ context.Context, _, _, _ string) error {
			sendCount.Add(1)
			return nil
		},
	}
	sms := &MockSMSSender{
		SendFunc: func(_ context.Context, _, _ string) error {
			sendCount.Add(1)
			return nil
		},
	}
	sender := NewNotificationSender(SenderConfig{PushProvider: push, SMSProvider: sms})
	disp := NewDispatcher(repos, sender, 3)
	disp.pollInterval = 50 * time.Millisecond
	disp.batchSize = 10

	for i := 0; i < 5; i++ {
		repos.Jobs.Create(context.Background(), "user-1", "merchant-1", domain.ProviderTypePush,
			map[string]interface{}{"type": "consent", "recipient": "push-token"})
	}

	disp.Start()
	time.Sleep(300 * time.Millisecond)
	disp.Stop()

	if n := sendCount.Load(); n != 5 {
		t.Errorf("expected 5 sends, got %d", n)
	}

	jobs, _ := repos.Jobs.ListByUser(context.Background(), "user-1")
	sentCount := 0
	for _, j := range jobs {
		if j.Status == domain.JobStatusSent {
			sentCount++
		}
	}
	if sentCount != 5 {
		t.Errorf("expected 5 jobs with sent status, got %d", sentCount)
	}
}

func TestIntegration_WorkerConcurrentSafety(t *testing.T) {
	repos := repository.NewMockRepositories()
	var sendCount atomic.Int32
	push := &MockPushSender{
		SendFunc: func(_ context.Context, _, _, _ string) error {
			sendCount.Add(1)
			return nil
		},
	}
	sender := NewNotificationSender(SenderConfig{PushProvider: push})
	disp := NewDispatcher(repos, sender, 4)
	disp.pollInterval = 20 * time.Millisecond
	disp.batchSize = 10

	for i := 0; i < 20; i++ {
		repos.Jobs.Create(context.Background(), "user-1", "merchant-1", domain.ProviderTypePush,
			map[string]interface{}{"type": "consent", "recipient": "push-token"})
	}

	disp.Start()
	time.Sleep(500 * time.Millisecond)
	disp.Stop()

	if n := sendCount.Load(); n != 20 {
		t.Errorf("expected 20 sends, got %d", n)
	}
}
