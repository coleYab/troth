package notification

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/coleYab/troth/internal/domain"
	"github.com/coleYab/troth/internal/repository"
)

type Dispatcher struct {
	repos  *repository.Repositories
	sender NotificationSender
	now    func() time.Time

	workers   int
	pollInterval time.Duration
	batchSize int

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func NewDispatcher(repos *repository.Repositories, sender NotificationSender, workers int) *Dispatcher {
	return &Dispatcher{
		repos:        repos,
		sender:       sender,
		now:          time.Now,
		workers:      workers,
		pollInterval: time.Second,
		batchSize:    10,
	}
}

func (d *Dispatcher) Start() {
	d.ctx, d.cancel = context.WithCancel(context.Background())
	for i := 0; i < d.workers; i++ {
		d.wg.Add(1)
		go d.runWorker(i)
	}
	slog.Info("notification dispatcher started", "workers", d.workers)
}

func (d *Dispatcher) Stop() {
	if d.cancel != nil {
		d.cancel()
	}
	d.wg.Wait()
	slog.Info("notification dispatcher stopped")
}

func (d *Dispatcher) runWorker(id int) {
	defer d.wg.Done()
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-time.After(d.pollInterval):
			d.processBatch(id)
		}
	}
}

func (d *Dispatcher) processBatch(workerID int) {
	jobs, err := d.repos.Jobs.ClaimPending(d.ctx, d.batchSize)
	if err != nil {
		slog.Error("worker failed to claim jobs", "worker_id", workerID, "error", err)
		return
	}

	for _, job := range jobs {
		d.processJob(workerID, job)
	}
}

var (
	providerTitles = map[string]string{
		"age_assertion": "Age Verified",
		"consent":       "App Connected",
	}
	providerBodies = map[string]string{
		"age_assertion": "Your age has been verified successfully.",
		"consent":       "A new app has been connected to your account.",
	}
)

func (d *Dispatcher) processJob(workerID int, job *domain.NotificationJob) {
	slog.Debug("processing notification job",
		"worker_id", workerID,
		"job_id", job.ID,
		"provider", job.Provider,
		"user_id", job.UserID,
	)

	notifType := "age_assertion"
	if job.Payload != nil {
		if t, ok := job.Payload["type"].(string); ok {
			notifType = t
		}
	}

	title := providerTitles[notifType]
	body := providerBodies[notifType]
	if title == "" {
		title = "Notification"
	}
	if body == "" {
		body = "You have a new notification."
	}

	recipient := ""
	if job.Payload != nil {
		if r, ok := job.Payload["recipient"].(string); ok {
			recipient = r
		}
	}

	err := d.sender.Send(d.ctx, string(job.Provider), recipient, title, body)
	if err != nil {
		slog.Warn("notification send failed",
			"job_id", job.ID,
			"provider", job.Provider,
			"error", err,
		)

		d.repos.Jobs.RecordAttempt(d.ctx, job.ID, job.Provider, domain.JobStatusFailed, err.Error())
		d.repos.Jobs.Fail(d.ctx, job.ID, err.Error())
		return
	}

	d.repos.Jobs.RecordAttempt(d.ctx, job.ID, job.Provider, domain.JobStatusSent, "")
	d.repos.Jobs.Complete(d.ctx, job.ID)

	slog.Info("notification sent",
		"job_id", job.ID,
		"provider", job.Provider,
		"user_id", job.UserID,
	)
}
