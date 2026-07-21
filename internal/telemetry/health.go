package telemetry

import (
	"context"
	"sync"
	"time"
)

type HealthDetail struct {
	DBLatency       time.Duration `json:"db_latency_ms"`
	EsignetLatency  time.Duration `json:"esignet_latency_ms"`
	QueueDepth      int           `json:"notification_queue_depth"`
	LastEsignetOK   *time.Time    `json:"last_esignet_ok,omitempty"`
	LastEsignetFail *time.Time    `json:"last_esignet_fail,omitempty"`
}

type DBPinger interface {
	Ping(ctx context.Context) error
}

type EsignetProbe interface {
	Ping(ctx context.Context) (time.Duration, error)
}

type QueueCounter interface {
	CountPending(ctx context.Context) (int, error)
}

type HealthDetailService struct {
	dbPinger     DBPinger
	esignetProbe EsignetProbe
	queueCounter QueueCounter
	mu           sync.RWMutex
	lastOK       *time.Time
	lastFail     *time.Time
	totalCalls   int
	failCalls    int
}

func NewHealthDetailService(db DBPinger, esignet EsignetProbe, queue QueueCounter) *HealthDetailService {
	return &HealthDetailService{
		dbPinger:     db,
		esignetProbe: esignet,
		queueCounter: queue,
	}
}

func (s *HealthDetailService) Probe(ctx context.Context) (*HealthDetail, error) {
	dbStart := time.Now()
	dbErr := s.dbPinger.Ping(ctx)
	dbLatency := time.Since(dbStart)

	esignetStart := time.Now()
	esignetLat, esignetErr := s.esignetProbe.Ping(ctx)
	if esignetErr != nil {
		esignetLat = time.Since(esignetStart)
	}

	queueDepth := 0
	if s.queueCounter != nil {
		if d, err := s.queueCounter.CountPending(ctx); err == nil {
			queueDepth = d
		}
	}

	s.mu.Lock()
	s.totalCalls++
	if esignetErr != nil {
		s.failCalls++
		now := time.Now()
		s.lastFail = &now
	} else {
		now := time.Now()
		s.lastOK = &now
	}
	detail := &HealthDetail{
		DBLatency:      dbLatency,
		EsignetLatency: esignetLat,
		QueueDepth:     queueDepth,
		LastEsignetOK:   s.lastOK,
		LastEsignetFail: s.lastFail,
	}
	s.mu.Unlock()

	if dbErr != nil {
		_ = dbErr
	}
	if esignetErr != nil {
		_ = esignetErr
	}

	return detail, nil
}
