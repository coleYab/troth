package ratelimit

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/coleYab/troth/internal/repository"
	"golang.org/x/time/rate"
)

var defaultTiers = map[string]TierConfig{
	"standard": {Rate: 100, Burst: 20},
	"elevated": {Rate: 500, Burst: 50},
	"premium":  {Rate: 2000, Burst: 200},
}

type TierConfig struct {
	Rate  int
	Burst int
}

type Service struct {
	repos *repository.Repositories
	mu    sync.RWMutex
	limiters map[string]*rate.Limiter
	tiers    map[string]TierConfig
	now      func() time.Time
}

func NewService(repos *repository.Repositories) *Service {
	return &Service{
		repos:    repos,
		limiters: make(map[string]*rate.Limiter),
		tiers:    defaultTiers,
		now:      time.Now,
	}
}

func (s *Service) Allow(ctx context.Context, clientID string) (bool, time.Duration) {
	s.mu.RLock()
	limiter, exists := s.limiters[clientID]
	s.mu.RUnlock()

	if !exists {
		cfg := s.lookupTier(ctx, clientID)
		limiter = rate.NewLimiter(rate.Limit(cfg.Rate), cfg.Burst)
		s.mu.Lock()
		s.limiters[clientID] = limiter
		s.mu.Unlock()
	}

	reserve := limiter.Reserve()
	if !reserve.OK() {
		return false, time.Second
	}

	delay := reserve.Delay()
	if delay > 0 {
		reserve.Cancel()
		return false, delay
	}

	return true, 0
}

func (s *Service) Reset(clientID string) {
	s.mu.Lock()
	delete(s.limiters, clientID)
	s.mu.Unlock()
}

func (s *Service) lookupTier(ctx context.Context, clientID string) TierConfig {
	if s.repos == nil {
		return defaultTiers["standard"]
	}
	merchant, err := s.repos.Merchants.Get(ctx, clientID)
	if err != nil || merchant == nil {
		return defaultTiers["standard"]
	}
	cfg, ok := s.tiers[merchant.RateLimitTier]
	if !ok {
		return defaultTiers["standard"]
	}
	return cfg
}

func (s *Service) RegisterTier(name string, cfg TierConfig) error {
	if cfg.Rate <= 0 || cfg.Burst <= 0 {
		return fmt.Errorf("rate and burst must be positive")
	}
	s.mu.Lock()
	s.tiers[name] = cfg
	s.mu.Unlock()
	return nil
}
