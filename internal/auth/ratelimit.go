package auth

import (
	"sync"
	"time"

	"github.com/coleYab/troth/internal/domain"
)

type RateLimitConfig struct {
	MaxAttempts      int
	LockoutDuration  time.Duration
	CooldownDuration time.Duration
}

var DefaultRateLimitConfig = RateLimitConfig{
	MaxAttempts:      5,
	LockoutDuration:  15 * time.Minute,
	CooldownDuration: 30 * time.Second,
}

type RateLimitStore struct {
	mu     sync.RWMutex
	limits map[string]*domain.RateLimitEntry
	config RateLimitConfig
	now    func() time.Time
}

func NewRateLimitStore(config RateLimitConfig) *RateLimitStore {
	return &RateLimitStore{
		limits: make(map[string]*domain.RateLimitEntry),
		config: config,
		now:    time.Now,
	}
}

func (s *RateLimitStore) RecordAttempt(userID string, success bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.limits[userID]
	if !ok {
		entry = &domain.RateLimitEntry{UserID: userID}
		s.limits[userID] = entry
	}

	s.clearExpiredLock(entry)

	entry.LastAttempt = s.now()

	if success {
		entry.FailedAttempts = 0
		entry.LockedUntil = nil
		return 0
	}

	entry.FailedAttempts++

	if entry.FailedAttempts >= s.config.MaxAttempts {
		lockedUntil := s.now().Add(s.config.LockoutDuration)
		entry.LockedUntil = &lockedUntil
	}

	return s.config.MaxAttempts - entry.FailedAttempts
}

func (s *RateLimitStore) clearExpiredLock(entry *domain.RateLimitEntry) {
	if entry.LockedUntil != nil && !s.now().Before(*entry.LockedUntil) {
		entry.LockedUntil = nil
		entry.FailedAttempts = 0
	}
}

func (s *RateLimitStore) IsLocked(userID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.limits[userID]
	if !ok {
		return false
	}

	if entry.LockedUntil == nil {
		return false
	}

	if !s.now().Before(*entry.LockedUntil) {
		return false
	}

	return true
}

func (s *RateLimitStore) RemainingAttempts(userID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.limits[userID]
	if !ok {
		return s.config.MaxAttempts
	}

	if entry.LockedUntil != nil && s.now().Before(*entry.LockedUntil) {
		return 0
	}

	if entry.LockedUntil != nil && !s.now().Before(*entry.LockedUntil) {
		return s.config.MaxAttempts
	}

	remaining := s.config.MaxAttempts - entry.FailedAttempts
	if remaining < 0 {
		return 0
	}
	return remaining
}

func (s *RateLimitStore) LockedUntil(userID string) *time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()

	entry, ok := s.limits[userID]
	if !ok || entry.LockedUntil == nil {
		return nil
	}

	if !s.now().Before(*entry.LockedUntil) {
		return nil
	}

	return entry.LockedUntil
}

func (s *RateLimitStore) Reset(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.limits, userID)
}
