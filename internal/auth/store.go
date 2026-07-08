package auth

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

type stateEntry struct {
	Nonce     string
	CreatedAt time.Time
}

type Store struct {
	mu        sync.RWMutex
	states    map[string]*stateEntry
	nonces    map[string]time.Time
	ttl       time.Duration
	cleanupAt time.Time
}

func NewStore(ttl time.Duration) *Store {
	return &Store{
		states:    make(map[string]*stateEntry),
		nonces:    make(map[string]time.Time),
		ttl:       ttl,
		cleanupAt: time.Now().Add(ttl),
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Store) GenerateState() (state, nonce string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeCleanup()

	state = randHex(16)
	nonce = randHex(16)
	s.states[state] = &stateEntry{Nonce: nonce, CreatedAt: time.Now()}
	s.nonces[nonce] = time.Now()
	return
}

func (s *Store) ConsumeState(state string) (nonce string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeCleanup()

	entry, exists := s.states[state]
	if !exists {
		return "", false
	}
	delete(s.states, state)
	if time.Since(entry.CreatedAt) > s.ttl {
		return "", false
	}
	return entry.Nonce, true
}

func (s *Store) ConsumeNonce(nonce string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.maybeCleanup()

	created, exists := s.nonces[nonce]
	if !exists {
		return false
	}
	delete(s.nonces, nonce)
	return time.Since(created) <= s.ttl
}

func (s *Store) maybeCleanup() {
	if time.Now().Before(s.cleanupAt) {
		return
	}
	cutoff := time.Now().Add(-s.ttl)
	for k, v := range s.states {
		if v.CreatedAt.Before(cutoff) {
			delete(s.states, k)
		}
	}
	for k, v := range s.nonces {
		if v.Before(cutoff) {
			delete(s.nonces, k)
		}
	}
	s.cleanupAt = time.Now().Add(s.ttl)
}
