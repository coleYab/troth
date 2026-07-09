package auth

import (
	"testing"
	"time"
)

func TestRateLimit_AllowWithinLimit(t *testing.T) {
	rl := NewRateLimitStore(RateLimitConfig{MaxAttempts: 3, LockoutDuration: 5 * time.Minute})

	rl.RecordAttempt("user-1", false)
	if rl.IsLocked("user-1") {
		t.Error("not locked after 1 failure")
	}
	if rl.RemainingAttempts("user-1") != 2 {
		t.Errorf("expected 2 remaining, got %d", rl.RemainingAttempts("user-1"))
	}
}

func TestRateLimit_LockoutAfterMaxFailures(t *testing.T) {
	rl := NewRateLimitStore(RateLimitConfig{MaxAttempts: 3, LockoutDuration: 5 * time.Minute})

	rl.RecordAttempt("user-1", false)
	rl.RecordAttempt("user-1", false)
	rl.RecordAttempt("user-1", false)

	if !rl.IsLocked("user-1") {
		t.Error("expected locked after 3 failures")
	}
	if rl.RemainingAttempts("user-1") != 0 {
		t.Errorf("expected 0 remaining, got %d", rl.RemainingAttempts("user-1"))
	}
}

func TestRateLimit_LockoutCooldown(t *testing.T) {
	frozenTime := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	rl := NewRateLimitStore(RateLimitConfig{MaxAttempts: 2, LockoutDuration: 30 * time.Minute})
	rl.now = func() time.Time { return frozenTime }

	rl.RecordAttempt("user-1", false)
	rl.RecordAttempt("user-1", false)

	if !rl.IsLocked("user-1") {
		t.Fatal("expected locked")
	}

	rl.now = func() time.Time { return frozenTime.Add(31 * time.Minute) }

	if rl.IsLocked("user-1") {
		t.Error("expected unlocked after cooldown")
	}
	if rl.RemainingAttempts("user-1") != 2 {
		t.Errorf("expected 2 remaining after reset, got %d", rl.RemainingAttempts("user-1"))
	}
}

func TestRateLimit_ResetAfterSuccess(t *testing.T) {
	rl := NewRateLimitStore(RateLimitConfig{MaxAttempts: 3, LockoutDuration: 5 * time.Minute})

	rl.RecordAttempt("user-1", false)
	rl.RecordAttempt("user-1", false)

	rl.RecordAttempt("user-1", true)

	if rl.IsLocked("user-1") {
		t.Error("not locked after success")
	}
	if rl.RemainingAttempts("user-1") != 3 {
		t.Errorf("expected 3 remaining after reset, got %d", rl.RemainingAttempts("user-1"))
	}
}

func TestRateLimit_NoFailures(t *testing.T) {
	rl := NewRateLimitStore(RateLimitConfig{MaxAttempts: 3, LockoutDuration: 5 * time.Minute})

	if rl.IsLocked("unknown-user") {
		t.Error("unknown user should not be locked")
	}
	if rl.RemainingAttempts("unknown-user") != 3 {
		t.Errorf("expected 3 remaining for unknown, got %d", rl.RemainingAttempts("unknown-user"))
	}
	if rl.LockedUntil("unknown-user") != nil {
		t.Error("expected nil locked_until for unknown user")
	}
}

func TestRateLimit_ExactLockoutDuration(t *testing.T) {
	now := time.Date(2026, 7, 22, 12, 0, 0, 0, time.UTC)
	rl := NewRateLimitStore(RateLimitConfig{MaxAttempts: 1, LockoutDuration: 10 * time.Minute})
	rl.now = func() time.Time { return now }

	rl.RecordAttempt("user-1", false)

	if !rl.IsLocked("user-1") {
		t.Fatal("expected locked")
	}

	lockedUntil := rl.LockedUntil("user-1")
	if lockedUntil == nil {
		t.Fatal("expected non-nil locked_until")
	}
	if !lockedUntil.Equal(now.Add(10 * time.Minute)) {
		t.Errorf("expected locked until %v, got %v", now.Add(10*time.Minute), *lockedUntil)
	}

	rl.now = func() time.Time { return now.Add(10 * time.Minute) }

	if rl.IsLocked("user-1") {
		t.Error("expected unlocked exactly at lockout end")
	}
}

func TestRateLimit_NegativeRemaining(t *testing.T) {
	rl := NewRateLimitStore(RateLimitConfig{MaxAttempts: 2, LockoutDuration: 5 * time.Minute})

	rl.RecordAttempt("user-1", false)
	rl.RecordAttempt("user-1", false)
	rl.RecordAttempt("user-1", false)

	if rl.RemainingAttempts("user-1") != 0 {
		t.Errorf("expected 0 remaining (not negative), got %d", rl.RemainingAttempts("user-1"))
	}
}

func TestRateLimit_Reset(t *testing.T) {
	rl := NewRateLimitStore(RateLimitConfig{MaxAttempts: 2, LockoutDuration: 5 * time.Minute})

	rl.RecordAttempt("user-1", false)
	rl.RecordAttempt("user-1", false)

	if !rl.IsLocked("user-1") {
		t.Fatal("expected locked")
	}

	rl.Reset("user-1")

	if rl.IsLocked("user-1") {
		t.Error("expected unlocked after manual reset")
	}
	if rl.RemainingAttempts("user-1") != 2 {
		t.Errorf("expected 2 after reset, got %d", rl.RemainingAttempts("user-1"))
	}
}

func TestRateLimit_MultipleUsers(t *testing.T) {
	rl := NewRateLimitStore(RateLimitConfig{MaxAttempts: 2, LockoutDuration: 5 * time.Minute})

	rl.RecordAttempt("user-a", false)
	rl.RecordAttempt("user-a", false)

	rl.RecordAttempt("user-b", false)

	if !rl.IsLocked("user-a") {
		t.Error("user-a should be locked")
	}
	if rl.IsLocked("user-b") {
		t.Error("user-b should not be locked")
	}
	if rl.RemainingAttempts("user-b") != 1 {
		t.Errorf("expected 1 for user-b, got %d", rl.RemainingAttempts("user-b"))
	}
}

func TestRateLimit_RecordAttemptReturnsRemaining(t *testing.T) {
	rl := NewRateLimitStore(RateLimitConfig{MaxAttempts: 3, LockoutDuration: 5 * time.Minute})

	r1 := rl.RecordAttempt("user-1", false)
	if r1 != 2 {
		t.Errorf("expected 2 remaining, got %d", r1)
	}

	r2 := rl.RecordAttempt("user-1", false)
	if r2 != 1 {
		t.Errorf("expected 1 remaining, got %d", r2)
	}

	r3 := rl.RecordAttempt("user-1", false)
	if r3 != 0 {
		t.Errorf("expected 0 remaining, got %d", r3)
	}

	r4 := rl.RecordAttempt("user-1", false)
	if r4 != -1 {
		t.Errorf("expected -1 remaining, got %d", r4)
	}
}

func TestRateLimit_LockedUntilNil(t *testing.T) {
	rl := NewRateLimitStore(RateLimitConfig{MaxAttempts: 3, LockoutDuration: 5 * time.Minute})

	lockedUntil := rl.LockedUntil("nonexistent")
	if lockedUntil != nil {
		t.Error("expected nil for nonexistent user")
	}

	rl.RecordAttempt("user-1", true)
	lockedUntil = rl.LockedUntil("user-1")
	if lockedUntil != nil {
		t.Error("expected nil for success-only user")
	}
}
