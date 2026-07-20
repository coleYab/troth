package ratelimit

import (
	"context"
	"testing"

	"github.com/coleYab/troth/internal/repository"
)

func TestAllow_StandardTier_BurstAllowed(t *testing.T) {
	svc := NewService(nil)
	for i := 0; i < 20; i++ {
		allowed, _ := svc.Allow(context.Background(), "merchant-1")
		if !allowed {
			t.Fatalf("expected burst of 20 to be allowed, denied at request %d", i+1)
		}
	}
}

func TestAllow_StandardTier_ThrottledAfterBurst(t *testing.T) {
	svc := NewService(nil)
	for i := 0; i < 20; i++ {
		svc.Allow(context.Background(), "merchant-1")
	}
	allowed, _ := svc.Allow(context.Background(), "merchant-1")
	if allowed {
		t.Error("expected request after burst to be throttled")
	}
}

func TestAllow_ReturnsRetryAfter(t *testing.T) {
	svc := NewService(nil)
	for i := 0; i < 20; i++ {
		svc.Allow(context.Background(), "merchant-1")
	}
	_, retryAfter := svc.Allow(context.Background(), "merchant-1")
	if retryAfter <= 0 {
		t.Errorf("expected positive retry-after duration, got %v", retryAfter)
	}
}

func TestAllow_DifferentClientsIsolated(t *testing.T) {
	svc := NewService(nil)
	for i := 0; i < 20; i++ {
		svc.Allow(context.Background(), "merchant-a")
	}
	allowed, _ := svc.Allow(context.Background(), "merchant-a")
	if allowed {
		t.Error("expected merchant-a to be throttled after burst")
	}

	for i := 0; i < 20; i++ {
		allowed, _ := svc.Allow(context.Background(), "merchant-b")
		if !allowed {
			t.Fatalf("merchant-b should not be affected by merchant-a, denied at request %d", i+1)
		}
	}
}

func TestAllow_TierFromMerchantRecord(t *testing.T) {
	repos := repository.NewMockRepositories()
	repos.Merchants.Create(context.Background(), "premium-merchant", "", "Premium Co", nil, "premium")

	svc := NewService(repos)
	for i := 0; i < 200; i++ {
		allowed, _ := svc.Allow(context.Background(), "premium-merchant")
		if !allowed {
			t.Fatalf("expected premium burst of 200, denied at request %d", i+1)
		}
	}
}

func TestAllow_FallbackToStandardForUnknownTier(t *testing.T) {
	repos := repository.NewMockRepositories()
	repos.Merchants.Create(context.Background(), "custom-merchant", "", "Custom Co", nil, "ultra")

	svc := NewService(repos)
	for i := 0; i < 20; i++ {
		allowed, _ := svc.Allow(context.Background(), "custom-merchant")
		if !allowed {
			t.Fatalf("expected unknown tier to fallback to standard burst of 20, denied at %d", i+1)
		}
	}
	allowed, _ := svc.Allow(context.Background(), "custom-merchant")
	if allowed {
		t.Error("expected throttled after standard burst")
	}
}

func TestRegisterTier(t *testing.T) {
	repos := repository.NewMockRepositories()
	repos.Merchants.Create(context.Background(), "ultra-client", "", "Ultra Co", nil, "ultra")

	svc := NewService(repos)
	err := svc.RegisterTier("ultra", TierConfig{Rate: 10000, Burst: 1000})
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 1000; i++ {
		allowed, _ := svc.Allow(context.Background(), "ultra-client")
		if !allowed {
			t.Fatalf("expected burst of 1000, denied at %d", i+1)
		}
	}
}

func TestRegisterTier_Invalid(t *testing.T) {
	svc := NewService(nil)
	err := svc.RegisterTier("bad", TierConfig{Rate: 0, Burst: 0})
	if err == nil {
		t.Fatal("expected error for zero rate/burst")
	}
}

func TestReset(t *testing.T) {
	svc := NewService(nil)
	for i := 0; i < 20; i++ {
		svc.Allow(context.Background(), "merchant-1")
	}
	svc.Reset("merchant-1")

	allowed, _ := svc.Allow(context.Background(), "merchant-1")
	if !allowed {
		t.Error("expected reset to allow new requests")
	}
}

func TestEmptyClientID(t *testing.T) {
	svc := NewService(nil)
	allowed, delay := svc.Allow(context.Background(), "")
	if !allowed {
		t.Errorf("expected empty client_id to be allowed, got delay %v", delay)
	}
}

func TestConcurrentSafety(t *testing.T) {
	svc := NewService(nil)
	done := make(chan struct{})
	for i := 0; i < 10; i++ {
		go func() {
			for j := 0; j < 5; j++ {
				svc.Allow(context.Background(), "shared-client")
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < 10; i++ {
		<-done
	}
}

func TestMerchantBasedTierIsolation(t *testing.T) {
	repos := repository.NewMockRepositories()
	merchantStd, _ := repos.Merchants.Create(context.Background(), "std-merchant", "", "Standard", nil, "standard")
	merchantPrem, _ := repos.Merchants.Create(context.Background(), "prem-merchant", "", "Premium", nil, "premium")
	_ = merchantStd
	_ = merchantPrem

	svc := NewService(repos)

	for i := 0; i < 200; i++ {
		allowed, _ := svc.Allow(context.Background(), "prem-merchant")
		if !allowed {
			t.Fatalf("premium burst 200 should be allowed, denied at %d", i+1)
		}
	}

	for i := 0; i < 20; i++ {
		allowed, _ := svc.Allow(context.Background(), "std-merchant")
		if !allowed {
			t.Fatalf("standard burst 20 should be allowed, denied at %d", i+1)
		}
	}
	allowed, _ := svc.Allow(context.Background(), "std-merchant")
	if allowed {
		t.Error("expected standard merchant to be throttled after burst of 20")
	}
}
