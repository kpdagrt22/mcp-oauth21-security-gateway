package guardrails

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLimiterBurstAndRefill(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	limiter := NewLimiterWithClock(func() time.Time { return now })

	key := RateLimitKey("agent", "support-triage", "tickets.read")
	for i := 0; i < 2; i++ {
		allowed, retryAfter := limiter.Allow(key, 2, 1)
		if !allowed || retryAfter != 0 {
			t.Fatalf("Allow() call %d = %v, %s, want allowed", i+1, allowed, retryAfter)
		}
	}
	allowed, retryAfter := limiter.Allow(key, 2, 1)
	if allowed {
		t.Fatal("Allow() third call = true, want rate limited")
	}
	if retryAfter < time.Second || retryAfter > 2*time.Second {
		t.Fatalf("RetryAfter = %s, want between 1s and 2s", retryAfter)
	}

	now = now.Add(time.Second)
	allowed, retryAfter = limiter.Allow(key, 2, 1)
	if !allowed || retryAfter != 0 {
		t.Fatalf("Allow() after refill = %v, %s, want allowed", allowed, retryAfter)
	}
}

func TestLimiterIsolationAndScopes(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	limiter := NewLimiterWithClock(func() time.Time { return now })

	agentA := RateLimitKey("agent", "agent-a", "tickets.read")
	agentB := RateLimitKey("agent", "agent-b", "tickets.read")
	if agentA == agentB {
		t.Fatal("per-agent keys must differ")
	}
	if allowed, _ := limiter.Allow(agentA, 1, 60); !allowed {
		t.Fatal("agent-a first call denied")
	}
	if allowed, _ := limiter.Allow(agentA, 1, 60); allowed {
		t.Fatal("agent-a second call allowed")
	}
	if allowed, _ := limiter.Allow(agentB, 1, 60); !allowed {
		t.Fatal("agent-b should have an independent bucket")
	}

	toolA := RateLimitKey("tool", "agent-a", "billing.refund")
	toolB := RateLimitKey("tool", "agent-b", "billing.refund")
	if toolA != toolB {
		t.Fatalf("tool-scoped keys differ: %q != %q", toolA, toolB)
	}
	if allowed, _ := limiter.Allow(toolA, 1, 60); !allowed {
		t.Fatal("tool first call denied")
	}
	if allowed, _ := limiter.Allow(toolB, 1, 60); allowed {
		t.Fatal("tool-scoped bucket should be shared across agents")
	}
}

func TestLimiterInvalidInputsAndDefaults(t *testing.T) {
	t.Parallel()

	limiter := NewLimiter()
	if limiter == nil {
		t.Fatal("NewLimiter() = nil")
	}
	if allowed, retry := limiter.Allow("", 1, 60); allowed || retry != time.Second {
		t.Fatalf("Allow(empty key) = %v, %s, want false,1s", allowed, retry)
	}
	if allowed, _ := limiter.Allow("key", 0, 60); allowed {
		t.Fatal("Allow(requests=0) = true, want false")
	}
	if allowed, _ := limiter.Allow("key", 1, 0); allowed {
		t.Fatal("Allow(window=0) = true, want false")
	}
	fallback := NewLimiterWithClock(nil)
	if allowed, _ := fallback.Allow("key", 1, 60); !allowed {
		t.Fatal("NewLimiterWithClock(nil) should fall back to time.Now")
	}
}

func TestLimiterConcurrentBurst(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	limiter := NewLimiterWithClock(func() time.Time { return fixedNow })
	const burst = 5
	var allowedCount atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if allowed, _ := limiter.Allow("shared", burst, 60); allowed {
				allowedCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowedCount.Load(); got != burst {
		t.Fatalf("allowed calls = %d, want exactly burst %d", got, burst)
	}
}
