package guardrails

import (
	"math"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Limiter maintains independent token buckets keyed by agent/tool scope.
type Limiter struct {
	mu      sync.Mutex
	entries map[string]*rate.Limiter
	now     func() time.Time
}

// NewLimiter creates a token-bucket limiter using the system clock.
func NewLimiter() *Limiter {
	return NewLimiterWithClock(time.Now)
}

// NewLimiterWithClock creates a limiter with an injectable clock for tests.
func NewLimiterWithClock(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{
		entries: make(map[string]*rate.Limiter),
		now:     now,
	}
}

// Allow consumes one token for key. Each key has a bucket refilled at
// requests/windowSeconds with a burst equal to requests. When denied,
// retryAfter is rounded up to a whole second with a minimum of one second.
func (l *Limiter) Allow(key string, requests, windowSeconds int) (allowed bool, retryAfter time.Duration) {
	if key == "" || requests <= 0 || windowSeconds <= 0 {
		return false, time.Second
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	limiter, ok := l.entries[key]
	if !ok {
		limit := rate.Limit(float64(requests) / float64(windowSeconds))
		limiter = rate.NewLimiter(limit, requests)
		l.entries[key] = limiter
	}

	now := l.now()
	reservation := limiter.ReserveN(now, 1)
	if !reservation.OK() {
		return false, time.Duration(windowSeconds) * time.Second
	}
	delay := reservation.DelayFrom(now)
	if delay > 0 {
		reservation.CancelAt(now)
		seconds := int(math.Ceil(delay.Seconds()))
		if seconds < 1 {
			seconds = 1
		}
		return false, time.Duration(seconds) * time.Second
	}
	return true, 0
}

// RateLimitKey builds a bucket key for the configured policy scope.
func RateLimitKey(scope, agentID, toolName string) string {
	if scope == "tool" {
		return "tool\x00" + toolName
	}
	return "agent\x00" + agentID + "\x00" + toolName
}
