package guardrails

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

const (
	// A call does not wait longer for the shared count.
	sharedCountTimeout = 250 * time.Millisecond
	// After a failure, the calls in this time do not even ask for it.
	sharedCountPause = 5 * time.Second
	// So many calls ask for the count of the same bucket at once. They wait for each other
	// in the database anyway, and other calls need its connections too.
	sharedCountsAtOnce = 4
)

// Limiter limits the calls of each key. A key has a bucket: each call pours the same
// amount in, and the bucket drains all the time. So an agent can make all its calls at
// once, and then one more whenever there is room again.
type Limiter struct {
	shared SharedCounter
	logger *slog.Logger

	mu         sync.Mutex
	emptyAt    map[string]time.Time     // when the bucket of a key would be empty
	turns      map[string]chan struct{} // has a value for each call that asks for a bucket
	pauseUntil time.Time                // nobody asks for the shared count before
}

// SharedCounter has the buckets of all gateways together.
type SharedCounter interface {
	// CountCall adds a call that takes perCall to drain, if the bucket then drains
	// within window. Level is how long the bucket now takes to drain, in both cases.
	CountCall(ctx context.Context, bucket string, perCall, window time.Duration) (allowed bool, level time.Duration, err error)
}

// NewLimiter creates a limiter. Without a shared counter, it counts only the calls of
// this gateway.
func NewLimiter(shared SharedCounter, logger *slog.Logger) *Limiter {
	return &Limiter{shared: shared, logger: logger, emptyAt: make(map[string]time.Time), turns: make(map[string]chan struct{})}
}

// Allow counts a call if the limit allows it. Otherwise, it returns how long to wait, in
// whole seconds.
func (l *Limiter) Allow(ctx context.Context, key string, requests, windowSeconds int) (allowed bool, retryAfter time.Duration) {
	if key == "" || requests <= 0 || windowSeconds <= 0 {
		return false, time.Second
	}
	// Another limit is another bucket. Otherwise, a full bucket would still count after
	// somebody has raised the limit.
	bucket := fmt.Sprintf("%s %d/%ds", key, requests, windowSeconds)
	window := time.Duration(windowSeconds) * time.Second
	perCall := (window / time.Duration(requests)).Truncate(time.Microsecond) // as exact as PostgreSQL

	allowed, level := l.count(ctx, bucket, perCall, window)
	if allowed {
		return true, 0
	}
	wait := level + perCall - window
	return false, max(time.Second, (wait + time.Second - 1).Truncate(time.Second))
}

func (l *Limiter) count(ctx context.Context, bucket string, perCall, window time.Duration) (allowed bool, level time.Duration) {
	if allowed, level, done := l.countHere(bucket, perCall, window); done {
		return allowed, level
	}
	// Not the end of the request: an agent could close the connection to get the pause.
	countCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sharedCountTimeout)
	defer cancel()
	l.mu.Lock()
	turns := l.turns[bucket]
	if turns == nil {
		turns = make(chan struct{}, sharedCountsAtOnce)
		l.turns[bucket] = turns
	}
	l.mu.Unlock()

	var err error
	select {
	case turns <- struct{}{}:
		defer func() { <-turns }()
		// The calls before this one may have filled the bucket.
		if allowed, level, done := l.countHere(bucket, perCall, window); done {
			return allowed, level
		}
		now := time.Now()
		if allowed, level, err = l.shared.CountCall(countCtx, bucket, perCall, window); err == nil {
			l.mu.Lock()
			defer l.mu.Unlock()
			if known := l.level(bucket, now); level > known {
				l.emptyAt[bucket] = now.Add(level)
			}
			return allowed, level
		}
	case <-countCtx.Done():
		err = countCtx.Err()
	}
	l.pause(ctx, err)
	allowed, level, _ = l.countHere(bucket, perCall, window)
	return allowed, level
}

// countHere decides without the shared count, if this gateway already knows that the
// bucket is full, or if there is no shared count now.
func (l *Limiter) countHere(bucket string, perCall, window time.Duration) (allowed bool, level time.Duration, done bool) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	level = l.level(bucket, now)
	if level+perCall > window {
		return false, level, true
	}
	if l.shared == nil || now.Before(l.pauseUntil) {
		l.emptyAt[bucket] = now.Add(level + perCall)
		return true, level + perCall, true
	}
	return false, level, false
}

// level needs the lock.
func (l *Limiter) level(bucket string, now time.Time) time.Duration {
	return max(0, l.emptyAt[bucket].Sub(now))
}

func (l *Limiter) pause(ctx context.Context, cause error) {
	now := time.Now()
	l.mu.Lock()
	known := now.Before(l.pauseUntil)
	l.pauseUntil = now.Add(sharedCountPause)
	l.mu.Unlock()
	if known {
		return // other calls have failed at the same time
	}
	l.logger.WarnContext(ctx, "the database does not count the calls for the rate limits, so each gateway counts only its own for now", "error", cause)
}

// RateLimitKey names the bucket for the scope in the policy. The address is the one of
// the MCP server: another one can have a tool with the same name.
func RateLimitKey(address, scope, agentID, toolName string) string {
	names := []string{address, "agent", agentID, toolName}
	if scope == "tool" {
		names = []string{address, "tool", toolName}
	}
	key, _ := json.Marshal(names) // strings always work
	return string(key)
}
