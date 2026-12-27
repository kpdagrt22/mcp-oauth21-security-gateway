package guardrails

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// calls counts how many of the calls go through.
func calls(l *Limiter, key string, count, requests, windowSeconds int) (allowed int, retryAfter time.Duration) {
	for range count {
		ok, wait := l.Allow(context.Background(), key, requests, windowSeconds)
		if ok {
			allowed++
		} else {
			retryAfter = wait
		}
	}
	return allowed, retryAfter
}

func TestLimiterBurstAndRefill(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		limiter := NewLimiter(nil, slog.New(slog.DiscardHandler))
		if allowed, wait := calls(limiter, "key", 5, 3, 60); allowed != 3 || wait != 20*time.Second {
			t.Fatalf("%d calls at once, then wait %s, want 3 and 20s", allowed, wait)
		}
		time.Sleep(19 * time.Second)
		if allowed, wait := calls(limiter, "key", 1, 3, 60); allowed != 0 || wait != time.Second {
			t.Fatalf("%d calls after 19s, then wait %s, want none and 1s", allowed, wait)
		}
		time.Sleep(time.Second)
		if allowed, _ := calls(limiter, "key", 5, 3, 60); allowed != 1 {
			t.Fatalf("%d calls after 20s, want 1", allowed)
		}
		time.Sleep(time.Hour)
		if allowed, _ := calls(limiter, "key", 5, 3, 60); allowed != 3 {
			t.Fatalf("%d calls after an hour, want 3", allowed)
		}
	})
}

func TestLimiterAllowsTheWholeBurst(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		for _, requests := range []int{1, 7, 1000, 100_000} { // 7 does not divide a second
			limiter := NewLimiter(nil, slog.New(slog.DiscardHandler))
			if allowed, _ := calls(limiter, "key", requests+1, requests, 1); allowed != requests {
				t.Errorf("%d calls at once, want %d", allowed, requests)
			}
		}
	})
}

func TestLimiterBuckets(t *testing.T) {
	t.Parallel()
	limiter := NewLimiter(nil, slog.New(slog.DiscardHandler))
	for _, test := range []struct {
		name, key string
		requests  int
		allowed   int
	}{
		{"first agent", RateLimitKey("tickets", "agent", "a", "tickets.read"), 1, 1},
		{"again", RateLimitKey("tickets", "agent", "a", "tickets.read"), 1, 0},
		{"second agent", RateLimitKey("tickets", "agent", "b", "tickets.read"), 1, 1},
		{"another tool", RateLimitKey("tickets", "agent", "a", "tickets.update"), 1, 1},
		{"names that look the same together", RateLimitKey("tickets", "agent", "a\",\"tickets", "read"), 1, 1},
		{"a tool for all agents", RateLimitKey("tickets", "tool", "a", "tickets.read"), 1, 1},
		{"the same with another agent", RateLimitKey("tickets", "tool", "b", "tickets.read"), 1, 0},
		{"the same tool of another MCP server", RateLimitKey("github", "tool", "b", "tickets.read"), 1, 1},
		{"a raised limit counts anew", RateLimitKey("tickets", "agent", "a", "tickets.read"), 2, 2},
	} {
		if allowed, _ := calls(limiter, test.key, 3, test.requests, 3600); allowed != test.allowed {
			t.Errorf("%s: %d calls, want %d", test.name, allowed, test.allowed)
		}
	}
	for _, bad := range []struct {
		key              string
		requests, window int
	}{{"", 1, 60}, {"key", 0, 60}, {"key", 1, 0}} {
		if allowed, wait := calls(limiter, bad.key, 1, bad.requests, bad.window); allowed != 0 || wait != time.Second {
			t.Errorf("%+v: %d calls, wait %s, want none and 1s", bad, allowed, wait)
		}
	}
}

func TestLimiterConcurrentBurst(t *testing.T) {
	t.Parallel()
	limiter := NewLimiter(nil, slog.New(slog.DiscardHandler))
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if ok, _ := limiter.Allow(context.Background(), "key", 5, 3600); ok {
				allowed.Add(1)
			}
		})
	}
	wg.Wait()
	if got := allowed.Load(); got != 5 {
		t.Fatalf("%d calls, want 5", got)
	}
}

// slowCounter stands for the database.
type slowCounter struct {
	delay time.Duration
	err   error
	level time.Duration // of the bucket, before the call
	asked int
}

func (c *slowCounter) CountCall(ctx context.Context, _ string, perCall, window time.Duration) (bool, time.Duration, error) {
	c.asked++
	select {
	case <-time.After(c.delay):
	case <-ctx.Done():
		return false, 0, ctx.Err()
	}
	if c.err != nil {
		return false, 0, c.err
	}
	if c.level+perCall > window {
		return false, c.level, nil
	}
	c.level += perCall
	return true, c.level, nil
}

// TestLimiterWithoutDatabase has a database that is slow or fails. The limit of the
// gateway itself still applies, and calls do not have to wait for the database.
func TestLimiterWithoutDatabase(t *testing.T) {
	t.Parallel()
	for name, broken := range map[string]slowCounter{
		"slow":  {delay: time.Minute},
		"fails": {err: errors.New("connection refused")},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var log bytes.Buffer
				counter := &slowCounter{level: 10 * time.Minute} // other gateways had one call of six
				limiter := NewLimiter(counter, slog.New(slog.NewTextHandler(&log, nil)))
				if allowed, _ := calls(limiter, "key", 2, 6, 3600); allowed != 2 || counter.asked != 2 {
					t.Fatalf("%d calls, asked %d times, want 2 and 2", allowed, counter.asked)
				}

				counter.delay, counter.err, counter.asked = broken.delay, broken.err, 0
				start := time.Now()
				if allowed, _ := calls(limiter, "key", 6, 6, 3600); allowed != 3 {
					t.Errorf("%d more calls without the database, want 3", allowed)
				}
				if waited := time.Since(start); waited > sharedCountTimeout || counter.asked != 1 || strings.Count(log.String(), "\n") != 1 {
					t.Errorf("waited %s, asked %d times, log = %s\nwant to ask once", waited, counter.asked, log.String())
				}

				// The database works again. Meanwhile, another gateway had calls too.
				counter.delay, counter.err, counter.asked = 0, nil, 0
				counter.level = time.Hour
				time.Sleep(sharedCountPause)
				if allowed, _ := calls(limiter, "another key", 3, 6, 3600); allowed != 0 || counter.asked != 1 {
					t.Errorf("%d calls, asked %d times, want none, and to ask once", allowed, counter.asked)
				}
			})
		})
	}
}

// busyCounter can only do one thing after the other, like a row in the database.
type busyCounter struct {
	slowCounter
	row chan struct{} // a mutex would stop the clock of synctest

	mu          sync.Mutex
	asking, max int
}

func newBusyCounter(delay time.Duration) *busyCounter {
	return &busyCounter{slowCounter: slowCounter{delay: delay}, row: make(chan struct{}, 1)}
}

func (c *busyCounter) CountCall(ctx context.Context, bucket string, perCall, window time.Duration) (bool, time.Duration, error) {
	c.mu.Lock()
	c.asking++
	c.max = max(c.max, c.asking)
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.asking--
		c.mu.Unlock()
	}()
	select {
	case c.row <- struct{}{}:
		defer func() { <-c.row }()
		return c.slowCounter.CountCall(ctx, bucket, perCall, window)
	case <-ctx.Done():
		return false, 0, ctx.Err()
	}
}

// An agent must not get out of the shared count by making many calls at once.
func TestLimiterBurstWithSharedCount(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		counter := newBusyCounter(5 * time.Millisecond)
		limiter := NewLimiter(counter, slog.New(slog.NewTextHandler(&log, nil)))
		var allowed atomic.Int64
		var group sync.WaitGroup
		for range 1000 {
			group.Go(func() {
				if ok, _ := limiter.Allow(t.Context(), "key", 30, 3600); ok {
					allowed.Add(1)
				}
			})
		}
		group.Wait()
		if allowed.Load() != 30 || log.Len() > 0 {
			t.Errorf("%d calls, want 30; log = %s", allowed.Load(), log.String())
		}
		// The ones that ask together do not know yet that the bucket is full.
		if counter.asked >= 30+sharedCountsAtOnce || counter.max != sharedCountsAtOnce {
			t.Errorf("asked %d times, %d at once", counter.asked, counter.max)
		}
	})
}

// One failure is one line in the log, and not one for each call.
func TestLimiterBurstWithoutDatabase(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		limiter := NewLimiter(newBusyCounter(time.Minute), slog.New(slog.NewTextHandler(&log, nil)))
		var allowed atomic.Int64
		var group sync.WaitGroup
		start := time.Now()
		for range 100 {
			group.Go(func() {
				if ok, _ := limiter.Allow(t.Context(), "key", 30, 3600); ok {
					allowed.Add(1)
				}
			})
		}
		group.Wait()
		if allowed.Load() != 30 || time.Since(start) > sharedCountTimeout || strings.Count(log.String(), "\n") != 1 {
			t.Errorf("%d calls after %s, want 30; log = %s", allowed.Load(), time.Since(start), log.String())
		}
	})
}

// An agent must not get out of the shared count by closing the connection.
func TestLimiterCountsCallsOfAgentsThatHaveGone(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	counter := &slowCounter{level: time.Hour}
	limiter := NewLimiter(counter, slog.New(slog.DiscardHandler))
	if allowed, _ := limiter.Allow(ctx, "key", 6, 3600); allowed || counter.asked != 1 {
		t.Errorf("allowed = %t, asked %d times, want to ask once and refuse", allowed, counter.asked)
	}
}
