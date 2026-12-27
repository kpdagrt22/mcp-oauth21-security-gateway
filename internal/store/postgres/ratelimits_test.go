package postgres

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
)

func openTestStore(t testing.TB, ctx context.Context) *Store {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_DATABASE_URL is not set")
	}
	st, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

// TestLimitersShareOneCount has two gateways that get many calls at the same time.
func TestLimitersShareOneCount(t *testing.T) {
	ctx := context.Background()
	first, second := openTestStore(t, ctx), openTestStore(t, ctx)
	if err := errors.Join(first.MigrateDown(ctx), first.MigrateUp(ctx)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.MigrateDown(ctx) }()

	logger := slog.New(slog.NewTextHandler(t.Output(), nil))
	limiters := []*guardrails.Limiter{guardrails.NewLimiter(first, logger), guardrails.NewLimiter(second, logger)}
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			ok, wait := limiters[i%2].Allow(ctx, "key", 30, 3600)
			if ok {
				allowed.Add(1)
			} else if wait > 2*time.Minute { // one call each 2 minutes
				t.Errorf("wait %s", wait)
			}
		})
	}
	wg.Wait()
	if got := allowed.Load(); got != 30 {
		t.Errorf("%d calls, want 30", got)
	}

	// The bucket drains, also if no gateway is there.
	if _, err := first.pool.Exec(ctx, `UPDATE rate_limits SET empty_at = empty_at - interval '5 minutes'`); err != nil {
		t.Fatal(err)
	}
	restarted := guardrails.NewLimiter(second, logger)
	for i := range 4 {
		if ok, _ := restarted.Allow(ctx, "key", 30, 3600); ok != (i < 2) {
			t.Errorf("call %d after 5 minutes: allowed = %t, want 2 calls", i+1, ok)
		}
	}
}

// BenchmarkCountCall shows how long a call waits for its count.
func BenchmarkCountCall(b *testing.B) {
	ctx := context.Background()
	st := openTestStore(b, ctx)
	if err := errors.Join(st.MigrateDown(ctx), st.MigrateUp(ctx)); err != nil {
		b.Fatal(err)
	}
	defer func() { _ = st.MigrateDown(ctx) }()
	b.Run("one after the other", func(b *testing.B) {
		for b.Loop() {
			if _, _, err := st.CountCall(ctx, "key", time.Microsecond, time.Hour); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("many at once", func(b *testing.B) {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				if _, _, err := st.CountCall(ctx, "key", time.Microsecond, time.Hour); err != nil {
					b.Error(err)
				}
			}
		})
	})
}
