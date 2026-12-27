package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// CountCall adds a call to a bucket that all gateways share, if there is room for it. Only
// the clock of the database counts. See guardrails.SharedCounter.
func (s *Store) CountCall(ctx context.Context, bucket string, perCall, window time.Duration) (allowed bool, level time.Duration, err error) {
	err = s.pool.QueryRow(ctx, `
		INSERT INTO rate_limits AS known (bucket, empty_at)
		VALUES ($1, clock_timestamp() + $2)
		ON CONFLICT (bucket) DO UPDATE
			SET empty_at = greatest(known.empty_at, clock_timestamp()) + $2
			WHERE greatest(known.empty_at, clock_timestamp()) + $2 <= clock_timestamp() + $3
		RETURNING empty_at - clock_timestamp()`, bucket, perCall, window).Scan(&level)
	if err == nil {
		return true, level, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, 0, fmt.Errorf("count call: %w", err)
	}
	err = s.pool.QueryRow(ctx, `SELECT empty_at - clock_timestamp() FROM rate_limits WHERE bucket = $1`, bucket).Scan(&level)
	if err != nil {
		return false, 0, fmt.Errorf("read rate limit: %w", err)
	}
	return false, level, nil
}
