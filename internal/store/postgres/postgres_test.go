package postgres

import (
	"runtime"
	"testing"
)

func TestConnections(t *testing.T) {
	t.Parallel()
	for dsn, want := range map[string]int32{
		"postgres://u:p@db.example.test/gateway":                   max(minConnections, int32(runtime.NumCPU())), //nolint:gosec // G115: not that many.
		"postgres://u:p@db.example.test/gateway?pool_max_conns=3":  3,
		"postgres://u:p@db.example.test/gateway?pool_max_conns=40": 40,
		"host=db.example.test pool_max_conns=2":                    2,
	} {
		cfg, err := poolConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.MaxConns != want {
			t.Errorf("%s: %d connections, want %d", dsn, cfg.MaxConns, want)
		}
	}
	if _, err := poolConfig("postgres://%"); err == nil {
		t.Error("a malformed URL is accepted")
	}
}
