package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestTimeFlag(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for value, want := range map[string]time.Time{
		"24h":                       now.Add(-24 * time.Hour),
		"2026-12-01T08:30:00Z":      time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC),
		"2026-12-01T08:30:00+05:30": time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC),
	} {
		var got time.Time
		if err := timeFlag(&got, now)(value); err != nil || !got.Equal(want) {
			t.Errorf("timeFlag(%q) = %s, %v, want %s", value, got, err, want)
		}
	}
	var got time.Time
	if err := timeFlag(&got, now)("yesterday"); err == nil {
		t.Error("timeFlag(yesterday) error = nil")
	}
}

func TestAuditCommandRefusesBadInput(t *testing.T) {
	const kek = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	tests := []struct {
		name, databaseURL, kek string
		args                   []string
		want                   string
	}{
		{"no database", "", kek, nil, "GATEWAY_DATABASE_URL and an audit key (GATEWAY_TRACE_KEK or GATEWAY_TRACE_KMS_KEY) are required"},
		{"no key", "postgres://localhost/gateway", "", nil, "GATEWAY_DATABASE_URL and an audit key (GATEWAY_TRACE_KEK or GATEWAY_TRACE_KMS_KEY) are required"},
		{"extra argument", "postgres://localhost/gateway", kek, []string{"24h"}, `unexpected argument "24h"`},
		{"filter with -verify", "postgres://localhost/gateway", kek, []string{"-verify", "-agent", "x"}, "cannot be combined with a filter"},
		{"-log without -verify", "postgres://localhost/gateway", kek, []string{"-log", "x"}, "-log needs -verify"},
		{"no audit lines in the log", "postgres://localhost/gateway", kek, []string{"-verify", "-log", "audit_test.go"}, "has no audit lines"},
		{"no log", "postgres://localhost/gateway", kek, []string{"-verify", "-log", "missing.log"}, "missing.log"},
		{"bad time", "postgres://localhost/gateway", kek, []string{"-since", "yesterday"}, "use a duration such as 24h"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GATEWAY_DATABASE_URL", tt.databaseURL)
			t.Setenv("GATEWAY_TRACE_KEK", tt.kek)
			var stdout, stderr bytes.Buffer
			err := auditCommand(tt.args, &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
			if stdout.Len() > 0 {
				t.Errorf("stdout = %q, want nothing", stdout.String())
			}
		})
	}
}
