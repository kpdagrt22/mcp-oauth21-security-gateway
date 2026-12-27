package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestArchiveCommandRefusesBadInput(t *testing.T) {
	const database, kek = "postgres://localhost/gateway", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, tt := range []struct {
		name, databaseURL string
		args              []string
		want              string
	}{
		{"nothing to do", database, nil, "use either -before or -remove"},
		{"both at once", database, []string{"-before", "2160h", "-remove", "x"}, "use either -before or -remove"},
		{"bad time", database, []string{"-before", "last month"}, "use a duration such as 24h"},
		{"extra argument", database, []string{"-before", "2160h", "x"}, `unexpected argument "x"`},
		{"no database", "", []string{"-remove", "x"}, "GATEWAY_DATABASE_URL and an audit key (GATEWAY_TRACE_KEK or GATEWAY_TRACE_KMS_KEY) are required"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GATEWAY_DATABASE_URL", tt.databaseURL)
			t.Setenv("GATEWAY_TRACE_KEK", kek)
			var stdout, stderr bytes.Buffer
			if err := archiveCommand(tt.args, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want %q", err, tt.want)
			}
			if stdout.Len() > 0 {
				t.Errorf("stdout = %q, want nothing", stdout.String())
			}
		})
	}
}

// TestAuditCommandReadsArchiveWithoutDatabase is what an auditor does.
func TestAuditCommandReadsArchiveWithoutDatabase(t *testing.T) {
	t.Setenv("GATEWAY_DATABASE_URL", "")
	t.Setenv("GATEWAY_TRACE_KEK", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	run := func(args ...string) error {
		t.Helper()
		var stdout, stderr bytes.Buffer
		return auditCommand(args, &stdout, &stderr)
	}
	file := filepath.Join(t.TempDir(), "archive.jsonl")
	// Without records. The checksum is the one of the first line.
	start := `{"archive":"mcp-gateway-audit","version":1,"before":"2026-12-01T00:00:00Z"}` + "\n"
	sum := sha256.Sum256([]byte(start))
	end := `{"records":0,"sha256":"SUM"}` + "\n"
	if err := os.WriteFile(file, []byte(start+strings.Replace(end, "SUM", hex.EncodeToString(sum[:]), 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run("-archive", file); err != nil {
		t.Errorf("audit -archive: %v", err)
	}
	if err := os.WriteFile(file, []byte(start), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run("-archive", file); err == nil || !strings.Contains(err.Error(), "not complete") {
		t.Errorf("audit -archive with a part of the file: %v", err)
	}
	if err := run("-archive", file, "-verify"); err == nil || !strings.Contains(err.Error(), "GATEWAY_DATABASE_URL") {
		t.Errorf("audit -archive -verify without a database: %v", err)
	}
	if err := run("-verify", "-log", "-", "-archive", "-"); err == nil || !strings.Contains(err.Error(), "only one of") {
		t.Errorf("audit with standard input for two files: %v", err)
	}
}
