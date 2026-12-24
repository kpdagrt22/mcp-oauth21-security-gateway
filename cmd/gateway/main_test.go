package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckPolicyCLI(t *testing.T) {
	t.Setenv("GATEWAY_ENV", "invalid")
	t.Setenv("GATEWAY_DATABASE_URL", "not-a-database-url")
	dir := t.TempDir()
	invalid := filepath.Join(dir, "invalid.json")
	if err := os.WriteFile(invalid, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name      string
		path      string
		wantCode  int
		wantError string
	}{
		{"valid", "../../configs/policy.example.json", 0, ""},
		{"invalid", invalid, 1, "policy:"},
		{"missing", filepath.Join(dir, "missing.json"), 1, "policy: read"},
		{"empty", "", 1, "policy: path is required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			// The executable is this test binary and the argument is a local fixture,
			// not an external command or shell input.
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCLIProcess$", "--", "-check-policy="+tt.path) //nolint:gosec
			cmd.Env = append(os.Environ(), "GATEWAY_TEST_CLI_PROCESS=1")
			out, err := cmd.CombinedOutput()
			code := 0
			if err != nil {
				exitErr, ok := err.(*exec.ExitError)
				if !ok {
					t.Fatal(err)
				}
				code = exitErr.ExitCode()
			}
			if code != tt.wantCode || !strings.Contains(string(out), tt.wantError) {
				t.Fatalf("exit %d, output %q; want exit %d and %q", code, out, tt.wantCode, tt.wantError)
			}
		})
	}
}

// TestCLIProcess invokes the real entry point in a subprocess so os.Exit and
// flag parsing are exercised without affecting the parent test process.
func TestCLIProcess(t *testing.T) {
	if os.Getenv("GATEWAY_TEST_CLI_PROCESS") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append([]string{os.Args[0]}, os.Args[i+1:]...)
			break
		}
	}
	main()
	os.Exit(0)
}
