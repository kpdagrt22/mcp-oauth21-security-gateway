package main

import (
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGatewaysShareRateLimits calls one gateway and then the other one, like an agent
// behind a load balancer. The limit is 5 calls for both together.
func TestGatewaysShareRateLimits(t *testing.T) {
	example, err := os.ReadFile("../../configs/policy.example.json")
	if err != nil {
		t.Fatal(err)
	}
	before, rest, _ := strings.Cut(string(example), `"rateLimit": {`) // of tickets.read, the first tool
	_, after, found := strings.Cut(rest, "}")
	limited := before + `"rateLimit": {"requests": 5, "windowSeconds": 3600, "scope": "agent"}` + after
	path := filepath.Join(t.TempDir(), "policy.json")
	//nolint:gosec // The path is a new folder of the test.
	if err := os.WriteFile(path, []byte(limited), 0o600); err != nil || !found {
		t.Fatalf("write policy: %v, limit found = %t", err, found)
	}

	one := startTestGatewayWith(t, map[string]string{
		"GATEWAY_POLICY_PATH":     path,
		"GATEWAY_JWT_PRIVATE_KEY": base64.RawURLEncoding.EncodeToString(make([]byte, 32)), // the same for all gateways
	})
	startNext := func() *testGateway {
		t.Helper()
		address := freeAddress(t)
		next := &testGateway{t: t, url: "http://" + address}
		next.start(address)
		return next
	}
	two := startNext()
	tokens := one.signIn()
	for i := range 8 {
		want := http.StatusOK
		if i >= 5 {
			want = http.StatusTooManyRequests
		}
		if got := []*testGateway{one, two}[i%2].callTool(tokens); got != want {
			t.Errorf("call %d = %d, want %d", i+1, got, want)
		}
	}
	// A gateway that starts later knows the calls of before.
	if got := startNext().callTool(tokens); got != http.StatusTooManyRequests {
		t.Errorf("call of a new gateway = %d, want 429", got)
	}
}
