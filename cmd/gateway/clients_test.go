package main

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/server"
)

func TestResolveClients(t *testing.T) {
	agents, err := policy.LoadFile("../../configs/policy.example.json")
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct{ clients, want string }{
		"empty":             {"", ""},
		"agent in policy":   {`[{"client_id":"https://client.example.test/c","agent":"support-triage"}]`, ""},
		"agent not in it":   {`[{"client_id":"https://client.example.test/c","agent":"nobody"}]`, `agent "nobody", which is not in the policy`},
		"not a web address": {`[{"client_id":"claude-code","agent":"support-triage"}]`, "GATEWAY_CLIENTS"},
	} {
		_, err := resolveClients(config.Config{Clients: test.clients}, []server.MCPServer{{Policy: agents}}, slog.Default())
		if (err == nil) != (test.want == "") || err != nil && !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error = %v, want %q", name, err, test.want)
		}
	}
}
