package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/attestation"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

func TestMCPAuditIncludesAgentRegistryMetadata(t *testing.T) {
	t.Parallel()
	env := newMCPTestEnv(t, nil, 1<<20, nil)
	registration := store.AgentRegistration{
		AgentID:     "support-triage",
		Owner:       "support-platform",
		Environment: "test",
		Version:     "2.1.0",
		ImageDigest: "sha256:" + strings.Repeat("b", 64),
		ClientID:    "support-triage-client",
		Status:      store.AgentActive,
	}
	if err := env.store.PutAgent(context.Background(), registration); err != nil {
		t.Fatal(err)
	}
	env.proxy().Auth.WithAgentRegistry(env.store, true, []string{attestation.EvidenceClientID}, env.audit)

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","arguments":{"tenant":"acme-dev"}}}`
	rec := env.post(t, env.token(t, nil), body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %q", rec.Code, rec.Body.String())
	}
	events := env.eventsByType(t, "mcp.tool.completed")
	if len(events) != 1 {
		t.Fatalf("mcp.tool.completed events = %d, want 1", len(events))
	}
	trace, ok := events[0]["trace"].(map[string]any)
	if !ok {
		t.Fatalf("trace = %#v", events[0]["trace"])
	}
	if trace["agent_version"] != "2.1.0" || trace["agent_image_digest"] != registration.ImageDigest ||
		trace["agent_status"] != "active" || trace["agent_owner"] != "support-platform" {
		t.Errorf("audit trace registry fields = %v", trace)
	}
	verified, ok := trace["agent_attestation"].([]any)
	if !ok || len(verified) != 1 || verified[0] != "client_id" {
		t.Errorf("agent_attestation = %#v, want [client_id]", trace["agent_attestation"])
	}

	// An unregistered/altered agent is rejected before policy evaluation and audited.
	env2 := newMCPTestEnv(t, nil, 1<<20, nil)
	env2.proxy().Auth.WithAgentRegistry(env2.store, true, []string{attestation.EvidenceClientID}, env2.audit)
	rec = env2.post(t, env2.token(t, nil), body)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unregistered agent status = %d, want 401; body = %q", rec.Code, rec.Body.String())
	}
	events = env2.eventsByType(t, "mcp.agent.denied")
	if len(events) != 1 {
		t.Fatalf("mcp.agent.denied events = %d, want 1", len(events))
	}
	trace, _ = events[0]["trace"].(map[string]any)
	if trace["reason"] != "not_registered" {
		t.Errorf("audit reason = %v, want not_registered", trace["reason"])
	}
}
