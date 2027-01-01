package memory

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

func validAgentRegistration() store.AgentRegistration {
	return store.AgentRegistration{
		AgentID:             "support-triage",
		Owner:               "support-platform",
		Team:                "support",
		Environment:         "staging",
		AllowedConnectors:   []string{"tickets", "kb"},
		AllowedScopes:       []string{"mcp:tools:read", "mcp:tools:call"},
		Version:             "1.2.3",
		ImageDigest:         "sha256:" + strings.Repeat("a", 64),
		WorkloadIdentity:    "spiffe://example.test/ns/support/sa/support-triage",
		PublicKeyThumbprint: strings.Repeat("b", 43),
		ClientID:            "support-triage-client",
		Status:              store.AgentActive,
		ReviewExpiresAt:     time.Date(2027, 12, 31, 0, 0, 0, 0, time.UTC),
		RegisteredBy:        "alice",
		ApprovedBy:          "alice",
		Reason:              "initial registration",
	}
}

func TestAgentRegistryStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st := New()
	registration := validAgentRegistration()
	if _, err := st.GetAgent(ctx, registration.AgentID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetAgent(missing) error = %v, want ErrNotFound", err)
	}
	if err := st.PutAgent(ctx, registration); err != nil {
		t.Fatalf("PutAgent() error = %v", err)
	}
	got, err := st.GetAgent(ctx, registration.AgentID)
	if err != nil {
		t.Fatalf("GetAgent() error = %v", err)
	}
	if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() || got.Owner != registration.Owner || got.ImageDigest != registration.ImageDigest {
		t.Fatalf("GetAgent() = %+v", got)
	}
	createdAt := got.CreatedAt

	// Slices are cloned on both write and read.
	registration.AllowedScopes[0] = "mutated"
	got.AllowedScopes[0] = "mutated-again"
	check, err := st.GetAgent(ctx, registration.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	if check.AllowedScopes[0] != "mcp:tools:read" || check.AllowedConnectors[0] != "tickets" {
		t.Fatalf("GetAgent() returned aliased slices: %+v", check)
	}

	// Update keeps CreatedAt and replaces mutable fields.
	updated := check
	updated.Status = store.AgentSuspended
	updated.UpdatedAt = time.Time{}
	if err := st.PutAgent(ctx, updated); err != nil {
		t.Fatalf("PutAgent(update) error = %v", err)
	}
	after, err := st.GetAgent(ctx, updated.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	if !after.CreatedAt.Equal(createdAt) || after.Status != store.AgentSuspended {
		t.Fatalf("updated registration = %+v, want preserved CreatedAt and suspended", after)
	}

	second := validAgentRegistration()
	second.AgentID = "billing-agent"
	if err := st.PutAgent(ctx, second); err != nil {
		t.Fatal(err)
	}
	agents, err := st.ListAgents(ctx)
	if err != nil || len(agents) != 2 {
		t.Fatalf("ListAgents() = %d, %v, want 2", len(agents), err)
	}
	if agents[0].AgentID != "billing-agent" || agents[1].AgentID != "support-triage" {
		t.Errorf("ListAgents() order = %s, %s", agents[0].AgentID, agents[1].AgentID)
	}
}

func TestValidateAgentRegistration(t *testing.T) {
	t.Parallel()
	if err := store.ValidateAgentRegistration(validAgentRegistration()); err != nil {
		t.Fatalf("ValidateAgentRegistration(valid) error = %v", err)
	}
	for name, mutate := range map[string]func(*store.AgentRegistration){
		"bad agent id":         func(r *store.AgentRegistration) { r.AgentID = "Bad ID" },
		"missing owner":        func(r *store.AgentRegistration) { r.Owner = " " },
		"bad status":           func(r *store.AgentRegistration) { r.Status = "pending" },
		"bad digest prefix":    func(r *store.AgentRegistration) { r.ImageDigest = "md5:abc" },
		"bad digest length":    func(r *store.AgentRegistration) { r.ImageDigest = "sha256:abc" },
		"bad thumbprint":       func(r *store.AgentRegistration) { r.PublicKeyThumbprint = "short" },
		"empty scope entry":    func(r *store.AgentRegistration) { r.AllowedScopes = []string{""} },
		"duplicate scope":      func(r *store.AgentRegistration) { r.AllowedScopes = []string{"a", "a"} },
		"whitespace connector": func(r *store.AgentRegistration) { r.AllowedConnectors = []string{"a b"} },
	} {
		registration := validAgentRegistration()
		mutate(&registration)
		if err := store.ValidateAgentRegistration(registration); err == nil {
			t.Errorf("%s: ValidateAgentRegistration() error = nil", name)
		}
	}
}
