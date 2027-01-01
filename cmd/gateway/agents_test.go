package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/postgres"
)

func TestAgentsCommandValidation(t *testing.T) {
	for name, test := range map[string]struct {
		args []string
		want string
	}{
		"both modes":      {args: []string{"-register", "-update", "-agent", "a", "-approved-by", "x"}, want: "either -register or -update"},
		"missing agent":   {args: []string{"-register", "-approved-by", "x"}, want: "-agent is required"},
		"missing approve": {args: []string{"-register", "-agent", "agent-1"}, want: "-approved-by is required"},
		"list flag":       {args: []string{"-status", "active"}, want: "needs -register or -update"},
		"extra argument":  {args: []string{"unexpected"}, want: "unexpected argument"},
	} {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			err := agentsCommand(test.args, &stdout, &stderr)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("agentsCommand() error = %v, want %q", err, test.want)
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
		})
	}
}

func TestAgentHelpers(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		"2027-12-31":           "2028-01-01T00:00:00Z",
		"2027-06-01T12:30:00Z": "2027-06-01T12:30:00Z",
		"":                     "0001-01-01T00:00:00Z",
	} {
		got, err := parseReviewDeadline(raw)
		if err != nil || got.UTC().Format(time.RFC3339) != want {
			t.Errorf("parseReviewDeadline(%q) = %s, %v, want %s", raw, got.UTC().Format(time.RFC3339), err, want)
		}
	}
	if _, err := parseReviewDeadline("tomorrow"); err == nil {
		t.Error("parseReviewDeadline(tomorrow) error = nil")
	}
	values, err := listFromCSV(" a, b ,c ")
	if err != nil || strings.Join(values, ",") != "a,b,c" {
		t.Errorf("listFromCSV() = %v, %v", values, err)
	}
	if values, err := listFromCSV(" "); err != nil || values != nil {
		t.Errorf("listFromCSV(empty) = %v, %v", values, err)
	}
	if _, err := listFromCSV("a,,b"); err == nil {
		t.Error("listFromCSV(a,,b) error = nil")
	}
	before := store.AgentRegistration{AgentID: "a", Owner: "owner", Status: store.AgentActive, Version: "1"}
	after := before
	after.Status = store.AgentSuspended
	after.Version = "2"
	changes := agentChanges(before, after)
	if strings.Join(changes, ",") != "version,status" {
		t.Errorf("agentChanges() = %v", changes)
	}
}

func TestAgentsCommandLifecycle(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	const schema = "agents_command_test"
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE`)
		_ = admin.Close(ctx)
	})
	if _, err := admin.Exec(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE; CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	schemaDSN := dsn + "&search_path=" + schema
	st, err := postgres.Open(ctx, schemaDSN)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.MigrateUp(ctx); err != nil {
		st.Close()
		t.Fatal(err)
	}
	st.Close()

	t.Setenv("GATEWAY_ENV", "test")
	t.Setenv("GATEWAY_DATABASE_URL", schemaDSN)
	t.Setenv("GATEWAY_TRACE_KEK", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	t.Setenv("GATEWAY_TRACE_KEY_ID", "agents-test-key")
	run := func(args ...string) (string, error) {
		var stdout, stderr bytes.Buffer
		err := agentsCommand(args, &stdout, &stderr)
		return stdout.String(), err
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	out, err := run("-register", "-agent", "support-triage", "-owner", "support-platform",
		"-team", "support", "-environment", "test", "-version", "1.2.3", "-image-digest", digest,
		"-workload-identity", "spiffe://example.test/ns/support/sa/support-triage", "-client", "test-client",
		"-allowed-scopes", "mcp:tools:read,mcp:tools:call", "-allowed-connectors", "tickets,kb",
		"-review-by", "2027-12-31", "-approved-by", "alice", "-reason", "initial registration")
	if err != nil {
		t.Fatalf("register error = %v", err)
	}
	if !strings.Contains(out, "support-triage") {
		t.Errorf("register output = %q", out)
	}

	persistence, recorder, err := openAuditTrail(ctx, nil)
	if err != nil {
		t.Fatalf("openAuditTrail() error = %v", err)
	}
	defer persistence.Close()

	registration, err := persistence.GetAgent(ctx, "support-triage")
	if err != nil {
		t.Fatalf("GetAgent() error = %v", err)
	}
	if registration.Owner != "support-platform" || registration.Version != "1.2.3" || registration.ImageDigest != digest ||
		registration.ClientID != "test-client" || registration.ApprovedBy != "alice" ||
		strings.Join(registration.AllowedScopes, ",") != "mcp:tools:read,mcp:tools:call" ||
		!registration.ReviewExpiresAt.Equal(time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)) ||
		registration.CreatedAt.IsZero() || registration.UpdatedAt.IsZero() {
		t.Fatalf("stored registration = %+v", registration)
	}
	eventsByType := func(eventType string) []map[string]any {
		t.Helper()
		var out []map[string]any
		if err := persistence.ListAuditEvents(ctx, store.AuditFilter{EventType: eventType}, func(event store.AuditEvent) error {
			plaintext, err := recorder.Decrypt(ctx, event)
			if err != nil {
				return err
			}
			var payload map[string]any
			if err := json.Unmarshal(plaintext, &payload); err != nil {
				return err
			}
			out = append(out, payload)
			return nil
		}); err != nil {
			t.Fatalf("ListAuditEvents(%s) error = %v", eventType, err)
		}
		return out
	}
	registered := eventsByType("agent.registered")
	if len(registered) != 1 {
		t.Fatalf("agent.registered events = %d, want 1", len(registered))
	}
	registeredTrace, _ := registered[0]["trace"].(map[string]any)
	if registeredTrace["approved_by"] != "alice" || registeredTrace["version"] != "1.2.3" || registeredTrace["image_digest"] != digest {
		t.Errorf("agent.registered trace = %v", registeredTrace)
	}

	// Duplicate registration is refused without changing the row.
	if _, err := run("-register", "-agent", "support-triage", "-owner", "other", "-approved-by", "bob"); err == nil || !strings.Contains(err.Error(), "already registered") {
		t.Errorf("duplicate register error = %v", err)
	}

	// Suspend with partial update.
	if _, err := run("-update", "-agent", "support-triage", "-status", "suspended", "-approved-by", "bob", "-reason", "investigation"); err != nil {
		t.Fatalf("suspend error = %v", err)
	}
	suspended, err := persistence.GetAgent(ctx, "support-triage")
	if err != nil || suspended.Status != store.AgentSuspended || suspended.Owner != "support-platform" || suspended.UpdatedAt.Before(registration.UpdatedAt) {
		t.Fatalf("suspended registration = %+v, %v", suspended, err)
	}
	if events := eventsByType("agent.suspended"); len(events) != 1 {
		t.Fatalf("agent.suspended events = %d, want 1", len(events))
	}

	// Version change keeps status, records fields, and event agent.updated.
	if _, err := run("-update", "-agent", "support-triage", "-version", "1.2.4", "-approved-by", "bob", "-reason", "new build"); err != nil {
		t.Fatalf("version update error = %v", err)
	}
	updated, err := persistence.GetAgent(ctx, "support-triage")
	if err != nil || updated.Version != "1.2.4" || updated.Status != store.AgentSuspended {
		t.Fatalf("version update = %+v, %v", updated, err)
	}
	updatedEvents := eventsByType("agent.updated")
	if len(updatedEvents) != 1 {
		t.Fatalf("agent.updated events = %d, want 1", len(updatedEvents))
	}
	updatedTrace, _ := updatedEvents[0]["trace"].(map[string]any)
	changes, _ := updatedTrace["changes"].([]any)
	if len(changes) != 2 || changes[0] != "version" || changes[1] != "reason" {
		t.Errorf("agent.updated changes = %v, want [version reason]", updatedTrace["changes"])
	}

	// Nobody can update an unregistered agent; invalid digests are refused.
	if _, err := run("-update", "-agent", "missing-agent", "-status", "suspended", "-approved-by", "bob"); err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Errorf("missing update error = %v", err)
	}
	if _, err := run("-update", "-agent", "support-triage", "-image-digest", "sha256:bad", "-approved-by", "bob"); err == nil || !strings.Contains(err.Error(), "image_digest") {
		t.Errorf("bad digest error = %v", err)
	}

	// List in JSON.
	out, err = run("-json")
	if err != nil {
		t.Fatalf("list error = %v", err)
	}
	if !strings.Contains(out, `"agent_id":"support-triage"`) || !strings.Contains(out, `"status":"suspended"`) {
		t.Errorf("list output = %q", out)
	}

	// Owner-only update also works.
	if _, err := run("-update", "-agent", "support-triage", "-owner", "another", "-approved-by", "bob"); err != nil {
		t.Fatalf("owner update error = %v", err)
	}
}
