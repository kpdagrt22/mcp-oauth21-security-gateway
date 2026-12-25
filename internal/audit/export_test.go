package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

func TestExport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	recorder, st := newTestRecorder(t)
	start := time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)
	for i, record := range []struct{ eventType, agent, tool string }{
		{"mcp.tool.completed", "support-triage", "tickets.read"},
		{"mcp.tool.denied", "support-triage", "billing.refund"},
		{"mcp.tool.completed", "billing-bot", "billing.refund"},
		{"mcp.lifecycle.completed", "billing-bot", ""},
	} {
		recorder.now = func() time.Time { return start.Add(time.Duration(i) * time.Hour) }
		recorder.newID = func() (string, error) { return fmt.Sprintf("event-%d", i), nil }
		if err := recorder.Record(ctx, record.eventType, record.agent, map[string]any{"tool": record.tool}); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name   string
		filter store.AuditFilter
		tool   string
		want   string
	}{
		{"everything", store.AuditFilter{}, "", "event-0 event-1 event-2 event-3"},
		{"period", store.AuditFilter{Since: start.Add(time.Hour), Until: start.Add(3 * time.Hour)}, "", "event-1 event-2"},
		{"agent", store.AuditFilter{AgentID: "billing-bot"}, "", "event-2 event-3"},
		{"type", store.AuditFilter{EventType: "mcp.tool.denied"}, "", "event-1"},
		{"tool", store.AuditFilter{}, "billing.refund", "event-1 event-2"},
		{"tool and agent", store.AuditFilter{AgentID: "support-triage"}, "billing.refund", "event-1"},
		{"nothing", store.AuditFilter{AgentID: "nobody"}, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := recorder.Export(ctx, &out, tt.filter, tt.tool, func(id string, err error) {
				t.Errorf("problem with %s: %v", id, err)
			}); err != nil {
				t.Fatal(err)
			}
			var got []string
			for decoder := json.NewDecoder(&out); decoder.More(); {
				var record plaintextRecord
				if err := decoder.Decode(&record); err != nil {
					t.Fatal(err)
				}
				got = append(got, record.EventID)
			}
			if strings.Join(got, " ") != tt.want {
				t.Errorf("exported %v, want %q", got, tt.want)
			}
		})
	}

	t.Run("reports altered and unreadable records", func(t *testing.T) {
		for _, id := range []string{"event-1", "event-2"} {
			event, err := st.GetAuditEvent(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			// The copies stand for rows that somebody changed in the database.
			if id == "event-1" {
				event.EventType = "mcp.tool.completed"
			} else {
				event.Ciphertext[0] ^= 1
			}
			altered := &alteredStore{AuditStore: st, event: event}
			reader := &Recorder{store: altered, encryptor: recorder.encryptor}
			var out bytes.Buffer
			var problems []error
			if err := reader.Export(ctx, &out, store.AuditFilter{}, "", func(_ string, err error) {
				problems = append(problems, err)
			}); err != nil {
				t.Fatal(err)
			}
			if len(problems) != 1 {
				t.Fatalf("%s: problems = %v, want one", id, problems)
			}
			if id == "event-1" && (!errors.Is(problems[0], ErrAltered) || !strings.Contains(out.String(), "mcp.tool.denied")) {
				t.Errorf("want ErrAltered and the original type, got %v and %s", problems[0], out.String())
			}
			if id == "event-2" && out.Len() != 0 {
				t.Errorf("exported an unreadable record: %s", out.String())
			}
		}
	})
}

type alteredStore struct {
	store.AuditStore
	event store.AuditEvent
}

func (s *alteredStore) ListAuditEvents(_ context.Context, _ store.AuditFilter, visit func(store.AuditEvent) error) error {
	return visit(s.event)
}

func TestRecordLogsTheDecisionWithoutArguments(t *testing.T) {
	t.Parallel()
	recorder, _ := newTestRecorder(t)
	var log bytes.Buffer
	WithLogger(slog.New(slog.NewJSONHandler(&log, nil)))(recorder)
	err := recorder.Record(context.Background(), "mcp.tool.denied", "support-triage", map[string]any{
		"tool":      strings.Repeat("x", 1000),
		"reason":    "explicit_deny",
		"rule_id":   "deny-critical",
		"arguments": map[string]any{"note": "a customer secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var line map[string]any
	if err := json.Unmarshal(log.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	if line["msg"] != "audit" || line["event_type"] != "mcp.tool.denied" || line["agent_id"] != "support-triage" ||
		line["reason"] != "explicit_deny" || line["rule_id"] != "deny-critical" || line["event_id"] == "" {
		t.Errorf("log line = %v", line)
	}
	if tool, _ := line["tool"].(string); len(tool) != maxLoggedValue {
		t.Errorf("tool has %d characters, want %d", len(tool), maxLoggedValue)
	}
	if strings.Contains(log.String(), "customer secret") {
		t.Errorf("the log line contains an argument: %s", log.String())
	}
}
