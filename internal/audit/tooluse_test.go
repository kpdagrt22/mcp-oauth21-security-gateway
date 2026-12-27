package audit

import (
	"context"
	"maps"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
)

func TestToolUse(t *testing.T) {
	t.Parallel()
	seed, st := newTestRecorder(t)
	call := func(when time.Time, eventType, agent, tool string) {
		t.Helper()
		if err := at(t, seed, st, when).Record(context.Background(), eventType, agent, map[string]any{"tool": tool}); err != nil {
			t.Fatal(err)
		}
	}
	call(november, "mcp.tool.completed", "triage", "tickets.read") // too old
	call(december, "mcp.tool.completed", "triage", "tickets.read")
	call(december.Add(time.Hour), "mcp.tool.completed", "triage", "tickets.read")
	call(december, "mcp.tool.completed", "billing", "tickets.read")
	call(december, "mcp.tool.accepted", "billing", "billing.refund")
	call(december.Add(2*time.Hour), "mcp.upstream.error", "billing", "billing.refund")
	call(december, "mcp.upstream.error", "billing", "") // not a call, for example tools/list
	call(december, "mcp.tool.denied", "triage", "tickets.update")
	call(december, "mcp.tool.rate_limited", "triage", "tickets.update")
	call(december, "mcp.lifecycle.completed", "triage", "")
	if err := at(t, seed, st, december).Record(context.Background(), "mcp.tool.completed", "triage", map[string]any{"tool": "tickets.read", "server": "archive"}); err != nil {
		t.Fatal(err)
	}

	noProblem := func(eventID string, err error) { t.Errorf("record %s: %v", eventID, err) }
	billing := map[AgentTool]ToolUse{
		{"", "billing", "tickets.read"}:   {Calls: 1, Last: december},
		{"", "billing", "billing.refund"}: {Calls: 2, Last: december.Add(2 * time.Hour)},
	}
	all := maps.Clone(billing)
	all[AgentTool{"", "triage", "tickets.read"}] = ToolUse{Calls: 2, Last: december.Add(time.Hour)}
	all[AgentTool{"archive", "triage", "tickets.read"}] = ToolUse{Calls: 1, Last: december}
	for agent, want := range map[string]map[AgentTool]ToolUse{"": all, "billing": billing, "other": {}} {
		if got, err := seed.ToolUse(context.Background(), december, agent, noProblem); err != nil || !maps.Equal(got, want) {
			t.Errorf("ToolUse(%q) = %v, %v, want %v", agent, got, err, want)
		}
	}
}

func TestToolUseReportsRecordsItCannotRead(t *testing.T) {
	t.Parallel()
	recorder, st := newTestRecorder(t)
	if err := recorder.Record(context.Background(), "mcp.tool.completed", "triage", map[string]any{"tool": "tickets.read"}); err != nil {
		t.Fatal(err)
	}
	var event store.AuditEvent
	if err := st.ListAuditChains(context.Background(), func(stored store.AuditEvent) error {
		event = stored
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	event.Ciphertext[0]++
	damaged, err := NewRecorder(&alteredStore{AuditStore: st, event: event}, recorder.encryptor)
	if err != nil {
		t.Fatal(err)
	}
	problems := 0
	used, err := damaged.ToolUse(context.Background(), time.Time{}, "", func(string, error) { problems++ })
	if err != nil || len(used) != 0 || problems == 0 {
		t.Errorf("ToolUse() = %v, %v with %d problems, want the problem and no use", used, err, problems)
	}
	if _, err := (&Recorder{store: &failingAuditStore{}}).ToolUse(context.Background(), time.Time{}, "", nil); err == nil {
		t.Error("ToolUse() without a database = nil, want an error")
	}
}

// TestStart has an old record that is not in the archive, for example because it is
// damaged. The trail still only starts where the archive ends.
func TestStart(t *testing.T) {
	t.Parallel()
	seed, st := newTestRecorder(t)
	expect := func(want time.Time) {
		t.Helper()
		start, err := seed.Start(context.Background(), func(eventID string, err error) { t.Errorf("record %s: %v", eventID, err) })
		if err != nil || !start.Equal(want) {
			t.Errorf("Start() = %s, %v, want %s", start, err, want)
		}
	}
	expect(time.Time{})
	newer := november.Add(48 * time.Hour)
	record(t, at(t, seed, st, november), 1)
	record(t, at(t, seed, st, newer), 1)
	expect(november)

	onlyNewer := memory.New()
	if err := st.ListAuditEvents(context.Background(), store.AuditFilter{Since: newer}, func(event store.AuditEvent) error {
		return onlyNewer.AppendAuditEvents(context.Background(), event)
	}); err != nil {
		t.Fatal(err)
	}
	archive := writeArchive(t, at(t, seed, onlyNewer, today), december)
	removeArchived(t, at(t, seed, st, today), archive)
	expect(newer)
	// The next archive has nothing new, and does not move the start back.
	removeArchived(t, at(t, seed, st, today), writeArchive(t, at(t, seed, st, today), december))
	expect(newer)

	if _, err := (&Recorder{store: &failingAuditStore{}}).Start(context.Background(), nil); err == nil {
		t.Error("Start() without a database = nil, want an error")
	}
}
