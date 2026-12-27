package audit

import (
	"context"
	"errors"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// usedEvents are the types of records that a call leaves behind after the policy
// allowed it. The MCP server can still have answered with an error.
var usedEvents = []string{"mcp.tool.completed", "mcp.tool.accepted", "mcp.upstream.error"}

// AgentTool is a tool in the hands of an agent.
type AgentTool struct {
	Server, Agent, Tool string
}

// ToolUse says how often an agent called a tool, and when it did last.
type ToolUse struct {
	Calls int
	Last  time.Time
}

// ToolUse counts the calls since the given time that the policy allowed. An empty
// agentID stands for all agents. Records that cannot be decrypted or were altered go
// to report.
func (r *Recorder) ToolUse(ctx context.Context, since time.Time, agentID string, report func(eventID string, err error)) (map[AgentTool]ToolUse, error) {
	used := map[AgentTool]ToolUse{}
	for _, eventType := range usedEvents {
		filter := store.AuditFilter{Since: since, AgentID: agentID, EventType: eventType}
		if err := r.store.ListAuditEvents(ctx, filter, func(event store.AuditEvent) error {
			_, record, err := r.open(ctx, event)
			if err != nil {
				report(event.EventID, err)
				if !errors.Is(err, ErrAltered) {
					return nil
				}
			}
			server, tool := toolOf(record.Trace)
			if tool == "" { // for example a failed tools/list
				return nil
			}
			key := AgentTool{Server: server, Agent: event.AgentID, Tool: tool}
			use := used[key]
			use.Calls++
			if record.OccurredAt.After(use.Last) {
				use.Last = record.OccurredAt
			}
			used[key] = use
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return used, nil
}

// Start returns the time since when the database has all records, or the zero time if
// it has none. After an archive, that is not the oldest record: one that could not be
// archived stays behind. Records that cannot be decrypted or were altered go to report.
func (r *Recorder) Start(ctx context.Context, report func(eventID string, err error)) (time.Time, error) {
	var archived archivedTrace
	if err := r.store.ListAuditEvents(ctx, store.AuditFilter{EventType: archivedEvent}, func(event store.AuditEvent) error {
		_, record, err := r.open(ctx, event)
		if err != nil {
			report(event.EventID, err)
			return nil
		}
		return archived.addRecord(record)
	}); err != nil {
		return time.Time{}, err
	}
	if !archived.Until.IsZero() {
		return archived.Until, nil
	}
	return r.store.AuditStart(ctx)
}
