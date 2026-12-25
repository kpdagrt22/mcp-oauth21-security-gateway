package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// ErrAltered marks a record whose readable columns differ from its encrypted
// content. The content is authenticated, so the columns were changed.
var ErrAltered = errors.New("audit: the stored type or time differs from the encrypted record")

// Export writes the matching records to w as JSON, one per line, oldest first.
// A non-empty tool keeps only the calls of that tool. Records that cannot be
// decrypted or were altered go to report, and the export continues.
func (r *Recorder) Export(ctx context.Context, w io.Writer, filter store.AuditFilter, tool string, report func(eventID string, err error)) error {
	return r.store.ListAuditEvents(ctx, filter, func(event store.AuditEvent) error {
		plaintext, err := r.Decrypt(ctx, event)
		if err != nil {
			report(event.EventID, err)
			return nil
		}
		var record struct {
			EventType  string          `json:"event_type"`
			OccurredAt time.Time       `json:"occurred_at"`
			Trace      json.RawMessage `json:"trace"`
		}
		if err := json.Unmarshal(plaintext, &record); err != nil {
			report(event.EventID, fmt.Errorf("audit: decode record: %w", err))
			return nil
		}
		// PostgreSQL keeps microseconds, the record has nanoseconds.
		if record.EventType != event.EventType || record.OccurredAt.Sub(event.OccurredAt).Abs() >= time.Millisecond {
			report(event.EventID, ErrAltered)
		}
		if tool != "" && toolOf(record.Trace) != tool {
			return nil
		}
		if _, err := w.Write(append(plaintext, '\n')); err != nil {
			return fmt.Errorf("audit: write record: %w", err)
		}
		return nil
	})
}

func toolOf(trace json.RawMessage) string {
	var call struct {
		Tool string `json:"tool"`
	}
	if err := json.Unmarshal(trace, &call); err != nil {
		return ""
	}
	return call.Tool
}
