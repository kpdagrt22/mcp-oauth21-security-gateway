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
var ErrAltered = errors.New("audit: the stored type, time or position differs from the encrypted record")

// Export writes the matching records to w as JSON, one per line, oldest first.
// A non-empty tool keeps only the calls of that tool. Records that cannot be
// decrypted or were altered go to report, and the export continues.
func (r *Recorder) Export(ctx context.Context, w io.Writer, filter store.AuditFilter, tool string, report func(eventID string, err error)) error {
	return r.store.ListAuditEvents(ctx, filter, r.exporter(ctx, w, tool, report))
}

func (r *Recorder) exporter(ctx context.Context, w io.Writer, tool string, report func(eventID string, err error)) func(store.AuditEvent) error {
	return func(event store.AuditEvent) error {
		plaintext, record, err := r.open(ctx, event)
		if err != nil {
			report(event.EventID, err)
		}
		if plaintext == nil {
			return nil
		}
		if _, called := toolOf(record.Trace); tool != "" && called != tool {
			return nil
		}
		if _, err := w.Write(append(plaintext, '\n')); err != nil {
			return fmt.Errorf("audit: write record: %w", err)
		}
		return nil
	}
}

// storedRecord is the content of a record.
type storedRecord struct {
	EventType   string           `json:"event_type"`
	OccurredAt  time.Time        `json:"occurred_at"`
	Trace       json.RawMessage  `json:"trace"`
	Chain       string           `json:"chain"`
	Position    int64            `json:"position"`
	OtherChains map[string]int64 `json:"other_chains"`
}

// open decrypts a record and compares it with its readable columns. With
// ErrAltered, the content is still valid. After other errors, there is none.
func (r *Recorder) open(ctx context.Context, event store.AuditEvent) ([]byte, storedRecord, error) {
	var record storedRecord
	plaintext, err := r.Decrypt(ctx, event)
	if err != nil {
		return nil, record, err
	}
	if err := json.Unmarshal(plaintext, &record); err != nil {
		return nil, record, fmt.Errorf("audit: decode record: %w", err)
	}
	// PostgreSQL keeps microseconds, the record has nanoseconds.
	if record.EventType != event.EventType || record.OccurredAt.Sub(event.OccurredAt).Abs() >= time.Millisecond ||
		record.Chain != event.Chain || record.Position != event.Position {
		return plaintext, record, ErrAltered
	}
	return plaintext, record, nil
}

// toolOf returns the tool of a call. The server is empty if the gateway has only one.
func toolOf(trace json.RawMessage) (server, tool string) {
	var call struct {
		Server string `json:"server"`
		Tool   string `json:"tool"`
	}
	if err := json.Unmarshal(trace, &call); err != nil {
		return "", ""
	}
	return call.Server, call.Tool
}
