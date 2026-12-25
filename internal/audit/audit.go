// Package audit records envelope-encrypted security and MCP trace events in an
// append-only audit store.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

type plaintextRecord struct {
	EventID    string    `json:"event_id"`
	EventType  string    `json:"event_type"`
	AgentID    string    `json:"agent_id"`
	OccurredAt time.Time `json:"occurred_at"`
	Trace      any       `json:"trace"`
}

// Recorder encrypts trace payloads before persisting them to an AuditStore.
type Recorder struct {
	store     store.AuditStore
	encryptor *envelope.Encryptor
	telemetry *observability.Telemetry
	logger    *slog.Logger
	now       func() time.Time
	newID     func() (string, error)
}

// RecorderOption customizes a Recorder.
type RecorderOption func(*Recorder)

// WithTelemetry attaches tracing and metrics instrumentation.
func WithTelemetry(telemetry *observability.Telemetry) RecorderOption {
	return func(r *Recorder) {
		r.telemetry = telemetry
	}
}

// WithLogger also writes one log line for each stored record, so that a log
// collector or SIEM can follow the decisions. The line has no arguments and no
// results.
func WithLogger(logger *slog.Logger) RecorderOption {
	return func(r *Recorder) {
		r.logger = logger
	}
}

// NewRecorder creates an audit recorder backed by an encrypted envelope and an
// append-only audit store.
func NewRecorder(auditStore store.AuditStore, encryptor *envelope.Encryptor, opts ...RecorderOption) (*Recorder, error) {
	if auditStore == nil {
		return nil, errors.New("audit: store is required")
	}
	if encryptor == nil {
		return nil, errors.New("audit: encryptor is required")
	}
	recorder := &Recorder{
		store:     auditStore,
		encryptor: encryptor,
		now:       time.Now,
		newID:     store.NewID,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(recorder)
		}
	}
	return recorder, nil
}

// Record serializes and encrypts a trace event, then appends it to the store.
// Callers must redact sensitive fields before calling Record.
func (r *Recorder) Record(ctx context.Context, eventType, agentID string, traceValue any) error {
	ctx, span := r.telemetry.Start(ctx, "audit.record", trace.SpanKindInternal,
		attribute.String("audit.event_type", eventType),
	)
	defer span.End()

	if strings.TrimSpace(eventType) == "" {
		return recordAuditError(span, errors.New("audit: event type is required"))
	}
	if strings.TrimSpace(agentID) == "" {
		return recordAuditError(span, errors.New("audit: agent ID is required"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	eventID, err := r.newID()
	if err != nil {
		return recordAuditError(span, fmt.Errorf("audit: generate event ID: %w", err))
	}
	occurredAt := r.now().UTC()
	payload, err := json.Marshal(plaintextRecord{
		EventID:    eventID,
		EventType:  eventType,
		AgentID:    agentID,
		OccurredAt: occurredAt,
		Trace:      traceValue,
	})
	if err != nil {
		return recordAuditError(span, fmt.Errorf("audit: marshal trace: %w", err))
	}

	encryptCtx, encryptSpan := r.telemetry.Start(ctx, "audit.encrypt", trace.SpanKindInternal)
	encrypted, err := r.encryptor.Encrypt(encryptCtx, payload, eventID, agentID)
	if err != nil {
		encryptSpan.SetStatus(codes.Error, "encrypt error")
		encryptSpan.End()
		r.telemetry.AuditOperation("encrypt", "error")
		return recordAuditError(span, fmt.Errorf("audit: encrypt trace: %w", err))
	}
	encryptSpan.End()
	r.telemetry.AuditOperation("encrypt", "success")

	event := store.AuditEvent{
		EventID:    eventID,
		AgentID:    agentID,
		EventType:  eventType,
		OccurredAt: occurredAt,
		KeyID:      encrypted.KeyID,
		WrappedDEK: encrypted.WrappedDEK,
		Nonce:      encrypted.Nonce,
		Ciphertext: encrypted.Ciphertext,
	}
	persistCtx, persistSpan := r.telemetry.Start(ctx, "audit.persist", trace.SpanKindInternal)
	if err := r.store.AppendAuditEvent(persistCtx, event); err != nil {
		persistSpan.SetStatus(codes.Error, "persist error")
		persistSpan.End()
		r.telemetry.AuditOperation("persist", "error")
		return recordAuditError(span, fmt.Errorf("audit: append event: %w", err))
	}
	persistSpan.End()
	r.telemetry.AuditOperation("persist", "success")
	span.SetAttributes(attribute.String("audit.outcome", "success"))
	r.logRecord(ctx, event, traceValue)
	return nil
}

// loggedFields are the parts of a trace that go into the log line. Tool names
// can come from a refused request, so the values are cut to a sane length.
var loggedFields = []string{"tool", "outcome", "reason", "rule_id", "client_id", "approver", "approver_subject"}

const maxLoggedValue = 256

func (r *Recorder) logRecord(ctx context.Context, event store.AuditEvent, traceValue any) {
	if r.logger == nil {
		return
	}
	attrs := []slog.Attr{
		slog.String("event_id", event.EventID),
		slog.String("event_type", event.EventType),
		slog.String("agent_id", event.AgentID),
	}
	fields, _ := traceValue.(map[string]any)
	for _, name := range loggedFields {
		if value, ok := fields[name].(string); ok && value != "" {
			attrs = append(attrs, slog.String(name, value[:min(len(value), maxLoggedValue)]))
		}
	}
	r.logger.LogAttrs(ctx, slog.LevelInfo, "audit", attrs...)
}

func recordAuditError(span trace.Span, err error) error {
	span.SetStatus(codes.Error, "audit error")
	span.SetAttributes(attribute.String("audit.outcome", "error"))
	return err
}

// Decrypt authenticates and decrypts a persisted audit event.
func (r *Recorder) Decrypt(ctx context.Context, event store.AuditEvent) ([]byte, error) {
	return r.encryptor.Decrypt(ctx, envelope.Encrypted{
		KeyID:      event.KeyID,
		WrappedDEK: event.WrappedDEK,
		Nonce:      event.Nonce,
		Ciphertext: event.Ciphertext,
	}, event.EventID, event.AgentID)
}
