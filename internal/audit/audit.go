// Package audit records envelope-encrypted security and MCP trace events in an
// append-only audit store.
package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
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
	now       func() time.Time
	newID     func() (string, error)
}

// NewRecorder creates an audit recorder backed by an encrypted envelope and an
// append-only audit store.
func NewRecorder(auditStore store.AuditStore, encryptor *envelope.Encryptor) (*Recorder, error) {
	if auditStore == nil {
		return nil, errors.New("audit: store is required")
	}
	if encryptor == nil {
		return nil, errors.New("audit: encryptor is required")
	}
	return &Recorder{
		store:     auditStore,
		encryptor: encryptor,
		now:       time.Now,
		newID:     store.NewID,
	}, nil
}

// Record serializes and encrypts a trace event, then appends it to the store.
// Callers must redact sensitive fields before calling Record.
func (r *Recorder) Record(ctx context.Context, eventType, agentID string, trace any) error {
	if strings.TrimSpace(eventType) == "" {
		return errors.New("audit: event type is required")
	}
	if strings.TrimSpace(agentID) == "" {
		return errors.New("audit: agent ID is required")
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	eventID, err := r.newID()
	if err != nil {
		return fmt.Errorf("audit: generate event ID: %w", err)
	}
	occurredAt := r.now().UTC()
	payload, err := json.Marshal(plaintextRecord{
		EventID:    eventID,
		EventType:  eventType,
		AgentID:    agentID,
		OccurredAt: occurredAt,
		Trace:      trace,
	})
	if err != nil {
		return fmt.Errorf("audit: marshal trace: %w", err)
	}

	encrypted, err := r.encryptor.Encrypt(ctx, payload, eventID, agentID)
	if err != nil {
		return fmt.Errorf("audit: encrypt trace: %w", err)
	}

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
	if err := r.store.AppendAuditEvent(ctx, event); err != nil {
		return fmt.Errorf("audit: append event: %w", err)
	}
	return nil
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
