package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
)

func newTestRecorder(t *testing.T) (*Recorder, *memory.Store) {
	t.Helper()
	wrapper, err := envelope.NewAESGCMKeyWrapper("test-key", bytes.Repeat([]byte{0x23}, envelope.DEKSize))
	if err != nil {
		t.Fatalf("NewAESGCMKeyWrapper() error = %v", err)
	}
	encryptor, err := envelope.NewEncryptor(wrapper)
	if err != nil {
		t.Fatalf("NewEncryptor() error = %v", err)
	}
	st := memory.New()
	recorder, err := NewRecorder(st, encryptor)
	if err != nil {
		t.Fatalf("NewRecorder() error = %v", err)
	}
	return recorder, st
}

func TestRecorderEncryptsAndDecryptsRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	recorder, st := newTestRecorder(t)
	fixedTime := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	recorder.now = func() time.Time { return fixedTime }
	recorder.newID = func() (string, error) { return "event-1234567890", nil }

	trace := map[string]any{
		"tool":      "tickets.read",
		"arguments": map[string]any{"email": "[REDACTED:email]"},
	}
	if err := recorder.Record(ctx, "mcp.tool.completed", "support-triage", trace); err != nil {
		t.Fatalf("Record() error = %v", err)
	}

	event, err := st.GetAuditEvent(ctx, "event-1234567890")
	if err != nil {
		t.Fatalf("GetAuditEvent() error = %v", err)
	}
	if event.AgentID != "support-triage" || event.EventType != "mcp.tool.completed" || event.KeyID != "test-key" {
		t.Fatalf("stored event metadata = %+v", event)
	}
	if !event.OccurredAt.Equal(fixedTime) {
		t.Errorf("OccurredAt = %s, want %s", event.OccurredAt, fixedTime)
	}
	if len(event.WrappedDEK) == 0 || len(event.Nonce) != envelope.NonceSize || len(event.Ciphertext) == 0 {
		t.Fatalf("stored encrypted fields malformed: %+v", event)
	}
	if bytes.Contains(event.Ciphertext, []byte("tickets.read")) || bytes.Contains(event.Ciphertext, []byte("arguments")) {
		t.Fatal("stored ciphertext contains plaintext trace content")
	}

	plaintext, err := recorder.Decrypt(ctx, event)
	if err != nil {
		t.Fatalf("Decrypt() error = %v", err)
	}
	var decoded struct {
		EventID    string         `json:"event_id"`
		EventType  string         `json:"event_type"`
		AgentID    string         `json:"agent_id"`
		OccurredAt time.Time      `json:"occurred_at"`
		Trace      map[string]any `json:"trace"`
	}
	if err := json.Unmarshal(plaintext, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(plaintext) error = %v", err)
	}
	if decoded.EventID != event.EventID || decoded.EventType != event.EventType || decoded.AgentID != event.AgentID {
		t.Errorf("decrypted metadata = %+v", decoded)
	}
	if decoded.Trace["tool"] != "tickets.read" {
		t.Errorf("decrypted trace = %+v", decoded.Trace)
	}

	// AAD is bound to event_id and agent_id, so swapping metadata fails.
	wrongAgent := event
	wrongAgent.AgentID = "other-agent"
	if _, err := recorder.Decrypt(ctx, wrongAgent); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("Decrypt(wrong agent) error = %v, want ErrDecrypt", err)
	}
	wrongEvent := event
	wrongEvent.EventID = "event-other"
	if _, err := recorder.Decrypt(ctx, wrongEvent); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("Decrypt(wrong event) error = %v, want ErrDecrypt", err)
	}
}

func TestRecorderValidationAndStoreFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	recorder, _ := newTestRecorder(t)

	if _, err := NewRecorder(nil, nil); err == nil {
		t.Fatal("NewRecorder(nil, nil) error = nil, want error")
	}
	if _, err := NewRecorder(memory.New(), nil); err == nil {
		t.Fatal("NewRecorder(store, nil) error = nil, want error")
	}
	if err := recorder.Record(ctx, "", "agent", map[string]any{}); err == nil {
		t.Fatal("Record(empty event type) error = nil, want error")
	}
	if err := recorder.Record(ctx, "event", " ", map[string]any{}); err == nil {
		t.Fatal("Record(empty agent) error = nil, want error")
	}
	recorder.newID = func() (string, error) { return "", errors.New("id failed") }
	if err := recorder.Record(ctx, "event", "agent", map[string]any{"ok": true}); err == nil || !strings.Contains(err.Error(), "generate event ID") {
		t.Fatalf("Record(id failure) error = %v, want generate event ID error", err)
	}
	recorder.newID = func() (string, error) { return "event-id-1234567890", nil }
	if err := recorder.Record(ctx, "event", "agent", func() {}); err == nil || !strings.Contains(err.Error(), "marshal trace") {
		t.Fatalf("Record(unmarshalable trace) error = %v, want marshal error", err)
	}

	failing := &failingAuditStore{}
	encryptor, err := envelope.NewEncryptor(mustWrapper(t))
	if err != nil {
		t.Fatalf("NewEncryptor() error = %v", err)
	}
	failingRecorder, err := NewRecorder(failing, encryptor)
	if err != nil {
		t.Fatalf("NewRecorder() error = %v", err)
	}
	if err := failingRecorder.Record(ctx, "event", "agent", map[string]any{"ok": true}); err == nil || !strings.Contains(err.Error(), "append event") {
		t.Fatalf("Record(store failure) error = %v, want append error", err)
	}
}

func TestRecordIsStoredIfTheAgentHangsUp(t *testing.T) {
	t.Parallel()
	recorder, st := newTestRecorder(t)
	recorder.newID = func() (string, error) { return "event-1", nil }
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := recorder.Record(canceled, "mcp.tool.completed", "agent", map[string]any{}); err != nil {
		t.Errorf("Record() error = %v", err)
	}
	if _, err := st.GetAuditEvent(context.Background(), "event-1"); err != nil {
		t.Errorf("GetAuditEvent() error = %v", err)
	}
}

func mustWrapper(t *testing.T) *envelope.AESGCMKeyWrapper {
	t.Helper()
	wrapper, err := envelope.NewAESGCMKeyWrapper("test-key", bytes.Repeat([]byte{0x23}, envelope.DEKSize))
	if err != nil {
		t.Fatalf("NewAESGCMKeyWrapper() error = %v", err)
	}
	return wrapper
}

type failingAuditStore struct{}

func (*failingAuditStore) AppendAuditEvents(context.Context, ...store.AuditEvent) error {
	return errors.New("store down")
}

func (*failingAuditStore) GetAuditEvent(context.Context, string) (store.AuditEvent, error) {
	return store.AuditEvent{}, store.ErrNotFound
}

func (*failingAuditStore) ListAuditChains(context.Context, func(store.AuditEvent) error) error {
	return errors.New("store down")
}

func (*failingAuditStore) AuditChainEnds(context.Context, time.Time) (map[string]int64, error) {
	return nil, nil
}

func (*failingAuditStore) AuditStart(context.Context) (time.Time, error) {
	return time.Time{}, errors.New("db unavailable")
}

func (*failingAuditStore) ListOldAuditEvents(context.Context, time.Time, func(store.AuditEvent) error) error {
	return errors.New("db unavailable")
}

func (*failingAuditStore) RemoveAuditEvents(context.Context, []store.AuditCopy) (int, error) {
	return 0, errors.New("db unavailable")
}

func (*failingAuditStore) ListAuditEvents(context.Context, store.AuditFilter, func(store.AuditEvent) error) error {
	return errors.New("store down")
}
