package postgres

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/audit"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// TestArchive moves old records out of the database while a gateway is working.
func TestArchive(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.MigrateDown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.MigrateUp(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.MigrateDown(ctx) }()

	wrapper, err := envelope.NewAESGCMKeyWrapper("key", bytes.Repeat([]byte{7}, envelope.DEKSize))
	if err != nil {
		t.Fatal(err)
	}
	encryptor, err := envelope.NewEncryptor(wrapper)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now().AddDate(0, 0, -40)
	gateway, err := audit.NewRecorder(st, encryptor, audit.WithClock(func() time.Time { return clock }))
	if err != nil {
		t.Fatal(err)
	}
	record := func() error {
		return gateway.Record(ctx, "mcp.tool.completed", "agent", map[string]any{"tool": "tickets.read"})
	}
	const old = 1200 // more than two batches
	for range old {
		if err := record(); err != nil {
			t.Fatal(err)
		}
	}
	clock = time.Now()
	if err := record(); err != nil {
		t.Fatal(err)
	}

	operator, err := audit.NewRecorder(st, encryptor)
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if records, err := operator.WriteArchive(ctx, &archive, time.Now().AddDate(0, 0, -30)); err != nil || records != old {
		t.Fatalf("WriteArchive() = %d, %v", records, err)
	}

	// The gateway goes on, and may not lose a record because of the removal.
	stop, written := make(chan struct{}), make(chan int)
	go func() {
		count := 0
		defer func() { written <- count }()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := record(); err != nil {
				t.Error(err)
				return
			}
			count++
		}
	}()
	result, err := operator.RemoveArchived(ctx, bytes.NewReader(archive.Bytes()), func(eventID string, err error) {
		t.Errorf("record %s: %v", eventID, err)
	})
	close(stop)
	count := <-written
	if err != nil || result != (audit.Removed{Records: old, Removed: old}) {
		t.Fatalf("RemoveArchived() = %+v, %v", result, err)
	}
	if count == 0 {
		t.Error("the gateway wrote nothing in the meantime, so this tests nothing")
	}

	verify := func(archive []byte, want audit.Summary) {
		t.Helper()
		var problems []string
		reader := bytes.NewReader(archive)
		report := func(problem string) { problems = append(problems, problem) }
		var summary audit.Summary
		var err error
		if archive == nil {
			summary, err = operator.Verify(ctx, nil, nil, report)
		} else {
			summary, err = operator.Verify(ctx, nil, reader, report)
		}
		if err != nil || summary != want || problems != nil {
			t.Errorf("Verify() = %+v, %q, %v, want %+v", summary, problems, err, want)
		}
	}
	// The new ones of the gateway, and the one that says what is in the archive.
	verify(nil, audit.Summary{Records: count + 2, Chains: 2, Archived: old})
	verify(archive.Bytes(), audit.Summary{Records: old + count + 2, Chains: 2})

	// Everybody else still cannot delete anything.
	if _, err := st.pool.Exec(ctx, `DELETE FROM audit_events`); err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Errorf("DELETE error = %v, want append-only", err)
	}

	// The checksum in the database is the same as the one in Go.
	var event store.AuditEvent
	if err := st.ListAuditEvents(ctx, store.AuditFilter{EventType: "audit.archived"}, func(e store.AuditEvent) error {
		event = e
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	changed := store.AuditCopy{EventID: event.EventID, Digest: bytes.Repeat([]byte{1}, 32)}
	if removed, err := st.RemoveAuditEvents(ctx, []store.AuditCopy{changed}); err != nil || removed != 0 {
		t.Errorf("RemoveAuditEvents() with another content = %d, %v", removed, err)
	}
}
