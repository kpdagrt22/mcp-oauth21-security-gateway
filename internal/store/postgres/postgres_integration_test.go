package postgres

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/audit"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

func tableExists(t *testing.T, st *Store, table string) bool {
	t.Helper()
	var regclass *string
	if err := st.pool.QueryRow(context.Background(), `SELECT to_regclass($1)::text`, "public."+table).Scan(&regclass); err != nil {
		t.Fatalf("to_regclass(%s) error = %v", table, err)
	}
	return regclass != nil && *regclass != ""
}

const testFamilyID = "0123456789abcdef0123456789abcdef"

func TestPostgresMigrationsStoreAndAppendOnlyAudit(t *testing.T) {
	dsn := os.Getenv("GATEWAY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_DATABASE_URL is not set; skipping PostgreSQL 16 integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	st, err := Open(ctx, dsn)
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	defer st.Close()

	// Start from a clean schema and always leave the database clean.
	if err := st.MigrateDown(ctx); err != nil {
		t.Fatalf("initial MigrateDown() error = %v", err)
	}
	defer func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cleanupCancel()
		if cleanupErr := st.MigrateDown(cleanupCtx); cleanupErr != nil {
			t.Logf("cleanup MigrateDown() error = %v", cleanupErr)
		}
	}()

	if err := st.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp() error = %v", err)
	}
	if err := st.MigrateUp(ctx); err != nil {
		t.Fatalf("second MigrateUp() error = %v, want idempotent apply", err)
	}

	for _, table := range []string{"oauth_clients", "oauth_auth_codes", "oauth_refresh_tokens", "audit_events"} {
		if !tableExists(t, st, table) {
			t.Fatalf("migration did not create table %s", table)
		}
	}
	t.Log("migrations up verified: oauth_clients, oauth_auth_codes, oauth_refresh_tokens, audit_events created")
	// audit_events must store only encrypted trace fields, never a plaintext trace column.
	rows, err := st.pool.Query(ctx, `
		SELECT column_name
		FROM information_schema.columns
		WHERE table_schema = 'public' AND table_name = 'audit_events'
		ORDER BY ordinal_position`)
	if err != nil {
		t.Fatalf("list audit_events columns: %v", err)
	}
	var columns []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		columns = append(columns, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate columns: %v", err)
	}
	rows.Close()
	expectedColumns := []string{"event_id", "agent_id", "event_type", "occurred_at", "key_id", "wrapped_dek", "nonce", "ciphertext", "chain_id", "chain_position"}
	if strings.Join(columns, ",") != strings.Join(expectedColumns, ",") {
		t.Fatalf("audit_events columns = %v, want only encrypted fields %v", columns, expectedColumns)
	}

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	client := store.Client{
		ID:               "integration-client",
		Name:             "Integration test client",
		AgentID:          "support-triage",
		RedirectURIs:     []string{"https://client.example.test/callback"},
		AllowedAudiences: []string{"https://gateway.example.test/mcp"},
		AllowedScopes:    []string{"mcp:tools:read", "mcp:tools:call"},
		Enabled:          true,
		RequireDPoP:      true,
		CreatedAt:        now,
	}
	if err := st.CreateClient(ctx, client); err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}
	if err := st.CreateClient(ctx, client); !errors.Is(err, store.ErrAlreadyExists) {
		t.Fatalf("duplicate CreateClient() error = %v, want ErrAlreadyExists", err)
	}
	gotClient, err := st.GetClient(ctx, client.ID)
	if err != nil {
		t.Fatalf("GetClient() error = %v", err)
	}
	if gotClient.AgentID != client.AgentID || strings.Join(gotClient.AllowedScopes, " ") != "mcp:tools:read mcp:tools:call" || !gotClient.RequireDPoP {
		t.Fatalf("GetClient() = %+v", gotClient)
	}
	if _, err := st.GetClient(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("GetClient(missing) error = %v, want ErrNotFound", err)
	}

	codeHash := bytes.Repeat([]byte{0x11}, 32)
	authCode := store.AuthCode{
		CodeHash:            codeHash,
		ClientID:            client.ID,
		AgentID:             client.AgentID,
		RedirectURI:         client.RedirectURIs[0],
		Audience:            client.AllowedAudiences[0],
		Scopes:              client.AllowedScopes,
		CodeChallenge:       strings.Repeat("A", 43),
		CodeChallengeMethod: "S256",
		DPoPJKT:             strings.Repeat("d", 43),
		CreatedAt:           now,
		ExpiresAt:           now.Add(5 * time.Minute),
	}
	if err := st.CreateAuthCode(ctx, authCode); err != nil {
		t.Fatalf("CreateAuthCode() error = %v", err)
	}
	oldHash := bytes.Repeat([]byte{0x21}, 32)
	refreshToken := store.RefreshToken{
		TokenHash:      oldHash,
		FamilyID:       testFamilyID,
		ClientID:       client.ID,
		AgentID:        client.AgentID,
		Subject:        "agent:support-triage",
		Audience:       client.AllowedAudiences[0],
		Scopes:         client.AllowedScopes,
		DPoPJKT:        strings.Repeat("e", 43),
		CertThumbprint: strings.Repeat("f", 43),
		CreatedAt:      now,
		ExpiresAt:      now.Add(time.Hour),
	}
	consumed, err := st.ConsumeAuthCode(ctx, codeHash, refreshToken, now)
	if err != nil {
		t.Fatalf("ConsumeAuthCode() error = %v", err)
	}
	if consumed.ConsumedAt == nil || consumed.FamilyID != testFamilyID || consumed.DPoPJKT != strings.Repeat("d", 43) {
		t.Fatalf("consumed auth code = %+v", consumed)
	}
	secondSession := refreshToken
	secondSession.FamilyID = "family-other-0123456789abcdef"
	replayed, err := st.ConsumeAuthCode(ctx, codeHash, secondSession, now)
	if !errors.Is(err, store.ErrAuthCodeReplayed) {
		t.Fatalf("auth code replay error = %v, want ErrAuthCodeReplayed", err)
	}
	if replayed.FamilyID != testFamilyID {
		t.Fatalf("replayed auth code family = %q, want family-1", replayed.FamilyID)
	}

	newHash := bytes.Repeat([]byte{0x22}, 32)
	rotated, err := st.RotateRefreshToken(ctx, oldHash, newHash, []string{"mcp:tools:read"}, refreshToken.DPoPJKT, refreshToken.CertThumbprint, now.Add(2*time.Hour), now)
	if err != nil {
		t.Fatalf("RotateRefreshToken() error = %v", err)
	}
	if rotated.FamilyID != testFamilyID || strings.Join(rotated.Scopes, " ") != "mcp:tools:read" ||
		rotated.DPoPJKT != refreshToken.DPoPJKT || rotated.CertThumbprint != refreshToken.CertThumbprint {
		t.Fatalf("rotated refresh token = %+v", rotated)
	}
	storedRotated, err := st.GetRefreshToken(ctx, newHash)
	if err != nil || storedRotated.DPoPJKT != refreshToken.DPoPJKT || storedRotated.CertThumbprint != refreshToken.CertThumbprint {
		t.Fatalf("GetRefreshToken(rotated) = %+v, %v", storedRotated, err)
	}
	if _, err := st.RotateRefreshToken(ctx, oldHash, bytes.Repeat([]byte{0x23}, 32), client.AllowedScopes, "", "", now.Add(2*time.Hour), now); !errors.Is(err, store.ErrRefreshTokenReuse) {
		t.Fatalf("refresh token reuse error = %v, want ErrRefreshTokenReuse", err)
	}
	if active, err := st.IsTokenFamilyActive(ctx, testFamilyID, now); err != nil || !active {
		t.Fatalf("IsTokenFamilyActive() = %v, %v, want true", active, err)
	}
	if err := st.RevokeTokenFamily(ctx, testFamilyID, now); err != nil {
		t.Fatalf("RevokeTokenFamily() error = %v", err)
	}
	if active, err := st.IsTokenFamilyActive(ctx, testFamilyID, now); err != nil || active {
		t.Fatalf("IsTokenFamilyActive() after revoke = %v, %v, want false", active, err)
	}

	// Encrypted audit insert -> fetch -> decrypt round-trip.
	wrapper, err := envelope.NewAESGCMKeyWrapper("integration-test-key", bytes.Repeat([]byte{0x77}, envelope.DEKSize))
	if err != nil {
		t.Fatalf("NewAESGCMKeyWrapper() error = %v", err)
	}
	encryptor, err := envelope.NewEncryptor(wrapper)
	if err != nil {
		t.Fatalf("NewEncryptor() error = %v", err)
	}
	recorder, err := audit.NewRecorder(st, encryptor)
	if err != nil {
		t.Fatalf("audit.NewRecorder() error = %v", err)
	}
	trace := map[string]any{
		"method": "tools/call",
		"tool":   "tickets.read",
		"arguments": map[string]any{
			"customer": map[string]any{"email": "[REDACTED:email]"},
		},
	}
	if err := recorder.Record(ctx, "mcp.tool.completed", "support-triage", trace); err != nil {
		t.Fatalf("audit.Record() error = %v", err)
	}
	var eventID string
	if err := st.pool.QueryRow(ctx, `SELECT event_id FROM audit_events LIMIT 1`).Scan(&eventID); err != nil {
		t.Fatalf("query audit event ID: %v", err)
	}
	event, err := st.GetAuditEvent(ctx, eventID)
	if err != nil {
		t.Fatalf("GetAuditEvent() error = %v", err)
	}
	if event.KeyID != "integration-test-key" || len(event.WrappedDEK) == 0 || len(event.Nonce) != envelope.NonceSize || len(event.Ciphertext) == 0 {
		t.Fatalf("stored encrypted audit event = %+v", event)
	}
	if bytes.Contains(event.Ciphertext, []byte("tickets.read")) || bytes.Contains(event.Ciphertext, []byte("REDACTED")) {
		t.Fatal("stored ciphertext contains plaintext trace data")
	}
	plaintext, err := recorder.Decrypt(ctx, event)
	if err != nil {
		t.Fatalf("recorder.Decrypt() error = %v", err)
	}
	var decoded struct {
		EventID   string         `json:"event_id"`
		EventType string         `json:"event_type"`
		AgentID   string         `json:"agent_id"`
		Trace     map[string]any `json:"trace"`
	}
	if err := json.Unmarshal(plaintext, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(decrypted trace) error = %v", err)
	}
	if decoded.EventID != event.EventID || decoded.EventType != "mcp.tool.completed" || decoded.AgentID != "support-triage" || decoded.Trace["tool"] != "tickets.read" {
		t.Fatalf("decrypted audit payload = %+v", decoded)
	}
	t.Logf("AES-256-GCM envelope round-trip verified: event_id=%s key_id=%s wrapped_dek_bytes=%d ciphertext_bytes=%d",
		event.EventID, event.KeyID, len(event.WrappedDEK), len(event.Ciphertext))

	// Export in the order of time, with filters.
	if err := recorder.Record(ctx, "mcp.tool.denied", "billing-bot", map[string]any{"tool": "billing.refund"}); err != nil {
		t.Fatalf("audit.Record() error = %v", err)
	}
	export := func(filter store.AuditFilter, tool string) string {
		t.Helper()
		var out bytes.Buffer
		if err := recorder.Export(ctx, &out, filter, tool, func(id string, err error) {
			t.Errorf("Export() problem with %s: %v", id, err)
		}); err != nil {
			t.Fatalf("Export() error = %v", err)
		}
		return out.String()
	}
	all := strings.Split(strings.TrimSpace(export(store.AuditFilter{}, "")), "\n")
	if len(all) != 2 || !strings.Contains(all[0], "tickets.read") || !strings.Contains(all[1], "billing.refund") {
		t.Fatalf("Export() = %q, want both records, oldest first", all)
	}
	for _, filter := range []store.AuditFilter{
		{AgentID: "billing-bot"},
		{EventType: "mcp.tool.denied"},
		{AgentID: "billing-bot", EventType: "mcp.tool.denied", Since: event.OccurredAt, Until: time.Now().Add(time.Hour)},
	} {
		if got := export(filter, ""); got != all[1]+"\n" {
			t.Errorf("Export(%+v) = %q, want only the denied call", filter, got)
		}
	}
	if got := export(store.AuditFilter{}, "tickets.read"); got != all[0]+"\n" {
		t.Errorf("Export(tool) = %q, want only the call of tickets.read", got)
	}
	if got := export(store.AuditFilter{Until: event.OccurredAt}, "") + export(store.AuditFilter{Since: time.Now().Add(time.Hour)}, ""); got != "" {
		t.Errorf("Export() outside of the period = %q, want nothing", got)
	}

	// AES-256-GCM tamper and wrong-AAD failures against the persisted record.
	tamperedCiphertext := event
	tamperedCiphertext.Ciphertext = append([]byte(nil), event.Ciphertext...)
	tamperedCiphertext.Ciphertext[0] ^= 0xff
	if _, err := recorder.Decrypt(ctx, tamperedCiphertext); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("Decrypt(tampered ciphertext) error = %v, want ErrDecrypt", err)
	}
	tamperedWrapped := event
	tamperedWrapped.WrappedDEK = append([]byte(nil), event.WrappedDEK...)
	tamperedWrapped.WrappedDEK[len(tamperedWrapped.WrappedDEK)-1] ^= 0xff
	if _, err := recorder.Decrypt(ctx, tamperedWrapped); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("Decrypt(tampered wrapped DEK) error = %v, want ErrDecrypt", err)
	}
	wrongAgent := event
	wrongAgent.AgentID = "other-agent"
	if _, err := recorder.Decrypt(ctx, wrongAgent); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("Decrypt(wrong agent AAD) error = %v, want ErrDecrypt", err)
	}
	wrongEvent := event
	wrongEvent.EventID = "different-event-id"
	if _, err := recorder.Decrypt(ctx, wrongEvent); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("Decrypt(wrong event AAD) error = %v, want ErrDecrypt", err)
	}
	t.Log("AES-256-GCM tampered ciphertext/wrapped-DEK and wrong event/agent AAD failures verified")

	// Append-only trigger rejects UPDATE, DELETE, and TRUNCATE.
	for _, statement := range []string{
		`UPDATE audit_events SET ciphertext = '\x00'::bytea WHERE event_id = $1`,
		`DELETE FROM audit_events WHERE event_id = $1`,
	} {
		_, execErr := st.pool.Exec(ctx, statement, eventID)
		if execErr == nil || !strings.Contains(execErr.Error(), "audit_events is append-only") {
			t.Fatalf("statement %q error = %v, want audit_events is append-only", statement, execErr)
		}
	}
	if _, err := st.pool.Exec(ctx, `TRUNCATE audit_events`); err == nil || !strings.Contains(err.Error(), "audit_events is append-only") {
		t.Fatalf("TRUNCATE error = %v, want audit_events is append-only", err)
	}
	stillThere, err := st.GetAuditEvent(ctx, eventID)
	if err != nil {
		t.Fatalf("audit event disappeared after rejected mutation: %v", err)
	}
	if _, err := recorder.Decrypt(ctx, stillThere); err != nil {
		t.Fatalf("audit event no longer decrypts after rejected mutation: %v", err)
	}
	t.Log("append-only trigger rejected UPDATE, DELETE, and TRUNCATE with audit_events is append-only")

	// Down migration removes all application tables and the trigger function.
	if err := st.MigrateDown(ctx); err != nil {
		t.Fatalf("MigrateDown() error = %v", err)
	}
	for _, table := range []string{"oauth_clients", "oauth_auth_codes", "oauth_refresh_tokens", "audit_events"} {
		if tableExists(t, st, table) {
			t.Fatalf("MigrateDown left table %s behind", table)
		}
	}
	var functionName *string
	if err := st.pool.QueryRow(ctx, `SELECT to_regprocedure('public.audit_events_append_only()')::text`).Scan(&functionName); err != nil {
		t.Fatalf("check trigger function removal: %v", err)
	}
	if functionName != nil {
		t.Fatalf("MigrateDown left trigger function %s behind", *functionName)
	}

	// Up migration succeeds again after a clean down.
	if err := st.MigrateUp(ctx); err != nil {
		t.Fatalf("MigrateUp() after down error = %v", err)
	}
	if !tableExists(t, st, "audit_events") {
		t.Fatal("MigrateUp() after down did not recreate audit_events")
	}
	t.Log("migrations down verified: application tables and trigger function removed; re-up succeeded")
}
