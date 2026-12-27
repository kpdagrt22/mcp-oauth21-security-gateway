package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const (
	testKMSKey  = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"
	writerRole  = "gateway-role"
	auditorRole = "auditor-role"
)

// startTestKMS answers the AWS SDK like KMS. As in a good IAM policy, one role may only
// get new data keys, and the other may only decrypt them.
func startTestKMS(t *testing.T) {
	t.Helper()
	var mu sync.Mutex
	dataKeys := map[string][]byte{}
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var in struct {
			KeyID             string `json:"KeyId"`
			CiphertextBlob    []byte
			EncryptionContext map[string]string
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Error(err)
		}
		operation := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
		role := strings.TrimPrefix(strings.Split(r.Header.Get("Authorization"), "/")[0], "AWS4-HMAC-SHA256 Credential=")
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		var out map[string]any
		switch allowed := in.KeyID == testKMSKey && in.EncryptionContext["purpose"] == "mcp-gateway-audit"; {
		case allowed && operation == "GenerateDataKey" && role == writerRole:
			key := make([]byte, 32)
			_, _ = rand.Read(key)
			encrypted := []byte("data key " + rand.Text())
			dataKeys[string(encrypted)] = key
			out = map[string]any{"KeyId": in.KeyID, "Plaintext": key, "CiphertextBlob": encrypted}
		case allowed && operation == "Decrypt" && role == auditorRole && dataKeys[string(in.CiphertextBlob)] != nil:
			out = map[string]any{"KeyId": in.KeyID, "Plaintext": dataKeys[string(in.CiphertextBlob)]}
		default:
			w.WriteHeader(http.StatusBadRequest)
			out = map[string]any{"__type": "AccessDeniedException", "message": role + " may not call " + operation}
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(service.Close)
	t.Setenv("AWS_ENDPOINT_URL_KMS", service.URL)
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_CONFIG_FILE", "none")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "none")
	t.Setenv("AWS_ACCESS_KEY_ID", writerRole)
}

// TestAuditKeyInKMS moves the audit key into KMS. The gateway itself cannot read the
// audit trail any more.
func TestAuditKeyInKMS(t *testing.T) {
	startTestKMS(t)
	oldKey := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))
	t.Setenv("GATEWAY_JWT_PRIVATE_KEY", oldKey)
	t.Setenv("GATEWAY_TRACE_KEY_ID", "2025")
	gateway := startTestGatewayWith(t, map[string]string{"GATEWAY_TRACE_KEK": oldKey})
	tokens := gateway.signIn()
	if status := gateway.callTool(tokens); status != http.StatusOK {
		t.Fatalf("call = %d, want 200", status)
	}

	t.Setenv("GATEWAY_TRACE_KEK", "")
	t.Setenv("GATEWAY_TRACE_KMS_KEY", testKMSKey)
	t.Setenv("GATEWAY_TRACE_OTHER_KEYS", "2025="+oldKey)
	address := freeAddress(t)
	next := &testGateway{t: t, url: "http://" + address}
	next.start(address)
	for range 3 {
		if status := next.callTool(tokens); status != http.StatusOK {
			t.Fatalf("call = %d, want 200", status)
		}
	}

	var stdout, stderr bytes.Buffer
	if err := auditCommand([]string{"-type", "mcp.tool.completed"}, &stdout, &stderr); err == nil ||
		strings.Count(stdout.String(), "\n") != 1 || !strings.Contains(stderr.String(), "gateway-role may not call Decrypt") {
		t.Errorf("audit as the gateway = %v\n%s%s\nwant only the old record", err, stdout.String(), stderr.String())
	}

	t.Setenv("AWS_ACCESS_KEY_ID", auditorRole)
	if out, err := runCommand(auditCommand, "-type", "mcp.tool.completed"); err != nil || strings.Count(out, "\n") != 4 {
		t.Errorf("audit as the auditor = %v\n%s\nwant 4 records", err, out)
	}
	if out, err := runCommand(auditCommand, "-verify"); err != nil || !strings.Contains(out, "Keep the older keys: ") {
		t.Errorf("audit -verify as the auditor = %v\n%s", err, out)
	}
}

func TestGatewayNeedsPermissionForKMSKey(t *testing.T) {
	startTestKMS(t)
	t.Setenv("AWS_ACCESS_KEY_ID", auditorRole)
	t.Setenv("GATEWAY_ENV", "test")
	t.Setenv("GATEWAY_DATABASE_URL", "")
	t.Setenv("GATEWAY_POLICY_PATH", "../../configs/policy.example.json")
	t.Setenv("GATEWAY_TRACE_KEK", "")
	t.Setenv("GATEWAY_TRACE_KMS_KEY", testKMSKey)
	err := run(t.Context(), slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "cannot use GATEWAY_TRACE_KMS_KEY") || !strings.Contains(err.Error(), "may not call GenerateDataKey") {
		t.Errorf("run() = %v, want the reason from KMS", err)
	}
}
