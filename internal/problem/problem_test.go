package problem

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWriteProblemResponses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		write      func(http.ResponseWriter)
		wantStatus int
		wantCode   string
		wantError  string
	}{
		{
			name: "status helper",
			write: func(w http.ResponseWriter) {
				WriteStatus(w, http.StatusForbidden, "tool_denied", "Forbidden", "denied by policy")
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "tool_denied",
			wantError:  "tool_denied",
		},
		{
			name: "oauth helper",
			write: func(w http.ResponseWriter) {
				WriteOAuth(w, http.StatusBadRequest, "invalid_grant", "code expired")
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "invalid_grant",
			wantError:  "invalid_grant",
		},
		{
			name: "direct problem without code",
			write: func(w http.ResponseWriter) {
				Write(w, Problem{Type: "about:blank", Title: "Teapot", Status: http.StatusTeapot})
			},
			wantStatus: http.StatusTeapot,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			rec := httptest.NewRecorder()
			test.write(rec)

			if rec.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, test.wantStatus)
			}
			if got := rec.Header().Get("Content-Type"); got != "application/problem+json" {
				t.Errorf("Content-Type = %q, want application/problem+json", got)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", got)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
			}
			var payload Problem
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("json.Unmarshal() error = %v; body=%q", err, rec.Body.String())
			}
			if payload.Status != test.wantStatus || payload.Title == "" || payload.Type == "" {
				t.Errorf("payload = %+v, want complete RFC 9457 fields", payload)
			}
			if test.wantCode != "" && payload.Type != "urn:mcp-oauth21-security-gateway:problem:"+test.wantCode {
				t.Errorf("payload.Type = %q, want code URN for %q", payload.Type, test.wantCode)
			}
			if payload.Error != test.wantError {
				t.Errorf("payload.Error = %q, want %q", payload.Error, test.wantError)
			}
		})
	}
}
