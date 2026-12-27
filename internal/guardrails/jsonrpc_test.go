package guardrails

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseRPCRequestValid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		body         string
		wantID       string
		notification bool
		wantMethod   string
	}{
		{
			name:       "request with string id",
			body:       `{"jsonrpc":"2.0","id":"req-1","method":"tools/list","params":{}}`,
			wantID:     `"req-1"`,
			wantMethod: "tools/list",
		},
		{
			name:       "request with numeric id",
			body:       `{"jsonrpc":"2.0","id":42,"method":"ping"}`,
			wantID:     `42`,
			wantMethod: "ping",
		},
		{
			name:         "notification without id",
			body:         `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			notification: true,
			wantMethod:   "notifications/initialized",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			req, err := ParseRPCRequest([]byte(test.body))
			if err != nil {
				t.Fatalf("ParseRPCRequest() error = %v", err)
			}
			if req.JSONRPC != "2.0" || req.Method != test.wantMethod {
				t.Errorf("request = %+v", req)
			}
			if req.IsNotification() != test.notification {
				t.Errorf("IsNotification() = %v, want %v", req.IsNotification(), test.notification)
			}
			if string(req.ID) != test.wantID {
				t.Errorf("ID = %q, want %q", req.ID, test.wantID)
			}
			if string(req.Raw) != test.body {
				t.Errorf("Raw = %q, want %q", req.Raw, test.body)
			}
		})
	}
}

func TestParseRPCRequestInvalid(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
	}{
		{name: "empty", body: "  "},
		{name: "malformed JSON", body: `{"jsonrpc":`},
		{name: "not an object", body: `[]`},
		{name: "wrong version", body: `{"jsonrpc":"1.0","method":"ping"}`},
		{name: "missing version", body: `{"method":"ping"}`},
		{name: "empty method", body: `{"jsonrpc":"2.0","method":"  "}`},
		{name: "unknown field", body: `{"jsonrpc":"2.0","method":"ping","extra":true}`},
		{name: "trailing data", body: `{"jsonrpc":"2.0","method":"ping"}{"jsonrpc":"2.0","method":"ping"}`},
		{name: "null id", body: `{"jsonrpc":"2.0","id":null,"method":"ping"}`},
		{name: "boolean id", body: `{"jsonrpc":"2.0","id":true,"method":"ping"}`},
		{name: "object id", body: `{"jsonrpc":"2.0","id":{},"method":"ping"}`},
		{name: "null params", body: `{"jsonrpc":"2.0","id":1,"method":"ping","params":null}`},
		{name: "array params", body: `{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}`},
		{name: "string params", body: `{"jsonrpc":"2.0","id":1,"method":"ping","params":"x"}`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseRPCRequest([]byte(test.body)); !errors.Is(err, ErrInvalidJSONRPC) {
				t.Fatalf("ParseRPCRequest() error = %v, want ErrInvalidJSONRPC", err)
			}
		})
	}
}

func TestToolCallExtraction(t *testing.T) {
	t.Parallel()

	req, err := ParseRPCRequest([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","arguments":{"tenant":"acme"}}}`))
	if err != nil {
		t.Fatalf("ParseRPCRequest() error = %v", err)
	}
	name, args, err := req.ToolCall()
	if err != nil {
		t.Fatalf("ToolCall() error = %v", err)
	}
	if name != "tickets.read" || args["tenant"] != "acme" {
		t.Fatalf("ToolCall() = %q, %+v", name, args)
	}

	noArgs, err := ParseRPCRequest([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping"}}`))
	if err != nil {
		t.Fatalf("ParseRPCRequest(no args) error = %v", err)
	}
	name, args, err = noArgs.ToolCall()
	if err != nil || name != "ping" || len(args) != 0 {
		t.Fatalf("ToolCall(no args) = %q, %+v, %v", name, args, err)
	}

	invalid := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"  "}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":42}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","arguments":[]}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","arguments":null}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","Name":"refunds.create"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","arguments":{"tenant":"a"},"argument\u017f":{"tenant":"b"}}}`,
	}
	for _, raw := range invalid {
		parsed, parseErr := ParseRPCRequest([]byte(raw))
		if parseErr != nil {
			t.Fatalf("ParseRPCRequest(%s) error = %v", raw, parseErr)
		}
		if _, _, err := parsed.ToolCall(); !errors.Is(err, ErrInvalidJSONRPC) {
			t.Errorf("ToolCall(%s) error = %v, want ErrInvalidJSONRPC", raw, err)
		}
	}
}

func TestDecodeRequestBoundsAndFailures(t *testing.T) {
	t.Parallel()

	if _, err := NewJSONRPCDecoder(0); err == nil {
		t.Fatal("NewJSONRPCDecoder(0) error = nil, want error")
	}
	decoder, err := NewJSONRPCDecoder(16)
	if err != nil {
		t.Fatalf("NewJSONRPCDecoder() error = %v", err)
	}
	if decoder.MaxBytes() != 16 {
		t.Errorf("MaxBytes() = %d, want 16", decoder.MaxBytes())
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"ping"}`))
	if _, err := decoder.DecodeRequest(rec, req); !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("DecodeRequest(oversized) error = %v, want ErrBodyTooLarge", err)
	}

	decoder, _ = NewJSONRPCDecoder(1024)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	got, err := decoder.DecodeRequest(rec, req)
	if err != nil || got.Method != "ping" || string(got.Raw) == "" {
		t.Fatalf("DecodeRequest(valid) = %+v, %v", got, err)
	}

	if _, err := decoder.DecodeRequest(rec, nil); !errors.Is(err, ErrInvalidJSONRPC) {
		t.Fatalf("DecodeRequest(nil) error = %v, want ErrInvalidJSONRPC", err)
	}
	badRead := httptest.NewRequest(http.MethodPost, "/mcp", io.NopCloser(failingReader{}))
	if _, err := decoder.DecodeRequest(httptest.NewRecorder(), badRead); !errors.Is(err, ErrInvalidJSONRPC) {
		t.Fatalf("DecodeRequest(read failure) error = %v, want ErrInvalidJSONRPC", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("read failed")
}

func TestValidateRPCResponse(t *testing.T) {
	t.Parallel()

	valid := []struct {
		name      string
		body      string
		requestID string
	}{
		{name: "success string id", body: `{"jsonrpc":"2.0","id":"abc","result":{"tools":[]}}`, requestID: `"abc"`},
		{name: "success numeric id", body: `{"jsonrpc":"2.0","id":1,"result":{}}`, requestID: `1`},
		{name: "numeric id equivalence", body: `{"jsonrpc":"2.0","id":1.0,"result":{}}`, requestID: `1`},
		{name: "error object", body: `{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"Method not found"}}`, requestID: `2`},
		{name: "error with data", body: `{"jsonrpc":"2.0","id":"x","error":{"code":-32000,"message":"failed","data":{"detail":"nope"}}}`, requestID: `"x"`},
	}
	for _, test := range valid {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if err := ValidateRPCResponse([]byte(test.body), []byte(test.requestID)); err != nil {
				t.Fatalf("ValidateRPCResponse() error = %v", err)
			}
		})
	}

	invalid := []struct {
		name      string
		body      string
		requestID string
	}{
		{name: "empty body", body: "", requestID: `1`},
		{name: "malformed JSON", body: `{`, requestID: `1`},
		{name: "wrong version", body: `{"jsonrpc":"1.0","id":1,"result":{}}`, requestID: `1`},
		{name: "missing id", body: `{"jsonrpc":"2.0","result":{}}`, requestID: `1`},
		{name: "id mismatch", body: `{"jsonrpc":"2.0","id":"other","result":{}}`, requestID: `"expected"`},
		{name: "numeric id mismatch", body: `{"jsonrpc":"2.0","id":2,"result":{}}`, requestID: `1`},
		{name: "type mismatch", body: `{"jsonrpc":"2.0","id":1,"result":{}}`, requestID: `"1"`},
		{name: "neither result nor error", body: `{"jsonrpc":"2.0","id":1}`, requestID: `1`},
		{name: "both result and error", body: `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1,"message":"x"}}`, requestID: `1`},
		{name: "null result", body: `{"jsonrpc":"2.0","id":1,"result":null}`, requestID: `1`},
		{name: "array result", body: `{"jsonrpc":"2.0","id":1,"result":[]}`, requestID: `1`},
		{name: "unknown field", body: `{"jsonrpc":"2.0","id":1,"result":{},"extra":1}`, requestID: `1`},
		{name: "trailing data", body: `{"jsonrpc":"2.0","id":1,"result":{}} {}`, requestID: `1`},
		{name: "error missing code", body: `{"jsonrpc":"2.0","id":1,"error":{"message":"bad"}}`, requestID: `1`},
		{name: "error non integer code", body: `{"jsonrpc":"2.0","id":1,"error":{"code":1.5,"message":"bad"}}`, requestID: `1`},
		{name: "error string code", body: `{"jsonrpc":"2.0","id":1,"error":{"code":"1","message":"bad"}}`, requestID: `1`},
		{name: "error missing message", body: `{"jsonrpc":"2.0","id":1,"error":{"code":-1}}`, requestID: `1`},
		{name: "error unknown field", body: `{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"bad","extra":1}}`, requestID: `1`},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if err := ValidateRPCResponse([]byte(test.body), []byte(test.requestID)); !errors.Is(err, ErrInvalidJSONRPC) {
				t.Fatalf("ValidateRPCResponse() error = %v, want ErrInvalidJSONRPC", err)
			}
		})
	}

	if _, err := DecodeJSONValue([]byte(`{"a":[1,2]}`)); err != nil {
		t.Fatalf("DecodeJSONValue() error = %v", err)
	}
	if _, err := DecodeJSONValue([]byte(`{`)); err == nil {
		t.Fatal("DecodeJSONValue(invalid) error = nil, want error")
	}
}
