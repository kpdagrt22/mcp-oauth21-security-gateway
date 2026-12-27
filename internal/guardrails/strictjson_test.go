package guardrails

import (
	"errors"
	"strings"
	"testing"
)

func TestParseRPCRequestRejectsAmbiguousJSON(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"method in another case":    `{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"tools/list","params":{"name":"billing.refund"}}`,
		"only another case":         `{"jsonrpc":"2.0","id":1,"METHOD":"tools/list"}`,
		"unicode case folding":      `{"jsonrpc":"2.0","id":1,"method":"tools/call","param\u017f":{"name":"tickets.read"},"params":{"name":"billing.refund"}}`,
		"params in another case":    `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"billing.refund"},"Params":{"name":"tickets.read"}}`,
		"duplicate method":          `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/list"}`,
		"duplicate, escaped method": `{"jsonrpc":"2.0","id":1,"method":"tools/call","m\u0065thod":"tools/list"}`,
		"duplicate tool name":       `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"billing.refund","name":"tickets.read"}}`,
		"duplicate argument":        `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","arguments":{"tenant":"a","tenant":"b"}}}`,
		"duplicate inside an array": `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","arguments":{"list":[{"a":1,"a":2}]}}}`,
		"invalid UTF-8":             "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"tickets.read\xff\"}}",
	}
	for name, body := range tests {
		if _, err := ParseRPCRequest([]byte(body)); !errors.Is(err, ErrInvalidJSONRPC) {
			t.Errorf("%s: error = %v, want ErrInvalidJSONRPC", name, err)
		}
	}
}

func TestParseRPCRequestAcceptsUnambiguousJSON(t *testing.T) {
	t.Parallel()

	// Keys may repeat in different objects. The names that matter in params are up to
	// ToolCall and to the policy.
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"name":"y","list":[{"a":1},{"a":2},[],{}]}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"id":1,"ID":2}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"deep":` + strings.Repeat(`{"a":`, 500) + `1` + strings.Repeat(`}`, 500) + `}}}`,
	} {
		if _, err := ParseRPCRequest([]byte(body)); err != nil {
			t.Errorf("ParseRPCRequest(%.80s) error = %v", body, err)
		}
	}
}
