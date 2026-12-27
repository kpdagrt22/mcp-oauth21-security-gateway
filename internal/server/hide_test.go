package server

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

const hidePolicy = `{
	"version": "1.0",
	"agents": [{"id":"support-triage","subject":"agent:support-triage","scopes":["mcp:tools:read","mcp:tools:call"],"roles":["support-agent"]}],
	"tools": {
		"customers.read": {
			"requiredScopes":["mcp:tools:read"],
			"rules":[{"id":"allow-support","effect":"allow","roles":["support-agent"]}],
			"hideInResult":[{"field":"card","strategy":"mask"},{"field":"notes","strategy":"remove"}]
		},
		"tickets.read": {
			"requiredScopes":["mcp:tools:read"],
			"rules":[{"id":"allow-support","effect":"allow","roles":["support-agent"]}]
		}
	}
}`

// answer lets the MCP server give the same answer to every call.
func answer(status int, body string) func(http.ResponseWriter, []byte) {
	return func(w http.ResponseWriter, _ []byte) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// TestHiddenFieldsReachNeitherAgentNorAuditTrail also has the same calls in trial mode,
// which only says what the policy would hide.
func TestHiddenFieldsReachNeitherAgentNorAuditTrail(t *testing.T) {
	t.Parallel()
	const secret = "a-secret-note"
	const fields = `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"name":"Alice","card":"4111111111111111","notes":"a-secret-note"},` +
		`"content":[{"type":"text","text":"{\"name\":\"Alice\",\"card\":\"4111111111111111\",\"notes\":\"a-secret-note\"}"}]}}`
	for name, test := range map[string]struct {
		tool     string
		status   int
		response string

		want     []string // what the agent gets
		record   map[string]any
		inTrial  map[string]any
		noRecord bool
	}{
		"fields": {"customers.read", 200, fields,
			[]string{`"name":"Alice"`, `"card":"****1111"`, `\"card\":\"****1111\"`},
			map[string]any{"outcome": "allowed", "hidden_fields": 4.0},
			map[string]any{"outcome": "allowed", "would_hide_fields": 4.0}, false},
		"plain text": {"customers.read", 200, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"Alice: a-secret-note"}]}}`,
			[]string{`"isError":true`, "withheld"},
			map[string]any{"outcome": "withheld", "reason": "result_not_json", "hidden_fields": 0.0},
			map[string]any{"outcome": "allowed", "would_withhold": "result_not_json", "would_hide_fields": 0.0}, false},
		"error": {"customers.read", 200, `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"a-secret-note is too long"}}`,
			[]string{`"code":-32000`, "withheld"},
			map[string]any{"outcome": "withheld", "reason": "error_text"},
			map[string]any{"outcome": "allowed", "would_withhold": "error_text"}, false},
		"error with status 400": {"customers.read", 400, `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"a-secret-note is too long"}}`,
			[]string{`"code":-32602`, "withheld"}, nil, nil, true},
		"not valid": {"customers.read", 200, `{"jsonrpc":"2.0","id":1,"result":{"content":[],"Content":[{"type":"text","text":"a-secret-note"}]}}`,
			[]string{"invalid_upstream_response"}, nil,
			map[string]any{"outcome": "allowed", "would_withhold": "result_invalid"}, true},
	} {
		for _, trialMode := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, trial mode %t", name, trialMode), func(t *testing.T) {
				t.Parallel()
				env := newMCPTestEnv(t, []byte(hidePolicy), 4096, answer(test.status, test.response))
				env.restart(trialMode)
				got := env.post(t, env.token(t, nil), toolCallBody(t, 1, test.tool, map[string]any{})).Body.String()

				want := test.record
				if trialMode {
					want = test.inTrial
					if got != test.response {
						t.Errorf("in trial mode, the agent gets %s", got)
					}
				} else {
					for _, part := range test.want {
						if !strings.Contains(got, part) {
							t.Errorf("the agent gets %s, want %s in it", got, part)
						}
					}
					if everything := got + fmt.Sprint(env.decryptedEvents(t)); strings.Contains(everything, secret) || strings.Contains(everything, "4111111111111111") {
						t.Errorf("a hidden field is in the answer or in the audit trail: %s", everything)
					}
				}
				events := env.eventsByType(t, "mcp.tool.completed")
				if want == nil {
					if len(events) != 0 {
						t.Errorf("records = %v, want none", events)
					}
					return
				}
				if len(events) != 1 {
					t.Fatalf("records = %v, want one", env.decryptedEvents(t))
				}
				trace := events[0]["trace"].(map[string]any)
				for key, value := range want {
					if trace[key] != value {
						t.Errorf("record has %s = %v, want %v", key, trace[key], value)
					}
				}
			})
		}
	}
}

func TestToolWithoutHiddenFieldsIsNotChanged(t *testing.T) {
	t.Parallel()
	const response = `{"jsonrpc":"2.0", "id":1, "result":{"content":[{"type":"text","text":"card 7"}]}}`
	env := newMCPTestEnv(t, []byte(hidePolicy), 4096, answer(200, response))
	if got := env.post(t, env.token(t, nil), toolCallBody(t, 1, "tickets.read", map[string]any{})).Body.String(); got != response {
		t.Errorf("the agent gets %s", got)
	}
	trace := env.eventsByType(t, "mcp.tool.completed")[0]["trace"].(map[string]any)
	if _, ok := trace["hidden_fields"]; ok {
		t.Errorf("record = %v, but no field is hidden", trace)
	}
}

// Clients compare a result with the schema, and refuse it if a required field is missing.
func TestToolWithHiddenFieldsHasNoOutputSchema(t *testing.T) {
	t.Parallel()
	const response = `{"jsonrpc":"2.0","id":1,"result":{"tools":[` +
		`{"name":"customers.read","inputSchema":{"maximum":12345678901234567890},"outputSchema":{"required":["notes"]}},` +
		`{"name":"tickets.read","outputSchema":{"required":["id"]}}]}}`
	for trialMode, want := range map[bool]int{false: 1, true: 2} {
		env := newMCPTestEnv(t, []byte(hidePolicy), 4096, answer(200, response))
		env.restart(trialMode)
		got := env.post(t, env.token(t, nil), rpcBody(t, 1, "tools/list", nil)).Body.String()
		if strings.Count(got, "outputSchema") != want || !strings.Contains(got, `{"maximum":12345678901234567890}`) ||
			!strings.Contains(got, `{"name":"tickets.read","outputSchema":{"required":["id"]}}`) {
			t.Errorf("trial mode %t: the agent gets %s", trialMode, got)
		}
	}
}
