package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/oauth"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
)

// FuzzToolList checks that an agent sees only the tools that it may call, that no cache
// shares the list, and that the rest of the answer stays as it is.
func FuzzToolList(f *testing.F) {
	rules, err := policy.LoadFile("../../configs/policy.example.json")
	if err != nil {
		f.Fatal(err)
	}
	agent, _ := rules.AgentByID("support-triage")
	principal := policy.Principal{Agent: agent, Claims: oauth.Claims{Scope: "mcp:tools:read"}}
	s := &proxy{MCPServer: MCPServer{Policy: rules}}

	for _, result := range []string{
		`{"tools":[{"name":"tickets.read"},{"name":"billing.refund"}],"nextCursor":"2","cacheScope":"public"}`,
		`{"tools":[{"name":"billing.refund","Name":"tickets.read"},{"name":7},{},null]}`,
		`{"tools":[],"Tools":[{"name":"billing.refund"}]}`,
		`{"tools":null,"cacheScope":"private","CacheScope":"public"}`,
	} {
		f.Add([]byte(`{"jsonrpc":"2.0","id":1,"result":` + result + `}`))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if guardrails.ValidateRPCResponse(body, json.RawMessage("1")) != nil {
			return // the agent gets an error
		}
		got, err := filterToolList(body, func(offered []json.RawMessage) ([]json.RawMessage, error) {
			return s.visibleTools(t.Context(), principal, offered)
		})
		if err != nil {
			return
		}
		var before, after struct {
			Result map[string]json.RawMessage `json:"result"`
		}
		if err := json.Unmarshal(got, &after); err != nil {
			t.Fatalf("%v: %s", err, got)
		}
		if err := json.Unmarshal(body, &before); err != nil {
			t.Fatal(err)
		}
		if len(before.Result) != len(after.Result) {
			t.Errorf("the result has other fields: %s", got)
		}
		for key, value := range after.Result {
			switch {
			case strings.EqualFold(key, "tools"):
				var shown []map[string]json.RawMessage
				if err := json.Unmarshal(value, &shown); err != nil {
					t.Fatalf("%v: %s", err, got)
				}
				for _, tool := range shown {
					var name string
					if err := json.Unmarshal(tool["name"], &name); err != nil || !rules.MayCall(agent.ID, principal.Claims.Scopes(), name) {
						t.Errorf("the agent sees the tool %q: %s", name, got)
					}
				}
			case strings.EqualFold(key, "cacheScope"):
				if string(value) != `"private"` {
					t.Errorf("a cache may share the list: %s", got)
				}
			default:
				want, _ := json.Marshal(before.Result[key])
				if string(value) != string(want) {
					t.Errorf("%s is %s, want %s", key, value, want)
				}
			}
		}
	})
}
