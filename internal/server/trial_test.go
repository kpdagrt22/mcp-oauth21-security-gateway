package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/tools"
)

// restart starts the gateway again with the same data, but in another mode.
func (e *mcpTestEnv) restart(trialMode bool) (log *bytes.Buffer) {
	log = &bytes.Buffer{}
	deps := e.server.deps
	deps.MCPServers = []MCPServer{e.proxy().MCPServer}
	deps.MCPServers[0].TrialMode = trialMode
	e.server = New(config.Defaults(), slog.New(slog.NewJSONHandler(log, nil)), deps)
	return log
}

// The same calls in both modes: what the policy refuses in normal mode, it only
// reports in trial mode, with the same reason.
func TestTrialModeReportsWhatThePolicyWouldRefuse(t *testing.T) {
	t.Parallel()
	fine := map[string]any{"tenant": "acme-dev", "priority": "low"}
	for name, test := range map[string]struct {
		tool      string
		arguments map[string]any
		earlier   int // calls before this one that are fine
		status    int
		eventType string
		reason    string
		rule      string
	}{
		"no rule allows it": {"tickets.read", map[string]any{"tenant": "other", "internal_notes": "hidden"}, 0,
			http.StatusForbidden, "mcp.tool.denied", "no_matching_allow", ""},
		"a rule denies it": {"tickets.update", map[string]any{"tenant": "acme-dev", "priority": "critical"}, 0,
			http.StatusForbidden, "mcp.tool.denied", "explicit_deny", "deny-critical-priority-for-support"},
		"scope is missing": {"billing.refund", map[string]any{}, 0,
			http.StatusForbidden, "mcp.tool.denied", "missing_required_scope", ""},
		"not in the policy": {"tickets.delete", map[string]any{}, 0,
			http.StatusForbidden, "mcp.tool.denied", "tool_not_found", ""},
		"too many calls": {"tickets.update", fine, 20,
			http.StatusTooManyRequests, "mcp.tool.rate_limited", "rate_limited", ""},
	} {
		for _, trialMode := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, trial mode %t", name, trialMode), func(t *testing.T) {
				t.Parallel()
				env := newMCPTestEnv(t, nil, 4096, nil)
				env.restart(trialMode)
				token := env.token(t, nil)
				for range test.earlier {
					if rec := env.post(t, token, toolCallBody(t, 1, test.tool, fine)); rec.Code != http.StatusOK {
						t.Fatalf("earlier call = %d %s", rec.Code, rec.Body)
					}
				}
				rec := env.post(t, token, toolCallBody(t, 1, test.tool, test.arguments))

				status, forwarded, eventType, decision := test.status, test.earlier, test.eventType, ""
				if trialMode {
					status, forwarded, eventType, decision = http.StatusOK, test.earlier+1, "mcp.tool.would_deny", "would_deny"
				}
				if rec.Code != status || env.callsForwarded() != forwarded {
					t.Errorf("answer = %d %s with %d forwarded calls, want %d with %d", rec.Code, rec.Body, env.callsForwarded(), status, forwarded)
				}
				events := env.eventsByType(t, eventType)
				if len(events) != 1 {
					t.Fatalf("records = %v, want one %s", env.decryptedEvents(t), eventType)
				}
				trace := events[0]["trace"].(map[string]any)
				if trace["tool"] != test.tool || trace["reason"] != test.reason || trace["rule_id"] != test.rule {
					t.Errorf("record = %v, want %s because of %s %s", trace, test.tool, test.reason, test.rule)
				}
				if strings.Contains(fmt.Sprint(env.decryptedEvents(t)), "hidden") {
					t.Error("the audit trail contains an argument that the policy removes")
				}

				metrics := env.metricsText(t)
				for line, want := range map[string]bool{
					"\ngateway_trial_mode{server=\"\"} 1\n":                                                      trialMode,
					"\ngateway_trial_mode{server=\"\"} 0\n":                                                      !trialMode,
					`gateway_mcp_decisions_total{decision="would_deny",server=""} 1`:                             decision != "",
					fmt.Sprintf(`gateway_mcp_decisions_total{decision="allow",server=""} %d`+"\n", test.earlier): true,
				} {
					if strings.Contains(metrics, line) != want {
						t.Errorf("metrics have %q = %t, want %t", line, !want, want)
					}
				}
			})
		}
	}
}

func TestTrialModeSaysThatItDoesNotProtect(t *testing.T) {
	t.Parallel()
	env := newMCPTestEnv(t, nil, 4096, nil)
	if log := env.restart(true).String(); !strings.Contains(log, `"level":"WARN"`) || !strings.Contains(log, "TRIAL MODE") {
		t.Errorf("log at the start = %q, want a warning", log)
	}
	if log := env.restart(false).String(); log != "" {
		t.Errorf("log at the start = %q, want nothing", log)
	}
}

func TestTrialModeShowsEveryTool(t *testing.T) {
	t.Parallel()
	upstream := &fakeUpstream{}
	upstream.offer(readTool, otherTool)
	env := newMCPTestEnv(t, nil, 4096, upstream.serve)
	if list := env.listTools(t); strings.Contains(list, "not.in.policy") {
		t.Fatalf("list in normal mode = %s", list)
	}
	env.restart(true)
	if list := env.listTools(t); !strings.Contains(list, "not.in.policy") || !strings.Contains(list, "tickets.read") {
		t.Errorf("list = %s, want every tool", list)
	}
}

func TestTrialModeStaysStrictOtherwise(t *testing.T) {
	t.Parallel()
	env, upstream := newApprovedToolsEnv(t)
	upstream.offer(readTool, updateTool, otherTool)
	content, err := tools.Render([]json.RawMessage{json.RawMessage(updateTool), json.RawMessage(otherTool)}, "")
	if err != nil {
		t.Fatal(err)
	}
	if env.proxy().ApprovedTools, err = tools.Parse(content); err != nil {
		t.Fatal(err)
	}
	env.restart(true)

	if rec := env.post(t, "", toolCallBody(t, 1, "tickets.update", nil)); rec.Code != http.StatusUnauthorized {
		t.Errorf("call without a token = %d, want 401", rec.Code)
	}
	if rec := env.post(t, env.token(t, nil), rpcBody(t, 1, "resources/list", nil)); rec.Code != http.StatusForbidden {
		t.Errorf("resources/list = %d, want 403", rec.Code)
	}
	if env.callsForwarded() != 0 {
		t.Error("the MCP server got a refused request")
	}
	if list := env.listTools(t); strings.Contains(list, "tickets.read") || !strings.Contains(list, "not.in.policy") {
		t.Errorf("list = %s, want the approved tools", list)
	}
	got := []string{env.callTool(t, "tickets.read"), env.callTool(t, "not.in.policy")}
	if want := []string{"403 tool_not_approved", "200"}; !slices.Equal(got, want) {
		t.Errorf("calls of a tool that is only in the policy, and one that is only approved = %v, want %v", got, want)
	}
}
