package policy

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadExamplePolicy(t *testing.T) *Policy {
	t.Helper()
	p, err := LoadFile("../../configs/policy.example.json")
	if err != nil {
		t.Fatalf("LoadFile(example) error = %v", err)
	}
	return p
}

func TestExamplePoliciesLoad(t *testing.T) {
	paths, err := filepath.Glob("../../examples/*/policy.json")
	if err != nil || len(paths) == 0 {
		t.Fatalf("found no example policies (error: %v)", err)
	}
	for _, path := range paths {
		if _, err := LoadFile(path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
}

func exampleBytes(t *testing.T) []byte {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS("../.."), "configs/policy.example.json")
	if err != nil {
		t.Fatalf("read example policy: %v", err)
	}
	return data
}

func decodeExample(t *testing.T) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(exampleBytes(t), &doc); err != nil {
		t.Fatalf("json.Unmarshal(example) error = %v", err)
	}
	return doc
}

func encodePolicy(t *testing.T, doc any) []byte {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("json.Marshal(policy) error = %v", err)
	}
	return data
}

func TestLoadExampleAndLookups(t *testing.T) {
	t.Parallel()
	p := loadExamplePolicy(t)

	agent, ok := p.AgentByID("support-triage")
	if !ok || agent.Subject != "agent:support-triage" {
		t.Fatalf("AgentByID() = %+v, %v", agent, ok)
	}
	if _, ok := p.AgentByID("missing"); ok {
		t.Fatal("AgentByID(missing) = true, want false")
	}
	if bySubject, ok := p.AgentBySubject("agent:support-triage"); !ok || bySubject.ID != "support-triage" {
		t.Fatalf("AgentBySubject() = %+v, %v", bySubject, ok)
	}
	if _, ok := p.AgentBySubject("agent:missing"); ok {
		t.Fatal("AgentBySubject(missing) = true, want false")
	}
	subject, scopes, ok := p.AgentForToken("support-triage")
	if !ok || subject != "agent:support-triage" || len(scopes) != 2 {
		t.Fatalf("AgentForToken() = %q, %v, %v", subject, scopes, ok)
	}
	scopes[0] = "mutated"
	if _, freshScopes, ok := p.AgentForToken("support-triage"); !ok || freshScopes[0] == "mutated" {
		t.Fatal("AgentForToken returned aliased scope slice")
	}
	if _, _, ok := p.AgentForToken("missing"); ok {
		t.Fatal("AgentForToken(missing) = true, want false")
	}
	tool, ok := p.Tool("tickets.read")
	if !ok || tool.RequiredScopes[0] != "mcp:tools:read" || len(tool.Rules) == 0 {
		t.Fatalf("Tool(tickets.read) = %+v, %v", tool, ok)
	}
	if _, ok := p.Tool("missing.tool"); ok {
		t.Fatal("Tool(missing) = true, want false")
	}
}

func TestLoadUppercaseToolNames(t *testing.T) {
	t.Parallel()
	doc := decodeExample(t)
	tools := doc["tools"].(map[string]any)
	tools["getUser"] = tools["tickets.read"]
	tools["DATA_EXPORT_v2"] = tools["tickets.read"]
	delete(tools, "tickets.read")

	p, err := Load(encodePolicy(t, doc))
	if err != nil {
		t.Fatalf("Load(uppercase tool names) error = %v", err)
	}
	scopes := []string{"mcp:tools:read", "mcp:tools:call"}
	args := map[string]any{"tenant": "acme-dev"}
	if decision := p.Authorize("support-triage", scopes, "getUser", args); !decision.Allowed {
		t.Fatalf("Authorize(getUser) = %+v, want allowed", decision)
	}
	if decision := p.Authorize("support-triage", scopes, "getuser", args); decision.Allowed || decision.Reason != "tool_not_found" {
		t.Fatalf("Authorize(getuser) = %+v, want tool_not_found denial", decision)
	}

	tools["get user"] = tools["getUser"]
	if _, err := Load(encodePolicy(t, doc)); err == nil {
		t.Fatal("Load(tool name with space) error = nil, want error")
	}
}

func TestLoadRejectsInvalidPolicies(t *testing.T) {
	t.Parallel()

	if _, err := Load([]byte("  ")); err == nil {
		t.Fatal("Load(empty) error = nil, want error")
	}
	if _, err := Load([]byte(`{"version":"1.0"`)); err == nil {
		t.Fatal("Load(malformed JSON) error = nil, want error")
	}
	twice := strings.Replace(string(encodePolicy(t, decodeExample(t))), `"rules":[`, `"rules":[{"id":"first","effect":"deny"}],"rules":[`, 1)
	if _, err := Load([]byte(twice)); err == nil || !strings.Contains(err.Error(), `duplicate object key "rules"`) {
		t.Fatalf("Load(two lists of rules) error = %v, want one about the duplicate key", err)
	}
	if _, err := LoadFile(""); err == nil {
		t.Fatal("LoadFile(empty path) error = nil, want error")
	}
	if _, err := LoadFile("../../configs/does-not-exist.json"); err == nil {
		t.Fatal("LoadFile(missing) error = nil, want error")
	}

	tests := []struct {
		name    string
		mutate  func(map[string]any)
		wantErr string
	}{
		{
			name: "unknown top-level field",
			mutate: func(doc map[string]any) {
				doc["unexpected"] = true
			},
			wantErr: "schema validation",
		},
		{
			name: "invalid rule effect",
			mutate: func(doc map[string]any) {
				tool := doc["tools"].(map[string]any)["tickets.read"].(map[string]any)
				tool["rules"].([]any)[0].(map[string]any)["effect"] = "permit"
			},
			wantErr: "schema validation",
		},
		{
			name: "hidden field without a strategy",
			mutate: func(doc map[string]any) {
				tool := doc["tools"].(map[string]any)["tickets.read"].(map[string]any)
				tool["hideInResult"] = []any{map[string]any{"field": "card"}}
			},
			wantErr: "schema validation",
		},
		{
			name: "hidden field with an empty name in its path",
			mutate: func(doc map[string]any) {
				tool := doc["tools"].(map[string]any)["tickets.read"].(map[string]any)
				tool["hideInResult"] = []any{map[string]any{"field": "customer..card", "strategy": "remove"}}
			},
			wantErr: "schema validation",
		},
		{
			name: "missing tools",
			mutate: func(doc map[string]any) {
				delete(doc, "tools")
			},
			wantErr: "schema validation",
		},
		{
			name: "duplicate agent ID",
			mutate: func(doc map[string]any) {
				agents := doc["agents"].([]any)
				duplicate := map[string]any{}
				for key, value := range agents[0].(map[string]any) {
					duplicate[key] = value
				}
				duplicate["subject"] = "agent:other-subject"
				doc["agents"] = append(agents, duplicate)
			},
			wantErr: "duplicate agent id",
		},
		{
			name: "duplicate agent subject",
			mutate: func(doc map[string]any) {
				agents := doc["agents"].([]any)
				duplicate := map[string]any{}
				for key, value := range agents[0].(map[string]any) {
					duplicate[key] = value
				}
				duplicate["id"] = "other-agent"
				doc["agents"] = append(agents, duplicate)
			},
			wantErr: "duplicate agent subject",
		},
		{
			name: "subject does not bind agent ID",
			mutate: func(doc map[string]any) {
				agent := doc["agents"].([]any)[0].(map[string]any)
				agent["subject"] = "agent:different"
			},
			wantErr: "subject must equal",
		},
		{
			name: "duplicate rule ID",
			mutate: func(doc map[string]any) {
				tool := doc["tools"].(map[string]any)["tickets.read"].(map[string]any)
				rules := tool["rules"].([]any)
				duplicate := map[string]any{}
				for key, value := range rules[0].(map[string]any) {
					duplicate[key] = value
				}
				tool["rules"] = append(rules, duplicate)
			},
			wantErr: "duplicate rule id",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			doc := decodeExample(t)
			test.mutate(doc)
			if _, err := Load(encodePolicy(t, doc)); err == nil || !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("Load() error = %v, want error containing %q", err, test.wantErr)
			}
		})
	}
}

func TestAuthorizeExamplePolicy(t *testing.T) {
	t.Parallel()
	p := loadExamplePolicy(t)
	readScopes := []string{"mcp:tools:read", "mcp:tools:call"}

	tests := []struct {
		name       string
		agentID    string
		scopes     []string
		tool       string
		arguments  map[string]any
		wantAllow  bool
		wantReason string
		wantRule   string
	}{
		{
			name: "allowed same tenant read", agentID: "support-triage", scopes: readScopes, tool: "tickets.read",
			arguments: map[string]any{"tenant": "acme-dev", "customer": map[string]any{"email": "a@example.com"}},
			wantAllow: true, wantReason: "allowed", wantRule: "allow-same-tenant-support",
		},
		{
			name: "cross tenant read denied", agentID: "support-triage", scopes: readScopes, tool: "tickets.read",
			arguments: map[string]any{"tenant": "other-tenant"},
			wantAllow: false, wantReason: "no_matching_allow",
		},
		{
			name: "missing argument denied", agentID: "support-triage", scopes: readScopes, tool: "tickets.read",
			arguments: map[string]any{},
			wantAllow: false, wantReason: "no_matching_allow",
		},
		{
			name: "missing required scope", agentID: "support-triage", scopes: []string{"mcp:tools:call"}, tool: "tickets.read",
			arguments: map[string]any{"tenant": "acme-dev"},
			wantAllow: false, wantReason: "missing_required_scope",
		},
		{
			name: "scope outside agent policy", agentID: "support-triage", scopes: []string{"mcp:tools:read", "admin"}, tool: "tickets.read",
			arguments: map[string]any{"tenant": "acme-dev"},
			wantAllow: false, wantReason: "scope_not_allowed",
		},
		{
			name: "unknown agent", agentID: "missing", scopes: readScopes, tool: "tickets.read",
			arguments: map[string]any{"tenant": "acme-dev"},
			wantAllow: false, wantReason: "agent_not_found",
		},
		{
			name: "unknown tool", agentID: "support-triage", scopes: readScopes, tool: "unknown.tool",
			arguments: map[string]any{},
			wantAllow: false, wantReason: "tool_not_found",
		},
		{
			name: "billing tool lacks scope", agentID: "support-triage", scopes: readScopes, tool: "billing.refund",
			arguments: map[string]any{},
			wantAllow: false, wantReason: "missing_required_scope",
		},
		{
			name: "explicit deny for critical priority", agentID: "support-triage", scopes: readScopes, tool: "tickets.update",
			arguments: map[string]any{"tenant": "acme-dev", "priority": "critical"},
			wantAllow: false, wantReason: "explicit_deny", wantRule: "deny-critical-priority-for-support",
		},
		{
			name: "allow update for non-critical same tenant", agentID: "support-triage", scopes: readScopes, tool: "tickets.update",
			arguments: map[string]any{"tenant": "acme-dev", "priority": "high"},
			wantAllow: true, wantReason: "allowed", wantRule: "allow-same-tenant-support",
		},
		{
			name: "cross tenant update denied", agentID: "support-triage", scopes: readScopes, tool: "tickets.update",
			arguments: map[string]any{"tenant": "other-tenant", "priority": "low"},
			wantAllow: false, wantReason: "no_matching_allow",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			decision := p.Authorize(test.agentID, test.scopes, test.tool, test.arguments)
			if decision.Allowed != test.wantAllow || decision.Reason != test.wantReason {
				t.Fatalf("Authorize() = %+v, want allowed=%v reason=%q", decision, test.wantAllow, test.wantReason)
			}
			if test.wantRule != "" && decision.RuleID != test.wantRule {
				t.Errorf("RuleID = %q, want %q", decision.RuleID, test.wantRule)
			}
		})
	}
}

func TestExplicitDenyOverridesAllowRegardlessOfOrder(t *testing.T) {
	t.Parallel()

	raw := []byte(`{
		"version": "1.0",
		"agents": [{
			"id": "test-agent",
			"subject": "agent:test-agent",
			"scopes": ["scope:read", "scope:write"],
			"roles": ["tester", "other-role"],
			"attributes": {"tenant": "acme-dev", "clearance": "standard", "level": 2, "active": true}
		}],
		"tools": {
			"test.echo": {
				"requiredScopes": ["scope:read"],
				"rules": [
					{"id": "allow-first", "effect": "allow", "roles": ["tester"]},
					{"id": "deny-second", "effect": "deny", "roles": ["tester"], "when": {"attribute": "arguments.target", "operator": "equals", "value": "blocked"}},
					{"id": "allow-after-deny", "effect": "allow"}
				]
			},
			"test.deny-all": {
				"requiredScopes": ["scope:read"],
				"rules": [
					{"id": "allow-tester", "effect": "allow", "roles": ["tester"]},
					{"id": "deny-tester", "effect": "deny", "roles": ["tester"]}
				]
			},
			"test.role-limited": {
				"requiredScopes": ["scope:read"],
				"rules": [
					{"id": "allow-other-role", "effect": "allow", "roles": ["other-role"]}
				]
			}
		}
	}`)
	p, err := Load(raw)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	denied := p.Authorize("test-agent", []string{"scope:read"}, "test.echo", map[string]any{"target": "blocked"})
	if denied.Allowed || denied.Reason != "explicit_deny" || denied.RuleID != "deny-second" {
		t.Fatalf("explicit deny evaluation = %+v, want deny-second", denied)
	}
	allowed := p.Authorize("test-agent", []string{"scope:read"}, "test.echo", map[string]any{"target": "safe"})
	if !allowed.Allowed || allowed.RuleID != "allow-first" {
		t.Fatalf("non-matching deny evaluation = %+v, want allowed", allowed)
	}
	denyAll := p.Authorize("test-agent", []string{"scope:read"}, "test.deny-all", nil)
	if denyAll.Allowed || denyAll.Reason != "explicit_deny" || denyAll.RuleID != "deny-tester" {
		t.Fatalf("deny override evaluation = %+v, want deny-tester", denyAll)
	}
	roleAllowed := p.Authorize("test-agent", []string{"scope:read"}, "test.role-limited", nil)
	if !roleAllowed.Allowed || roleAllowed.RuleID != "allow-other-role" {
		t.Fatalf("role matching evaluation = %+v, want allowed", roleAllowed)
	}
}

func TestLoadAndAuthorizeNumericConditions(t *testing.T) {
	t.Parallel()
	for _, operator := range []string{"greaterThan", "lessThan"} {
		for _, operand := range []map[string]any{{"value": 100.5}, {"valueFrom": "arguments.limit"}} {
			doc := decodeExample(t)
			tool := doc["tools"].(map[string]any)["tickets.read"].(map[string]any)
			rule := tool["rules"].([]any)[0].(map[string]any)
			when := map[string]any{"attribute": "arguments.amount", "operator": operator}
			for k, v := range operand {
				when[k] = v
			}
			rule["when"] = when
			p, err := Load(encodePolicy(t, doc))
			if err != nil {
				t.Errorf("load %s %v: %v", operator, operand, err)
				continue
			}
			for _, amount := range []float64{100.4, 100.5, 100.6} {
				args := map[string]any{"amount": amount, "limit": 100.5}
				want := operator == "greaterThan" && amount > 100.5 || operator == "lessThan" && amount < 100.5
				if got := p.Authorize("support-triage", []string{"mcp:tools:read"}, "tickets.read", args); got.Allowed != want {
					t.Errorf("%s %v amount %v: allowed %v, want %v", operator, operand, amount, got.Allowed, want)
				}
			}
			for _, bad := range []any{"100", true, nil, []any{1}} {
				delete(when, "valueFrom")
				when["value"] = bad
				if _, err := Load(encodePolicy(t, doc)); err == nil {
					t.Errorf("load %s accepted nonnumeric operand %#v", operator, bad)
				}
			}
		}
	}
}

func TestNumericUpperLimitFailsClosed(t *testing.T) {
	t.Parallel()
	doc := decodeExample(t)
	tool := doc["tools"].(map[string]any)["tickets.read"].(map[string]any)
	rule := tool["rules"].([]any)[0].(map[string]any)
	rule["when"] = map[string]any{
		"attribute": "arguments.amount",
		"operator":  "lessThan",
		"value":     100.5,
	}
	p, err := Load(encodePolicy(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args map[string]any
		want bool
	}{
		{"below limit", map[string]any{"amount": json.Number("100.4")}, true},
		{"equal", map[string]any{"amount": json.Number("100.5")}, false},
		{"above", map[string]any{"amount": json.Number("100.6")}, false},
		{"missing", map[string]any{}, false},
		{"numeric text", map[string]any{"amount": "1000"}, false},
		{"unrepresentable exponent", map[string]any{"amount": json.Number("1e1000001")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := p.Authorize("support-triage", []string{"mcp:tools:read"}, "tickets.read", tc.args)
			if got.Allowed != tc.want {
				t.Errorf("allowed = %v, want %v (%+v)", got.Allowed, tc.want, got)
			}
		})
	}
}

func TestMayCall(t *testing.T) {
	t.Parallel()

	rules := map[string]string{
		"always":           `{"id": "allow-all", "effect": "allow"}`,
		"own-role":         `{"id": "allow-role", "effect": "allow", "roles": ["tester"]}`,
		"other-role":       `{"id": "allow-role", "effect": "allow", "roles": ["admin"]}`,
		"own-attribute":    `{"id": "allow-eu", "effect": "allow", "when": {"attribute": "agent.attributes.region", "operator": "equals", "value": "eu"}}`,
		"other-attribute":  `{"id": "allow-us", "effect": "allow", "when": {"attribute": "agent.attributes.region", "operator": "equals", "value": "us"}}`,
		"some-arguments":   `{"id": "allow-small", "effect": "allow", "when": {"attribute": "arguments.amount", "operator": "lessThan", "value": 5}}`,
		"own-region":       `{"id": "allow-own", "effect": "allow", "when": {"attribute": "agent.attributes.region", "operator": "equals", "valueFrom": "arguments.region"}}`,
		"unset-attribute":  `{"id": "allow-own", "effect": "allow", "when": {"attribute": "agent.attributes.tenant", "operator": "equals", "valueFrom": "arguments.tenant"}}`,
		"all-possible":     `{"id": "allow", "effect": "allow", "when": {"all": [{"attribute": "agent.attributes.region", "operator": "equals", "value": "eu"}, {"attribute": "arguments.amount", "operator": "lessThan", "value": 5}]}}`,
		"all-impossible":   `{"id": "allow", "effect": "allow", "when": {"all": [{"attribute": "agent.attributes.region", "operator": "equals", "value": "us"}, {"attribute": "arguments.amount", "operator": "lessThan", "value": 5}]}}`,
		"any-possible":     `{"id": "allow", "effect": "allow", "when": {"any": [{"attribute": "agent.attributes.region", "operator": "equals", "value": "us"}, {"attribute": "arguments.amount", "operator": "lessThan", "value": 5}]}}`,
		"denied":           `{"id": "allow", "effect": "allow"}, {"id": "deny", "effect": "deny", "roles": ["tester"]}`,
		"denied-first":     `{"id": "deny", "effect": "deny"}, {"id": "allow", "effect": "allow"}`,
		"denied-sometimes": `{"id": "allow", "effect": "allow"}, {"id": "deny", "effect": "deny", "when": {"attribute": "arguments.amount", "operator": "greaterThan", "value": 5}}`,
		"denied-region":    `{"id": "allow", "effect": "allow"}, {"id": "deny", "effect": "deny", "when": {"any": [{"attribute": "agent.attributes.region", "operator": "equals", "value": "eu"}, {"attribute": "arguments.amount", "operator": "greaterThan", "value": 5}]}}`,
		"denied-others":    `{"id": "allow", "effect": "allow"}, {"id": "deny", "effect": "deny", "when": {"attribute": "agent.attributes.region", "operator": "equals", "value": "us"}}`,
	}
	want := map[string]bool{
		"always": true, "own-role": true, "own-attribute": true, "some-arguments": true, "own-region": true,
		"all-possible": true, "any-possible": true, "denied-sometimes": true, "denied-others": true,
	}

	tools := make([]string, 0, len(rules)+1)
	for name, rule := range rules {
		tools = append(tools, `"`+name+`": {"requiredScopes": ["scope:read"], "rules": [`+rule+`]}`)
	}
	tools = append(tools, `"other-scope": {"requiredScopes": ["scope:write"], "rules": [{"id": "allow", "effect": "allow"}]}`)
	p, err := Load([]byte(`{
		"version": "1.0",
		"agents": [{
			"id": "test-agent", "subject": "agent:test-agent",
			"scopes": ["scope:read", "scope:write"], "roles": ["tester"], "attributes": {"region": "eu"}
		}],
		"tools": {` + strings.Join(tools, ",") + `}
	}`))
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	for name := range rules {
		if got := p.MayCall("test-agent", []string{"scope:read"}, name); got != want[name] {
			t.Errorf("MayCall(%s) = %v, want %v", name, got, want[name])
		}
	}
	for name, got := range map[string]bool{
		"missing scope": p.MayCall("test-agent", []string{"scope:read"}, "other-scope"),
		"unknown tool":  p.MayCall("test-agent", []string{"scope:read"}, "unknown"),
		"unknown agent": p.MayCall("other-agent", []string{"scope:read"}, "always"),
		"foreign scope": p.MayCall("test-agent", []string{"scope:read", "admin"}, "always"),
	} {
		if got {
			t.Errorf("MayCall with %s = true, want false", name)
		}
	}
}
