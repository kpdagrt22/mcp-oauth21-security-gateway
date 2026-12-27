package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/audit"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
)

const permissionsPolicy = `{
  "version": "1.0",
  "agents": [
    {"id": "triage", "subject": "agent:triage", "scopes": ["mcp:tools:read"], "roles": ["support"]},
    {"id": "admin", "subject": "agent:admin", "scopes": ["mcp:tools:read", "mcp:tools:call"], "roles": ["support"]}
  ],
  "tools": {
    "tickets.read": {"requiredScopes": ["mcp:tools:read"], "rules": [{"id": "support", "effect": "allow", "roles": ["support"]}]},
    "tickets.update": {"requiredScopes": ["mcp:tools:call"], "rules": [{"id": "support", "effect": "allow", "roles": ["support"]}]},
    "billing.refund": {"requiredScopes": ["mcp:tools:call"], "rules": [{"id": "billing", "effect": "allow", "roles": ["billing"]}]}
  }
}`

func TestPermissionReport(t *testing.T) {
	policyEngine, err := policy.Load([]byte(permissionsPolicy))
	if err != nil {
		t.Fatal(err)
	}
	since := time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)
	last := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
	used := map[audit.AgentTool]audit.ToolUse{
		{Agent: "admin", Tool: "tickets.read"}:    {Calls: 12, Last: last},
		{Agent: "triage", Tool: "tickets.read"}:   {Calls: 3, Last: last},
		{Agent: "triage", Tool: "billing.refund"}: {Calls: 1, Last: last}, // the policy does not allow it any more
		{Agent: "gone", Tool: "tickets.read"}:     {Calls: 1, Last: last},
	}
	late := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	early := since.AddDate(0, 0, -1)
	for _, test := range []struct {
		name, agent string
		start       *time.Time
		unused      bool
		want        string
	}{
		{"all", "", &early, false, `AGENT   TOOL            CALLS  LAST USED (UTC)
admin   tickets.read    12     2026-12-24 09:30
admin   tickets.update  0      -
triage  tickets.read    3      2026-12-24 09:30

Not used since 2026-09-28: 1 of 3 permissions.
`},
		{"only unused, short trail", "", &late, true, `AGENT  TOOL            CALLS  LAST USED (UTC)
admin  tickets.update  0      -

Not used since 2026-09-28: 1 of 3 permissions.
The audit trail in the database only starts on 2026-12-01. Calls before that are not in this list.
`},
		{"nothing unused", "triage", &early, true, "Not used since 2026-09-28: 0 of 1 permissions.\n"},
		{"no trail", "triage", nil, true, "Not used since 2026-09-28: 0 of 1 permissions.\nThe audit trail is empty, so this says nothing yet.\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			report := permissionReport{Since: since, TrailStart: test.start, Permissions: listPermissions("", policyEngine, used, test.agent)}
			var out strings.Builder
			if err := printPermissions(&out, report, test.unused, false); err != nil || out.String() != test.want {
				t.Errorf("report = %v\n%s\nwant\n%s", err, out.String(), test.want)
			}
		})
	}
}

func TestPermissionReportOfSeveralServers(t *testing.T) {
	policyEngine, err := policy.Load([]byte(permissionsPolicy))
	if err != nil {
		t.Fatal(err)
	}
	last := time.Date(2026, 12, 24, 9, 30, 0, 0, time.UTC)
	used := map[audit.AgentTool]audit.ToolUse{
		{Agent: "triage", Tool: "tickets.read"}:                    {Calls: 3, Last: last.AddDate(0, 0, -1)}, // before the list of servers
		{Server: "tickets", Agent: "triage", Tool: "tickets.read"}: {Calls: 2, Last: last},
	}
	report := permissionReport{Since: last, TrailStart: &last}
	for _, server := range []string{"archive", "tickets"} {
		report.Permissions = append(report.Permissions, listPermissions(server, policyEngine, used, "triage")...)
	}
	const want = `SERVER   AGENT   TOOL          CALLS  LAST USED (UTC)
archive  triage  tickets.read  3      2026-12-23 09:30
tickets  triage  tickets.read  5      2026-12-24 09:30

Not used since 2026-12-24: 0 of 2 permissions.
`
	var out strings.Builder
	if err := printPermissions(&out, report, false, false); err != nil || out.String() != want {
		t.Errorf("report = %v\n%s\nwant\n%s", err, out.String(), want)
	}
}

func TestPermissionsCommand(t *testing.T) {
	gateway := startTestGateway(t)
	if status := gateway.callTool(gateway.signIn()); status != http.StatusOK {
		t.Fatalf("call = %d, want 200", status)
	}
	out, err := runCommand(permissionsCommand, "-json")
	if err != nil {
		t.Fatal(err)
	}
	var report permissionReport
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Permissions) != 2 || report.TrailStart == nil || time.Since(*report.TrailStart).Abs() > time.Minute {
		t.Fatalf("report = %s", out)
	}
	if read := report.Permissions[0]; read.Agent != "support-triage" || read.Tool != "tickets.read" || read.Calls != 1 || read.LastUsed == nil {
		t.Errorf("used permission = %+v", read)
	}
	if update := report.Permissions[1]; update.Tool != "tickets.update" || update.Calls != 0 || update.LastUsed != nil {
		t.Errorf("unused permission = %+v", update)
	}

	out, err = runCommand(permissionsCommand, "-unused", "-agent", "support-triage")
	if err != nil || strings.Contains(out, "tickets.read") || !strings.Contains(out, "support-triage  tickets.update  0") ||
		!strings.Contains(out, ": 1 of 2 permissions.\nThe audit trail in the database only starts on ") {
		t.Errorf("unused permissions = %v\n%s", err, out)
	}
}

func TestPermissionsCommandRefusesBadInput(t *testing.T) {
	t.Setenv("GATEWAY_DATABASE_URL", "")
	t.Setenv("GATEWAY_POLICY_PATH", "../../configs/policy.example.json")
	for want, args := range map[string][]string{
		"GATEWAY_DATABASE_URL and an audit key (GATEWAY_TRACE_KEK or GATEWAY_TRACE_KMS_KEY) are required": nil,
		`unexpected argument "triage"`:                                     {"triage"},
		`the policy has no agent "other"`:                                  {"-agent", "other"},
		"-policy, GATEWAY_POLICY_PATH or GATEWAY_SERVERS_PATH is required": {"-policy", ""},
		"-server needs GATEWAY_SERVERS_PATH":                               {"-server", "github"},
		"load policy":                                                      {"-policy", "missing.json"},
		"use a duration such as":                                           {"-since", "90d"},
	} {
		if out, err := runCommand(permissionsCommand, args...); err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("permissions %v = %q, %v, want %q", args, out, err, want)
		}
	}
}
