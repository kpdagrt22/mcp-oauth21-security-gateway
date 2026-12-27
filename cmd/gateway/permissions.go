package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/audit"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
)

const permissionsUsage = `Usage: mcp-gateway permissions [options]

Lists which tools each agent may call, and how often it did, so that you can take
away what nobody needs. It needs GATEWAY_DATABASE_URL and the settings of the
audit key, GATEWAY_TRACE_*.

Options:
`

// permission is a tool that the policy lets an agent call.
type permission struct {
	Server   string     `json:"server,omitempty"` // if there are several
	Agent    string     `json:"agent"`
	Tool     string     `json:"tool"`
	Calls    int        `json:"calls"`
	LastUsed *time.Time `json:"last_used"` // null: not in this period
}

type permissionReport struct {
	Since time.Time `json:"since"`
	// TrailStart is null if there is no record at all.
	TrailStart  *time.Time   `json:"trail_start"`
	Permissions []permission `json:"permissions"`
}

// permissionsCommand compares the policy with the audit trail.
func permissionsCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("permissions", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		_, _ = fmt.Fprint(stderr, permissionsUsage)
		flags.PrintDefaults()
	}
	now := time.Now()
	since := now.AddDate(0, 0, -90)
	flags.Func("since", "count the calls from this `time` on: a duration such as 720h, or 2026-12-01T00:00:00Z (default 90 days ago)", timeFlag(&since, now))
	policyPath := flags.String("policy", os.Getenv("GATEWAY_POLICY_PATH"), "policy `file`, or GATEWAY_POLICY_PATH")
	name := flags.String("server", "", "only the MCP server with this `name` in GATEWAY_SERVERS_PATH")
	agent := flags.String("agent", "", "only this `agent`")
	unused := flags.Bool("unused", false, "only tools that the agent did not call")
	asJSON := flags.Bool("json", false, "print JSON")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	servers, err := listedServers(*name)
	if err != nil {
		return err
	}
	switch {
	case *policyPath != "":
		servers = []config.MCPServer{{Name: *name, PolicyPath: *policyPath}}
	case len(servers) == 0:
		return errors.New("-policy, GATEWAY_POLICY_PATH or GATEWAY_SERVERS_PATH is required")
	}
	policies := make([]*policy.Policy, len(servers))
	known := *agent == ""
	for i, listed := range servers {
		if policies[i], err = policy.LoadFile(listed.PolicyPath); err != nil {
			return fmt.Errorf("load policy: %w", err)
		}
		if _, ok := policies[i].AgentByID(*agent); ok {
			known = true
		}
	}
	if !known {
		return fmt.Errorf("the policy has no agent %q", *agent)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	persistence, recorder, err := openAuditTrail(ctx, nil)
	if err != nil {
		return err
	}
	defer persistence.Close()

	problems := 0
	showProblem := func(eventID string, err error) {
		if problems++; problems <= maxShownProblems {
			_, _ = fmt.Fprintf(stderr, "record %s: %v\n", eventID, err)
		}
	}
	start, err := recorder.Start(ctx, showProblem)
	if err != nil {
		return err
	}
	used, err := recorder.ToolUse(ctx, since, *agent, showProblem)
	if err != nil {
		return err
	}
	report := permissionReport{Since: since.UTC(), Permissions: []permission{}}
	for i, listed := range servers {
		report.Permissions = append(report.Permissions, listPermissions(listed.Name, policies[i], used, *agent)...)
	}
	if !start.IsZero() {
		start = start.UTC()
		report.TrailStart = &start
	}
	if err := printPermissions(stdout, report, *unused, *asJSON); err != nil {
		return err
	}
	if problems > 0 {
		return fmt.Errorf("%d records have problems, so a call can be missing in this list", problems)
	}
	return nil
}

func listPermissions(server string, policyEngine *policy.Policy, used map[audit.AgentTool]audit.ToolUse, onlyAgent string) []permission {
	permissions := []permission{}
	for _, agentID := range policyEngine.AgentIDs() {
		if onlyAgent != "" && agentID != onlyAgent {
			continue
		}
		agent, _ := policyEngine.AgentByID(agentID)
		for _, tool := range policyEngine.ToolNames() {
			if !policyEngine.MayCall(agentID, agent.Scopes, tool) {
				continue
			}
			entry := permission{Server: server, Agent: agentID, Tool: tool}
			if use := useOf(used, server, agentID, tool); use.Calls > 0 {
				last := use.Last.UTC()
				entry.Calls, entry.LastUsed = use.Calls, &last
			}
			permissions = append(permissions, entry)
		}
	}
	return permissions
}

// useOf counts the calls of a tool. A record without a server is from a time when the
// gateway had only one, and nobody knows any more which one it is now. It counts for each
// server, because a list that says "not used" by mistake is worse.
func useOf(used map[audit.AgentTool]audit.ToolUse, server, agent, tool string) audit.ToolUse {
	var sum audit.ToolUse
	for key, use := range used {
		if key.Agent != agent || key.Tool != tool || server != "" && key.Server != "" && key.Server != server {
			continue
		}
		sum.Calls += use.Calls
		if use.Last.After(sum.Last) {
			sum.Last = use.Last
		}
	}
	return sum
}

func printPermissions(w io.Writer, report permissionReport, onlyUnused, asJSON bool) error {
	unused := []permission{}
	for _, entry := range report.Permissions {
		if entry.Calls == 0 {
			unused = append(unused, entry)
		}
	}
	total := len(report.Permissions)
	if onlyUnused {
		report.Permissions = unused
	}
	if asJSON {
		encoder := json.NewEncoder(w)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}

	if len(report.Permissions) > 0 {
		table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		several := report.Permissions[0].Server != ""
		if several {
			_, _ = fmt.Fprint(table, "SERVER\t")
		}
		_, _ = fmt.Fprintln(table, "AGENT\tTOOL\tCALLS\tLAST USED (UTC)")
		for _, entry := range report.Permissions {
			last := "-"
			if entry.LastUsed != nil {
				last = entry.LastUsed.Format("2006-01-02 15:04")
			}
			if several {
				_, _ = fmt.Fprintf(table, "%s\t", entry.Server)
			}
			_, _ = fmt.Fprintf(table, "%s\t%s\t%d\t%s\n", entry.Agent, entry.Tool, entry.Calls, last)
		}
		_, _ = fmt.Fprintln(table)
		if err := table.Flush(); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, "Not used since %s: %d of %d permissions.\n", report.Since.Format(time.DateOnly), len(unused), total)
	if err != nil {
		return err
	}
	switch {
	case report.TrailStart == nil:
		_, err = fmt.Fprintln(w, "The audit trail is empty, so this says nothing yet.")
	case report.TrailStart.After(report.Since):
		_, err = fmt.Fprintf(w, "The audit trail in the database only starts on %s. Calls before that are not in this list.\n", report.TrailStart.Format(time.DateOnly))
	}
	return err
}
