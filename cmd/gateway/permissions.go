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
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
)

const permissionsUsage = `Usage: mcp-gateway permissions [options]

Lists which tools each agent may call, and how often it did, so that you can take
away what nobody needs. It needs GATEWAY_DATABASE_URL and GATEWAY_TRACE_KEK, and
GATEWAY_TRACE_KEY_ID if the gateway uses it.

Options:
`

// permission is a tool that the policy lets an agent call.
type permission struct {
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
	if *policyPath == "" {
		return errors.New("-policy or GATEWAY_POLICY_PATH is required")
	}
	policyEngine, err := policy.LoadFile(*policyPath)
	if err != nil {
		return fmt.Errorf("load policy: %w", err)
	}
	if _, ok := policyEngine.AgentByID(*agent); *agent != "" && !ok {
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
	report := permissionReport{Since: since.UTC(), Permissions: listPermissions(policyEngine, used, *agent)}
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

func listPermissions(policyEngine *policy.Policy, used map[audit.AgentTool]audit.ToolUse, onlyAgent string) []permission {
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
			entry := permission{Agent: agentID, Tool: tool}
			if use := used[audit.AgentTool{Agent: agentID, Tool: tool}]; use.Calls > 0 {
				last := use.Last.UTC()
				entry.Calls, entry.LastUsed = use.Calls, &last
			}
			permissions = append(permissions, entry)
		}
	}
	return permissions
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
		_, _ = fmt.Fprintln(table, "AGENT\tTOOL\tCALLS\tLAST USED (UTC)")
		for _, entry := range report.Permissions {
			last := "-"
			if entry.LastUsed != nil {
				last = entry.LastUsed.Format("2006-01-02 15:04")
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
