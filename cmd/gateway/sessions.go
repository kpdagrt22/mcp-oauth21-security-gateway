package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

const sessionsUsage = `Usage: mcp-gateway sessions [options]

Lists the active sessions of agents. With -end, it ends them immediately: their
next request gets 401, and somebody has to approve the agent again. With company
access, the client can start a new session until the identity provider or
GATEWAY_COMPANY_ACCESS no longer allows it.

It needs GATEWAY_DATABASE_URL and the settings of the audit key, GATEWAY_TRACE_*.

Options:
`

// sessionsCommand lists or ends sessions.
func sessionsCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("sessions", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		_, _ = fmt.Fprint(stderr, sessionsUsage)
		flags.PrintDefaults()
	}
	var filter store.SessionFilter
	flags.StringVar(&filter.AgentID, "agent", "", "only sessions of this `agent`")
	flags.StringVar(&filter.ClientID, "client", "", "only sessions of this `client`")
	flags.StringVar(&filter.ID, "session", "", "only the session with this `ID`")
	end := flags.Bool("end", false, "end these sessions; needs -agent, -client, -session or -all")
	all := flags.Bool("all", false, "with -end: end every session")
	reason := flags.String("reason", "", "with -end: a `text` for the audit trail")
	asJSON := flags.Bool("json", false, "print one JSON object per line")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	filtered := filter != store.SessionFilter{}
	switch {
	case flags.NArg() > 0:
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	case !*end && (*all || *reason != ""):
		return errors.New("-all and -reason need -end")
	case *end && filtered == *all:
		return errors.New("-end needs either -agent, -client or -session, or -all for every session")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	persistence, recorder, err := openAuditTrail(ctx, slog.New(slog.NewJSONHandler(stderr, nil)))
	if err != nil {
		return err
	}
	defer persistence.Close()

	if !*end {
		sessions, err := persistence.ListSessions(ctx, filter, time.Now())
		if err != nil {
			return err
		}
		if len(sessions) == 0 && !*asJSON {
			_, err := fmt.Fprintln(stdout, "No active sessions.")
			return err
		}
		return printSessions(stdout, sessions, *asJSON)
	}

	ended, canceled, err := persistence.EndSessions(ctx, filter, time.Now())
	if err != nil {
		return err
	}
	if len(ended)+len(canceled) == 0 {
		return errors.New("nothing to end: no active session matches")
	}
	// The sessions have ended, so nothing below may hide that.
	var auditErr error
	for _, session := range append(ended, canceled...) {
		eventType, record := "oauth.session.ended", map[string]any{
			"client_id": session.ClientID, "session_id": session.ID, "resource": session.Audience, "approver": session.ApprovedBy, "reason": *reason,
		}
		if session.ID == "" {
			eventType = "oauth.approval.canceled"
			delete(record, "session_id")
		}
		auditErr = errors.Join(auditErr, recorder.Record(ctx, eventType, session.AgentID, record))
	}
	printErr := printSessions(stdout, ended, *asJSON)
	if !*asJSON {
		_, _ = fmt.Fprintf(stdout, "Ended sessions: %d\n", len(ended))
		if len(canceled) > 0 {
			_, _ = fmt.Fprintf(stdout, "Canceled approvals that were not used yet: %d\n", len(canceled))
		}
		if slices.ContainsFunc(ended, func(session store.Session) bool { return session.CompanyAccess }) {
			_, _ = fmt.Fprintln(stdout, "People with company access get a new session with the next request of their client. "+
				"To keep them out, take the access away at the identity provider, or remove it from GATEWAY_COMPANY_ACCESS and restart the gateway.")
		}
	}
	if auditErr != nil {
		return fmt.Errorf("the sessions have ended, but the audit trail is incomplete: %w", auditErr)
	}
	return printErr
}

func printSessions(w io.Writer, sessions []store.Session, asJSON bool) error {
	if len(sessions) == 0 {
		return nil
	}
	if asJSON {
		encoder := json.NewEncoder(w)
		for _, session := range sessions {
			if err := encoder.Encode(map[string]any{
				"session_id": session.ID, "agent_id": session.AgentID, "client_id": session.ClientID, "resource": session.Audience,
				"approver": session.ApprovedBy, "company_access": session.CompanyAccess, "since": session.Since.UTC(),
				"last_refresh": session.LastRefresh.UTC(), "expires_at": session.ExpiresAt.UTC(),
			}); err != nil {
				return err
			}
		}
		return nil
	}
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	// With only one MCP server, its address says nothing.
	several := slices.ContainsFunc(sessions, func(session store.Session) bool { return session.Audience != sessions[0].Audience })
	_, _ = fmt.Fprint(table, "SESSION\tAGENT\tCLIENT\tAPPROVED BY\tSINCE (UTC)\tLAST REFRESH")
	if several {
		_, _ = fmt.Fprint(table, "\tMCP SERVER")
	}
	_, _ = fmt.Fprintln(table)
	const minutes = "2006-01-02 15:04"
	for _, session := range sessions {
		approver := printable(session.ApprovedBy)
		if approver == "" {
			approver = "(unknown)"
		}
		if session.CompanyAccess {
			approver += " (company access)"
		}
		_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s", session.ID, session.AgentID, printable(session.ClientID), approver,
			session.Since.UTC().Format(minutes), session.LastRefresh.UTC().Format(minutes))
		if several {
			_, _ = fmt.Fprint(table, "\t"+session.Audience)
		}
		_, _ = fmt.Fprintln(table)
	}
	return table.Flush()
}

// printable removes what could change the terminal. A name comes from the
// identity provider, and people can often choose theirs.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, text)
}
