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

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/postgres"
)

const agentsUsage = `Usage: mcp-gateway agents [options]

Lists registered agents. With -register, adds a new agent and writes an audit
record. With -update, changes only the flags you pass and writes an audit record.

Registration and updates need an operator-supplied approval name in -approved-by.
A review deadline can be a date (YYYY-MM-DD, valid through that UTC day) or an
RFC 3339 timestamp.

Options:
`

// agentsCommand lists or updates the agent registry.
func agentsCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("agents", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		_, _ = fmt.Fprint(stderr, agentsUsage)
		flags.PrintDefaults()
	}
	register := flags.Bool("register", false, "register a new agent")
	update := flags.Bool("update", false, "update an existing agent (only changed flags are applied)")
	agentID := flags.String("agent", "", "agent ID")
	owner := flags.String("owner", "", "owner or responsible team contact")
	team := flags.String("team", "", "team name")
	environment := flags.String("environment", "", "deployment environment")
	version := flags.String("version", "", "agent version or build identifier")
	imageDigest := flags.String("image-digest", "", "approved container image digest (sha256:...)")
	imageDigestLong := flags.String("image", "", "alias for -image-digest")
	workloadIdentity := flags.String("workload-identity", "", "expected mTLS workload identity (SPIFFE URI, DNS name or certificate subject)")
	publicKey := flags.String("dpop-jkt", "", "expected DPoP public-key thumbprint (base64url SHA-256)")
	clientID := flags.String("client", "", "expected OAuth client_id")
	allowedConnectors := flags.String("allowed-connectors", "", "comma-separated allowed connectors (stored for connector policy)")
	allowedScopes := flags.String("allowed-scopes", "", "comma-separated allowed OAuth scopes (scope ceiling)")
	status := flags.String("status", "", "active, suspended or retired")
	reviewBy := flags.String("review-by", "", "review deadline (YYYY-MM-DD or RFC3339; empty clears it on update)")
	approvedBy := flags.String("approved-by", "", "person or process approving the registration/update")
	reason := flags.String("reason", "", "reason for the registration/change")
	asJSON := flags.Bool("json", false, "print one JSON object per line")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	set := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { set[f.Name] = true })
	switch {
	case *register && *update:
		return errors.New("use either -register or -update, not both")
	case !*register && !*update:
		for name := range set {
			if name != "json" {
				return fmt.Errorf("-%s needs -register or -update", name)
			}
		}
		return listAgents(stdout, *asJSON)
	case strings.TrimSpace(*agentID) == "":
		return errors.New("-agent is required with -register or -update")
	case strings.TrimSpace(*approvedBy) == "":
		return errors.New("-approved-by is required with -register or -update")
	}

	now := time.Now().UTC()
	reviewDeadline, err := parseReviewDeadline(*reviewBy)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	persistence, recorder, err := openAuditTrail(ctx, slog.New(slog.NewJSONHandler(stderr, nil)))
	if err != nil {
		return err
	}
	defer persistence.Close()

	existing, getErr := persistence.GetAgent(ctx, *agentID)
	var registration store.AgentRegistration
	changes := []string{}
	if *register {
		if getErr == nil {
			return fmt.Errorf("agent %q is already registered; use -update", *agentID)
		}
		if !errors.Is(getErr, store.ErrNotFound) {
			return getErr
		}
		registration = store.AgentRegistration{
			AgentID:             *agentID,
			Owner:               *owner,
			Team:                *team,
			Environment:         *environment,
			AllowedConnectors:   nil,
			AllowedScopes:       nil,
			Version:             *version,
			ImageDigest:         firstNonEmpty(*imageDigest, *imageDigestLong),
			WorkloadIdentity:    *workloadIdentity,
			PublicKeyThumbprint: *publicKey,
			ClientID:            *clientID,
			Status:              store.AgentActive,
			ReviewExpiresAt:     reviewDeadline,
			CreatedAt:           now,
			UpdatedAt:           now,
			RegisteredBy:        *approvedBy,
			ApprovedBy:          *approvedBy,
			Reason:              *reason,
		}
		if set["allowed-connectors"] {
			if registration.AllowedConnectors, err = listFromCSV(*allowedConnectors); err != nil {
				return fmt.Errorf("-allowed-connectors: %w", err)
			}
		}
		if set["allowed-scopes"] {
			if registration.AllowedScopes, err = listFromCSV(*allowedScopes); err != nil {
				return fmt.Errorf("-allowed-scopes: %w", err)
			}
		}
		if set["status"] {
			registration.Status = store.AgentStatus(strings.TrimSpace(*status))
		}
	} else {
		if errors.Is(getErr, store.ErrNotFound) {
			return fmt.Errorf("agent %q is not registered; use -register", *agentID)
		}
		if getErr != nil {
			return getErr
		}
		registration = existing
		if set["owner"] {
			registration.Owner = *owner
		}
		if set["team"] {
			registration.Team = *team
		}
		if set["environment"] {
			registration.Environment = *environment
		}
		if set["version"] {
			registration.Version = *version
		}
		if set["image-digest"] || set["image"] {
			registration.ImageDigest = firstNonEmpty(*imageDigest, *imageDigestLong)
		}
		if set["workload-identity"] {
			registration.WorkloadIdentity = *workloadIdentity
		}
		if set["dpop-jkt"] {
			registration.PublicKeyThumbprint = *publicKey
		}
		if set["client"] {
			registration.ClientID = *clientID
		}
		if set["allowed-connectors"] {
			if registration.AllowedConnectors, err = listFromCSV(*allowedConnectors); err != nil {
				return fmt.Errorf("-allowed-connectors: %w", err)
			}
		}
		if set["allowed-scopes"] {
			if registration.AllowedScopes, err = listFromCSV(*allowedScopes); err != nil {
				return fmt.Errorf("-allowed-scopes: %w", err)
			}
		}
		if set["status"] {
			registration.Status = store.AgentStatus(strings.TrimSpace(*status))
		}
		if set["review-by"] {
			registration.ReviewExpiresAt = reviewDeadline
		}
		if set["approved-by"] {
			registration.ApprovedBy = *approvedBy
		}
		if set["reason"] {
			registration.Reason = *reason
		}
		registration.UpdatedAt = now
		changes = agentChanges(existing, registration)
		if len(changes) == 0 {
			return errors.New("nothing changed")
		}
	}
	if err := store.ValidateAgentRegistration(registration); err != nil {
		return err
	}
	if err := persistence.PutAgent(ctx, registration); err != nil {
		return err
	}

	eventType := "agent.registered"
	if *update {
		eventType = "agent.updated"
		if existing.Status != registration.Status {
			switch registration.Status {
			case store.AgentSuspended:
				eventType = "agent.suspended"
			case store.AgentRetired:
				eventType = "agent.retired"
			}
		}
	}
	trace := agentAuditTrace(registration)
	if len(changes) > 0 {
		trace["changes"] = changes
	}
	if err := recorder.Record(ctx, eventType, registration.AgentID, trace); err != nil {
		return fmt.Errorf("agent was saved, but the audit trail is incomplete: %w", err)
	}
	return printAgent(stdout, registration, *asJSON)
}

func listAgents(stdout io.Writer, asJSON bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}
	if cfg.DatabaseURL == "" {
		return errors.New("GATEWAY_DATABASE_URL is required")
	}
	persistence, err := postgres.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("open PostgreSQL store: %w", err)
	}
	defer persistence.Close()
	agents, err := persistence.ListAgents(ctx)
	if err != nil {
		return err
	}
	if len(agents) == 0 && !asJSON {
		_, err := fmt.Fprintln(stdout, "No registered agents.")
		return err
	}
	return printAgents(stdout, agents, asJSON)
}

func printAgent(w io.Writer, registration store.AgentRegistration, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(w).Encode(agentJSON(registration))
	}
	_, err := fmt.Fprintf(w, "Agent %s is %s (version %s).\n", registration.AgentID, registration.Status, registration.Version)
	return err
}

func printAgents(w io.Writer, agents []store.AgentRegistration, asJSON bool) error {
	if asJSON {
		encoder := json.NewEncoder(w)
		for _, registration := range agents {
			if err := encoder.Encode(agentJSON(registration)); err != nil {
				return err
			}
		}
		return nil
	}
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(table, "AGENT\tSTATUS\tVERSION\tIMAGE DIGEST\tCLIENT\tOWNER\tREVIEW BY")
	for _, registration := range agents {
		review := "-"
		if !registration.ReviewExpiresAt.IsZero() {
			review = registration.ReviewExpiresAt.UTC().Format("2006-01-02")
		}
		digest := registration.ImageDigest
		if digest == "" {
			digest = "-"
		}
		_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			registration.AgentID, registration.Status, printable(registration.Version), printable(digest),
			printable(registration.ClientID), printable(registration.Owner), review)
	}
	return table.Flush()
}

func agentJSON(registration store.AgentRegistration) map[string]any {
	out := map[string]any{
		"agent_id":              registration.AgentID,
		"owner":                 registration.Owner,
		"team":                  registration.Team,
		"environment":           registration.Environment,
		"allowed_connectors":    registration.AllowedConnectors,
		"allowed_scopes":        registration.AllowedScopes,
		"version":               registration.Version,
		"image_digest":          registration.ImageDigest,
		"workload_identity":     registration.WorkloadIdentity,
		"public_key_thumbprint": registration.PublicKeyThumbprint,
		"client_id":             registration.ClientID,
		"status":                registration.Status,
		"created_at":            registration.CreatedAt.UTC(),
		"updated_at":            registration.UpdatedAt.UTC(),
		"registered_by":         registration.RegisteredBy,
		"approved_by":           registration.ApprovedBy,
		"reason":                registration.Reason,
	}
	if !registration.ReviewExpiresAt.IsZero() {
		out["review_expires_at"] = registration.ReviewExpiresAt.UTC()
	}
	return out
}

func agentAuditTrace(registration store.AgentRegistration) map[string]any {
	trace := map[string]any{
		"agent_id":              registration.AgentID,
		"owner":                 registration.Owner,
		"team":                  registration.Team,
		"environment":           registration.Environment,
		"allowed_connectors":    registration.AllowedConnectors,
		"allowed_scopes":        registration.AllowedScopes,
		"version":               registration.Version,
		"image_digest":          registration.ImageDigest,
		"workload_identity":     registration.WorkloadIdentity,
		"public_key_thumbprint": registration.PublicKeyThumbprint,
		"client_id":             registration.ClientID,
		"status":                registration.Status,
		"approved_by":           registration.ApprovedBy,
		"reason":                registration.Reason,
	}
	if !registration.ReviewExpiresAt.IsZero() {
		trace["review_expires_at"] = registration.ReviewExpiresAt.UTC().Format(time.RFC3339)
	}
	return trace
}

func agentChanges(before, after store.AgentRegistration) []string {
	var changes []string
	if before.Owner != after.Owner {
		changes = append(changes, "owner")
	}
	if before.Team != after.Team {
		changes = append(changes, "team")
	}
	if before.Environment != after.Environment {
		changes = append(changes, "environment")
	}
	if !slices.Equal(before.AllowedConnectors, after.AllowedConnectors) {
		changes = append(changes, "allowed_connectors")
	}
	if !slices.Equal(before.AllowedScopes, after.AllowedScopes) {
		changes = append(changes, "allowed_scopes")
	}
	if before.Version != after.Version {
		changes = append(changes, "version")
	}
	if before.ImageDigest != after.ImageDigest {
		changes = append(changes, "image_digest")
	}
	if before.WorkloadIdentity != after.WorkloadIdentity {
		changes = append(changes, "workload_identity")
	}
	if before.PublicKeyThumbprint != after.PublicKeyThumbprint {
		changes = append(changes, "public_key_thumbprint")
	}
	if before.ClientID != after.ClientID {
		changes = append(changes, "client_id")
	}
	if before.Status != after.Status {
		changes = append(changes, "status")
	}
	if !before.ReviewExpiresAt.Equal(after.ReviewExpiresAt) {
		changes = append(changes, "review_expires_at")
	}
	if before.ApprovedBy != after.ApprovedBy {
		changes = append(changes, "approved_by")
	}
	if before.Reason != after.Reason {
		changes = append(changes, "reason")
	}
	return changes
}

func parseReviewDeadline(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, nil
	}
	if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
		return parsed.UTC(), nil
	}
	if parsed, err := time.Parse("2006-01-02", raw); err == nil {
		// A date means the review is valid through that whole UTC day.
		return parsed.UTC().AddDate(0, 0, 1), nil
	}
	return time.Time{}, fmt.Errorf("-review-by must be YYYY-MM-DD or RFC3339, got %q", raw)
}

func listFromCSV(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var values []string
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, errors.New("entries must not be empty")
		}
		values = append(values, entry)
	}
	return values, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}
