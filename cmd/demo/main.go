// Command demo registers a demo OAuth client and walks a running gateway
// through a sign-in, one allowed tool call, one denied tool call, and a stolen refresh
// token. It exits non-zero if any step does not behave as described. It is a
// local demo, not intended for production use.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/devagent"
)

const demoTimeout = 60 * time.Second

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "demo failed:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), demoTimeout)
	defer cancel()

	baseURL, databaseURL := os.Getenv("DEMO_GATEWAY_URL"), os.Getenv("DEMO_DATABASE_URL")
	if baseURL == "" || databaseURL == "" {
		return errors.New("DEMO_GATEWAY_URL and DEMO_DATABASE_URL are required")
	}
	agent := devagent.New(baseURL, os.Getenv("DEMO_USERNAME"), os.Getenv("DEMO_PASSWORD"), 1)
	if err := agent.Prepare(ctx, databaseURL); err != nil {
		return err
	}
	return walkthrough(ctx, agent)
}

func walkthrough(ctx context.Context, agent *devagent.Agent) error {
	fmt.Println("\nMCP OAuth 2.1 gateway demo: agent \"support-triage\", tenant \"acme-dev\"")

	_, status, err := agent.SignIn(ctx, "")
	if err != nil {
		return err
	}
	if status != http.StatusForbidden {
		return fmt.Errorf("authorize without a password returned HTTP %d, want 403", status)
	}
	step("Someone asks for a token without signing in", "403 DENIED")

	issued, status, err := agent.SignIn(ctx, agent.Password)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("sign-in returned HTTP %d, want 200", status)
	}
	step("An approver signs in and approves the agent", "tokens issued")

	const ownTenant = `{"tenant":"acme-dev"}`
	if err := expectTool(ctx, agent, issued.Access, "tickets.read", ownTenant, http.StatusOK); err != nil {
		return err
	}
	step("Reads a ticket of its own tenant", "200 ALLOWED")

	if err := expectTool(ctx, agent, issued.Access, "tickets.read", `{"tenant":"other-corp"}`, http.StatusForbidden); err != nil {
		return err
	}
	step("Reads a ticket of another tenant", "403 DENIED")

	if err := expectTool(ctx, agent, issued.Access, "billing.refund", ownTenant, http.StatusForbidden); err != nil {
		return err
	}
	step("Issues a refund it has no permission for", "403 DENIED")

	rotated, status, err := agent.Refresh(ctx, issued.Refresh)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("refresh returned HTTP %d, want 200", status)
	}
	step("Refreshes its session", "refresh token rotated")

	_, status, err = agent.Refresh(ctx, issued.Refresh)
	if err != nil {
		return err
	}
	if status != http.StatusBadRequest {
		return fmt.Errorf("replayed refresh token returned HTTP %d, want 400", status)
	}
	step("A thief replays the old refresh token", "400 REJECTED")

	if err := expectTool(ctx, agent, rotated.Access, "tickets.read", ownTenant, http.StatusUnauthorized); err != nil {
		return err
	}
	step("The whole session is now revoked", "401 for every token in it")

	fmt.Println("\nDemo passed. The policy behind it: configs/policy.example.json")
	return nil
}

func step(what, outcome string) {
	fmt.Printf("  %-44s %s\n", what, outcome)
}

func expectTool(ctx context.Context, agent *devagent.Agent, accessToken, tool, arguments string, want int) error {
	status, _, err := agent.CallTool(ctx, accessToken, tool, arguments)
	if err != nil {
		return err
	}
	if status != want {
		return fmt.Errorf("tool %s with %s returned HTTP %d, want %d", tool, arguments, status, want)
	}
	return nil
}
