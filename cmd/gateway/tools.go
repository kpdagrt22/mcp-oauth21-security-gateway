package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/server"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/tools"
)

const toolsUsage = `Usage: mcp-gateway tools -url <MCP server> -file <file> [options]
       mcp-gateway tools -server <name in GATEWAY_SERVERS_PATH> [options]

Compares the tools of an MCP server, and its instructions for agents, with a file
of approved tools. The exit status is 1 if they differ. With -write, it puts the
current ones into the file instead. Read the changes, for example with git diff,
before you use it.

Options:
`

const (
	toolsRequestTimeout = 10 * time.Second
	toolsTimeout        = 30 * time.Second
	toolsMaxBytes       = 16 << 20
)

func toolsCommand(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("tools", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		_, _ = fmt.Fprint(stderr, toolsUsage)
		flags.PrintDefaults()
	}
	url := flags.String("url", os.Getenv("GATEWAY_UPSTREAM_MCP_URL"), "address of the MCP `server`, or GATEWAY_UPSTREAM_MCP_URL")
	file := flags.String("file", os.Getenv("GATEWAY_TOOLS_PATH"), "`file` of approved tools, or GATEWAY_TOOLS_PATH")
	policyPath := flags.String("policy", os.Getenv("GATEWAY_POLICY_PATH"), "only the tools in this policy `file`, or GATEWAY_POLICY_PATH. Default: all tools")
	name := flags.String("server", "", "take these three from the MCP server with this `name` in GATEWAY_SERVERS_PATH")
	write := flags.Bool("write", false, "write the current tools into the file")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if *name != "" {
		servers, err := listedServers(*name)
		if err != nil {
			return err
		}
		*url = cmp.Or(*url, servers[0].URL)
		*file = cmp.Or(*file, servers[0].ToolsPath)
		*policyPath = cmp.Or(*policyPath, servers[0].PolicyPath)
		if *file == "" {
			return fmt.Errorf("the server %q has no approvedTools in the list, so -file is required", *name)
		}
	}
	if *url == "" || *file == "" {
		return errors.New("-url and -file are required, or -server if there is a list of servers")
	}

	matters := func(string) bool { return true }
	if *policyPath != "" {
		policyEngine, err := policy.LoadFile(*policyPath)
		if err != nil {
			return fmt.Errorf("load policy: %w", err)
		}
		matters = func(name string) bool {
			_, ok := policyEngine.Tool(name)
			return ok
		}
	}
	approved, err := tools.LoadFile(*file)
	if errors.Is(err, fs.ErrNotExist) && *write {
		approved, err = &tools.Approved{}, nil
	}
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, toolsTimeout)
	defer cancel()
	client := &tools.Client{
		HTTP: server.NewUpstreamHTTPClient(toolsRequestTimeout), URL: *url, Version: version, MaxBytes: toolsMaxBytes,
	}
	offered, err := client.List(ctx)
	if err != nil {
		return err
	}
	instructions, err := client.Instructions(ctx)
	if err != nil {
		return err
	}

	compared := approved.Compare(offered)
	compared = append(compared, approved.Missing(compared)...)
	var definitions []json.RawMessage
	differences := 0
	for _, tool := range compared {
		if !matters(tool.Name) {
			continue
		}
		if tool.Status != tools.Missing {
			definitions = append(definitions, tool.Definition)
		}
		if tool.Status != tools.Unchanged {
			differences++
			line := fmt.Sprintf("%-8s %q %s", tool.Status, tool.Name, strings.Join(tool.Fields, ", "))
			_, _ = fmt.Fprintln(stdout, strings.TrimSpace(line))
		}
	}
	if status := approved.CompareInstructions(instructions); status != tools.Unchanged {
		differences++
		_, _ = fmt.Fprintf(stdout, "%-8s instructions of the server\n", status)
	}
	if *write {
		content, err := tools.Render(definitions, instructions)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*file, content, 0o644); err != nil { //nolint:gosec // Not a secret, and the gateway may run as another user.
			return fmt.Errorf("write approved tools: %w", err)
		}
		_, _ = fmt.Fprintf(stdout, "Wrote %s. Read the changes before you use it.\n", *file)
		return nil
	}
	if differences > 0 {
		return fmt.Errorf("differences from %s: %d", *file, differences)
	}
	_, _ = fmt.Fprintf(stdout, "All tools are as approved (%d).\n", len(definitions))
	return nil
}

// loadApprovedTools returns nil if the setting is empty.
func loadApprovedTools(path string, policyEngine *policy.Policy, logger *slog.Logger) (*tools.Approved, error) {
	if path == "" {
		return nil, nil
	}
	approved, err := tools.LoadFile(path)
	if err != nil {
		return nil, err
	}
	names := approved.Names()
	var unapproved []string
	for _, name := range policyEngine.ToolNames() {
		if !slices.Contains(names, name) {
			unapproved = append(unapproved, name)
		}
	}
	if len(unapproved) > 0 {
		logger.Warn("nobody approved these tools of the policy, so no agent can use them", "tools", unapproved)
	}
	return approved, nil
}
