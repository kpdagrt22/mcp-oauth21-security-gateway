package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
)

// serversFile writes a list of servers and returns its path.
func serversFile(t *testing.T, servers ...config.MCPServer) string {
	t.Helper()
	content, err := json.Marshal(servers)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, string(content))
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file.json")
	//nolint:gosec // The path is a new folder of the test.
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// examplePolicy returns the path of the example with another limit for tickets.read.
func examplePolicy(t *testing.T, rateLimit string) string {
	t.Helper()
	example, err := os.ReadFile("../../configs/policy.example.json")
	if err != nil {
		t.Fatal(err)
	}
	before, rest, _ := strings.Cut(string(example), `"rateLimit": {`) // of tickets.read, the first tool
	_, after, found := strings.Cut(rest, "}")
	if !found {
		t.Fatal("the example has no limit")
	}
	return writeFile(t, before+`"rateLimit": {`+rateLimit+`}`+after)
}

// TestSeveralServersAreSeparate has two MCP servers with the same tool behind one gateway.
// The second one does not answer.
func TestSeveralServersAreSeparate(t *testing.T) {
	tickets := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	defer tickets.Close()
	reached, release := make(chan struct{}, 1), make(chan struct{})
	archive := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		reached <- struct{}{}
		<-release
	}))
	defer archive.Close()
	defer close(release)

	policyPath := examplePolicy(t, `"requests": 2, "windowSeconds": 3600, "scope": "tool"`)
	both := []config.MCPServer{
		{Name: "tickets", URL: tickets.URL, PolicyPath: policyPath},
		{Name: "archive", URL: archive.URL, PolicyPath: policyPath},
	}
	gateway := startTestGatewayWith(t, map[string]string{
		"GATEWAY_POLICY_PATH":      "",
		"GATEWAY_UPSTREAM_MCP_URL": "",
		"GATEWAY_SERVERS_PATH":     serversFile(t, both...),
		"GATEWAY_UPSTREAM_TIMEOUT": "2s",
		"GATEWAY_JWT_PRIVATE_KEY":  base64.RawURLEncoding.EncodeToString(make([]byte, 32)), // the same after a restart
	})
	atTickets, atArchive := gateway.at("tickets"), gateway.at("archive")
	forTickets, forArchive := atTickets.signIn(), atArchive.signIn()

	// A token is valid for one server only.
	for name, call := range map[string]func() int{
		"token for tickets at archive": func() int { return atArchive.callTool(forTickets) },
		"token for archive at tickets": func() int { return atTickets.callTool(forArchive) },
	} {
		if got := call(); got != http.StatusUnauthorized {
			t.Errorf("%s = %d, want 401", name, got)
		}
	}
	if got := gateway.callTool(forTickets); got != http.StatusNotFound {
		t.Errorf("call without the name of a server = %d, want 404", got)
	}

	// One server hangs, and the other one answers all the same.
	hanging := make(chan int)
	go func() { hanging <- atArchive.callTool(forArchive) }()
	<-reached
	start := time.Now()
	if got := atTickets.callTool(forTickets); got != http.StatusOK {
		t.Errorf("call while the other server hangs = %d, want 200", got)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("the call took %s while the other server hangs", took)
	}
	select {
	case got := <-hanging:
		t.Errorf("the other call was already over with %d, so this shows nothing", got)
	default:
	}
	if got := <-hanging; got != http.StatusBadGateway && got != http.StatusGatewayTimeout {
		t.Errorf("call of the server that hangs = %d", got)
	}

	// Each server has its own limit, also for a tool with the same name.
	if one, two := atTickets.callTool(forTickets), atTickets.callTool(forTickets); one != http.StatusOK || two != http.StatusTooManyRequests {
		t.Errorf("calls 2 and 3 of 2 = %d and %d, want 200 and 429", one, two)
	}
	if got := atArchive.callTool(forArchive); got == http.StatusTooManyRequests {
		t.Error("the calls of one server count for the limit of the other one")
	}

	// A client finds the sign-in of each server at its own address.
	for path, want := range map[string]string{
		"/.well-known/oauth-protected-resource/mcp/tickets": atTickets.address(),
		"/.well-known/oauth-protected-resource/mcp/archive": atArchive.address(),
		"/.well-known/oauth-protected-resource/mcp":         "",
		"/.well-known/oauth-protected-resource":             "",
	} {
		req, err := http.NewRequest(http.MethodGet, gateway.url+path, nil)
		status, _, body := gateway.send(req, err)
		var metadata struct{ Resource string }
		_ = json.Unmarshal(body, &metadata)
		if metadata.Resource != want || (status == http.StatusOK) != (want != "") {
			t.Errorf("GET %s = %d %s, want resource %q", path, status, body, want)
		}
	}

	// The audit trail says which server it was.
	trail, err := runCommand(auditCommand, "-type", "mcp.tool.completed")
	if err != nil || strings.Count(trail, `"server":"tickets"`) != 2 || strings.Contains(trail, `"server":"archive"`) {
		t.Errorf("audit trail: %v\n%s", err, trail)
	}
	list, err := runCommand(permissionsCommand, "-agent", "support-triage")
	if err != nil || !strings.Contains(list, "SERVER") {
		t.Errorf("permissions: %v\n%s", err, list)
	}
	for _, line := range strings.Split(list, "\n") {
		if fields := strings.Fields(line); len(fields) > 3 && fields[2] == "tickets.read" {
			if want := map[string]string{"tickets": "2", "archive": "2"}[fields[0]]; fields[3] != want {
				t.Errorf("permissions: %q, want %s calls", line, want)
			}
		}
	}

	// Without the server, its sessions end. The other ones go on.
	t.Setenv("GATEWAY_SERVERS_PATH", serversFile(t, both[0]))
	address := freeAddress(t)
	next := &testGateway{t: t, url: "http://" + address}
	next.start(address)
	refresh := func(tokens testTokens) int {
		status, _ := next.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.Refresh}})
		return status
	}
	if kept, removed := refresh(forTickets), refresh(forArchive); kept != http.StatusOK || removed != http.StatusBadRequest {
		t.Errorf("refresh for the server that stays and the removed one = %d and %d, want 200 and 400", kept, removed)
	}
	if got := next.at("archive").callTool(forArchive); got != http.StatusNotFound {
		t.Errorf("call of the removed server = %d, want 404", got)
	}
}

func TestGatewayDoesNotStartIfOneServerIsWrong(t *testing.T) {
	good := config.MCPServer{Name: "tickets", URL: "http://tickets.test/mcp", PolicyPath: examplePolicy(t, `"requests": 2, "windowSeconds": 60, "scope": "tool"`)}
	bad := config.MCPServer{Name: "github", URL: "http://github.test/mcp", PolicyPath: writeFile(t, `{"version": "1"}`)}
	noTools := good
	noTools.Name, noTools.ToolsPath = "archive", filepath.Join(t.TempDir(), "missing.json")
	for name, wrong := range map[string]config.MCPServer{"github": bad, "archive": noTools} {
		_, err := loadMCPServers(config.Config{ServersPath: serversFile(t, good, wrong)}, slog.New(slog.DiscardHandler))
		if err == nil || !strings.Contains(err.Error(), `"`+name+`"`) {
			t.Errorf("error = %v, want one that names %s", err, name)
		}
	}
}

func TestAddressOfAServer(t *testing.T) {
	t.Parallel()
	policyPath := "../../configs/policy.example.json"
	for audience, want := range map[string]string{
		"https://mcp.example.com/mcp":  "https://mcp.example.com/mcp/github",
		"https://mcp.example.com/mcp/": "https://mcp.example.com/mcp/github",
	} {
		got, err := loadMCPServer(audience, config.MCPServer{Name: "github", PolicyPath: policyPath}, slog.Default())
		if err != nil || got.Address != want {
			t.Errorf("address for %s = %q, %v, want %q", audience, got.Address, err, want)
		}
	}
	// With only one server, nothing changes for its clients.
	got, err := loadMCPServer("https://mcp.example.com/mcp/", config.MCPServer{PolicyPath: policyPath}, slog.Default())
	if err != nil || got.Address != "https://mcp.example.com/mcp/" {
		t.Errorf("address of the only server = %q, %v", got.Address, err)
	}
}
