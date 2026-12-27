package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/postgres"
)

const (
	testCallback = "https://client.example.test/callback"
	testVerifier = "test-verifier-test-verifier-test-verifier-test"
)

// testGateway is a complete gateway with its own database schema.
type testGateway struct {
	t      *testing.T
	url    string
	server string // the path of the MCP server, if there are several
}

// address is the one of the MCP server for clients.
func (g *testGateway) address() string { return g.url + "/mcp" + g.server }

// at selects one of several MCP servers.
func (g *testGateway) at(server string) *testGateway {
	return &testGateway{t: g.t, url: g.url, server: "/" + server}
}

func startTestGateway(t *testing.T) *testGateway {
	t.Helper()
	return startTestGatewayWith(t, nil)
}

// startTestGatewayWith has settings that are different from the usual ones.
func startTestGatewayWith(t *testing.T, settings map[string]string) *testGateway {
	t.Helper()
	dsn := os.Getenv("GATEWAY_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("GATEWAY_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	const schema = "sessions_command_test"
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE`)
		_ = admin.Close(ctx)
	})
	if _, err := admin.Exec(ctx, `DROP SCHEMA IF EXISTS `+schema+` CASCADE; CREATE SCHEMA `+schema); err != nil {
		t.Fatal(err)
	}
	dsn += "&search_path=" + schema

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", cmp.Or(r.Header.Get("Mcp-Session-Id"), "upstream-session"))
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`)
	}))
	t.Cleanup(upstream.Close)
	hash, err := hashPassword([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	address := freeAddress(t)
	gateway := &testGateway{t: t, url: "http://" + address}
	for name, value := range map[string]string{
		"GATEWAY_ENV":              "test",
		"GATEWAY_DATABASE_URL":     dsn,
		"GATEWAY_POLICY_PATH":      "../../configs/policy.example.json",
		"GATEWAY_TOOLS_PATH":       "",
		"GATEWAY_OAUTH_ISSUER":     gateway.url,
		"GATEWAY_AUDIENCE":         gateway.url + "/mcp",
		"GATEWAY_UPSTREAM_MCP_URL": upstream.URL,
		"GATEWAY_TRACE_KEK":        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"GATEWAY_APPROVERS":        fmt.Sprintf(`[{"username":"alice","password_hash":%q,"agents":["support-triage"]}]`, hash),
	} {
		t.Setenv(name, value)
	}
	for name, value := range settings {
		t.Setenv(name, value)
	}
	gateway.start(address)

	persistence, err := postgres.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer persistence.Close()
	if err := persistence.CreateClient(ctx, store.Client{
		ID: "test-client", Name: "Test client", AgentID: "support-triage", Enabled: true,
		RedirectURIs: []string{testCallback}, AllowedAudiences: []string{gateway.address(), gateway.at("tickets").address(), gateway.at("archive").address()},
		AllowedScopes: []string{"mcp:tools:read"},
	}); err != nil {
		t.Fatal(err)
	}
	return gateway
}

// start runs a gateway with the settings in the environment until the end of the test.
func (g *testGateway) start(address string) {
	t := g.t
	t.Helper()
	t.Setenv("GATEWAY_HTTP_ADDR", address)
	t.Setenv("GATEWAY_METRICS_ADDR", freeAddress(t))
	runCtx, stop := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- run(runCtx, slog.New(slog.DiscardHandler)) }()
	t.Cleanup(func() {
		stop()
		if err := <-stopped; err != nil {
			t.Errorf("gateway: %v", err)
		}
	})
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		resp, err := http.Get(g.url + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the gateway does not start: %v", err)
		}
	}
}

func freeAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().String()
}

func (g *testGateway) send(req *http.Request, err error) (int, http.Header, []byte) {
	g.t.Helper()
	if err != nil {
		g.t.Fatal(err)
	}
	resp, err := http.DefaultTransport.RoundTrip(req) // without redirects
	if err != nil {
		g.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		g.t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, body
}

func (g *testGateway) postForm(path string, form url.Values) (int, http.Header, []byte) {
	g.t.Helper()
	req, err := http.NewRequest(http.MethodPost, g.url+path, strings.NewReader(form.Encode()))
	if err == nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return g.send(req, err)
}

// approve returns the code that the client gets after alice approved it.
func (g *testGateway) approve() string {
	g.t.Helper()
	challenge := sha256.Sum256([]byte(testVerifier))
	status, header, body := g.postForm("/oauth/authorize", url.Values{
		"response_type": {"code"}, "client_id": {"test-client"}, "redirect_uri": {testCallback}, "resource": {g.address()},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
		"username": {"alice"}, "password": {"correct horse battery staple"}, "decision": {"approve"},
	})
	location, err := url.Parse(header.Get("Location"))
	if status != http.StatusSeeOther || err != nil {
		g.t.Fatalf("approval = %d %s", status, body)
	}
	return location.Query().Get("code")
}

type testTokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
}

func (g *testGateway) token(form url.Values) (int, testTokens) {
	g.t.Helper()
	form.Set("client_id", "test-client")
	status, _, body := g.postForm("/oauth/token", form)
	var tokens testTokens
	if err := json.Unmarshal(body, &tokens); err != nil {
		g.t.Fatal(err)
	}
	return status, tokens
}

func (g *testGateway) exchange(code string) (int, testTokens) {
	g.t.Helper()
	return g.token(url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {testCallback}, "code_verifier": {testVerifier},
	})
}

func (g *testGateway) signIn() testTokens {
	g.t.Helper()
	status, tokens := g.exchange(g.approve())
	if status != http.StatusOK {
		g.t.Fatalf("token request = %d", status)
	}
	return tokens
}

func (g *testGateway) callTool(tokens testTokens) int {
	g.t.Helper()
	req, err := http.NewRequest(http.MethodPost, g.address(), strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tickets.read","arguments":{"tenant":"acme-dev"}}}`))
	if err == nil {
		req.Header.Set("Authorization", "Bearer "+tokens.Access)
	}
	status, _, _ := g.send(req, err)
	return status
}

// sessionOf reads the session ID from an access token.
func sessionOf(t *testing.T, tokens testTokens) string {
	t.Helper()
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(tokens.Access, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims["sid"].(string)
}

func runCommand(command func([]string, io.Writer, io.Writer) error, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	err := command(args, &stdout, &stderr)
	return stdout.String(), err
}

func TestSessionsCommandStopsAnAgent(t *testing.T) {
	gateway := startTestGateway(t)
	list := func(args ...string) string {
		t.Helper()
		out, err := runCommand(sessionsCommand, args...)
		if err != nil {
			t.Fatalf("sessions %v: %v", args, err)
		}
		return out
	}
	if out := list(); out != "No active sessions.\n" {
		t.Errorf("list without a session = %q", out)
	}

	first, second := gateway.signIn(), gateway.signIn()
	for _, tokens := range []testTokens{first, second} {
		if status := gateway.callTool(tokens); status != http.StatusOK {
			t.Fatalf("call = %d, want 200", status)
		}
	}
	out := list("-agent", "support-triage")
	if strings.Count(out, "support-triage  test-client  alice") != 2 || !strings.Contains(out, sessionOf(t, first)) {
		t.Errorf("list = %s", out)
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(list("-json", "-session", sessionOf(t, second))), &entry); err != nil ||
		entry["session_id"] != sessionOf(t, second) || entry["approver"] != "alice" {
		t.Errorf("list as JSON = %v, %v", entry, err)
	}

	// End one session: its access token stops working at once, and it cannot get
	// a new one.
	if out, err := runCommand(sessionsCommand, "-end", "-session", sessionOf(t, first), "-reason", "stolen laptop"); err != nil || !strings.Contains(out, "Ended sessions: 1\n") {
		t.Fatalf("end one session: %q, %v", out, err)
	}
	if status := gateway.callTool(first); status != http.StatusUnauthorized {
		t.Errorf("call after the end = %d, want 401", status)
	}
	if status, _ := gateway.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {first.Refresh}}); status != http.StatusBadRequest {
		t.Errorf("refresh after the end = %d, want 400", status)
	}
	if status := gateway.callTool(second); status != http.StatusOK {
		t.Errorf("call of the other session = %d, want 200", status)
	}

	// End all sessions of the agent, also one that is about to start.
	code := gateway.approve()
	out, err := runCommand(sessionsCommand, "-end", "-agent", "support-triage")
	if err != nil || !strings.Contains(out, "Ended sessions: 1\n") || !strings.Contains(out, "not used yet: 1\n") {
		t.Fatalf("end the sessions of the agent: %q, %v", out, err)
	}
	if status := gateway.callTool(second); status != http.StatusUnauthorized {
		t.Errorf("call after the end = %d, want 401", status)
	}
	if status, _ := gateway.exchange(code); status != http.StatusBadRequest {
		t.Errorf("token request after the end = %d, want 400", status)
	}
	if out, err := runCommand(sessionsCommand, "-end", "-agent", "support-triage"); err == nil || out != "" {
		t.Errorf("nothing left to end: %q, %v, want an error", out, err)
	}

	// The audit trail says what the first session did and who ended it.
	records := map[string][]map[string]any{}
	trail, err := runCommand(auditCommand)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(trail) {
		var record struct {
			Type  string         `json:"event_type"`
			Trace map[string]any `json:"trace"`
		}
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatal(err)
		}
		records[record.Type] = append(records[record.Type], record.Trace)
	}
	if calls := records["mcp.tool.completed"]; len(calls) != 3 || calls[0]["session_id"] != sessionOf(t, first) || calls[0]["client_id"] != "test-client" {
		t.Errorf("records of the calls = %v", calls)
	}
	if ends := records["oauth.session.ended"]; len(ends) != 2 || ends[0]["session_id"] != sessionOf(t, first) ||
		ends[0]["reason"] != "stolen laptop" || ends[0]["approver"] != "alice" {
		t.Errorf("records of the ends = %v", ends)
	}
	if canceled := records["oauth.approval.canceled"]; len(canceled) != 1 || canceled[0]["client_id"] != "test-client" {
		t.Errorf("records of the canceled approvals = %v", canceled)
	}
	if out, err := runCommand(auditCommand, "-verify"); err != nil {
		t.Errorf("audit -verify: %s%v", out, err)
	}

	// Let the agent back in.
	if status := gateway.callTool(gateway.signIn()); status != http.StatusOK {
		t.Errorf("call after a new approval = %d, want 200", status)
	}
	if out, err := runCommand(sessionsCommand, "-end", "-all"); err != nil || !strings.Contains(out, "Ended sessions: 1\n") {
		t.Errorf("end every session: %q, %v", out, err)
	}
}

func TestSessionsCommandRefusesBadInput(t *testing.T) {
	t.Setenv("GATEWAY_DATABASE_URL", "")
	for want, args := range map[string][]string{
		"GATEWAY_DATABASE_URL and an audit key (GATEWAY_TRACE_KEK or GATEWAY_TRACE_KMS_KEY) are required": nil,
		`unexpected argument "support-triage"`: {"support-triage"},
		"-end needs either":                    {"-end"},
		"or -all for every session":            {"-end", "-all", "-agent", "support-triage"},
		"-all and -reason need -end":           {"-all"},
		"-reason need -end":                    {"-reason", "test"},
	} {
		if out, err := runCommand(sessionsCommand, args...); err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("sessions %v = %q, %v, want %q", args, out, err, want)
		}
	}
}

func TestSessionsTableCannotChangeTheTerminal(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	if err := printSessions(&out, []store.Session{{ID: "id", AgentID: "agent", ClientID: "client", ApprovedBy: "Alice\x1b[2J\nMüller"}, {ID: "old"}}, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Alice[2JMüller") || strings.Contains(out.String(), "\x1b") || !strings.Contains(out.String(), "(unknown)") {
		t.Errorf("table = %q", out.String())
	}
}
