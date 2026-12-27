package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

const testDocumentPath = "/client.json"

// clientHost is the website of a client.
type clientHost struct {
	*httptest.Server
	requests atomic.Int32
	// answer replaces the normal answer, a valid document.
	answer http.HandlerFunc
	// document is changed by tests before they use it.
	document map[string]any
	id       string
}

func newClientHost(t *testing.T) *clientHost {
	t.Helper()
	host := &clientHost{}
	host.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host.requests.Add(1)
		if host.answer != nil {
			host.answer(w, r)
			return
		}
		writeTestJSON(w, host.document)
	}))
	t.Cleanup(host.Close)
	host.id = host.URL + testDocumentPath
	host.document = map[string]any{
		"client_id":                  host.id,
		"client_name":                "Claude Code",
		"redirect_uris":              []string{"http://localhost/callback", "https://client.example.test/callback"},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	}
	return host
}

func mustParseClients(t *testing.T, raw string) *ListedClients {
	t.Helper()
	clients, err := ParseListedClients(raw, discardLogger())
	if err != nil {
		t.Fatalf("ParseListedClients() error = %v", err)
	}
	return clients
}

// newListedEnv returns a service with one listed client, which is allowed to
// be on this computer.
func newListedEnv(t *testing.T) (*testEnv, *clientHost) {
	t.Helper()
	env, host := newTestEnv(t), newClientHost(t)
	env.svc.clients = mustParseClients(t, `[{"client_id":"`+host.id+`","agent":"`+testAgentID+`"}]`)
	env.svc.clients.http.Transport = host.Client().Transport
	env.svc.clients.now = func() time.Time { return env.now }
	return env, host
}

func listedRequest(host *clientHost) AuthorizeRequest {
	req := validAuthorizeRequest()
	req.ClientID = host.id
	req.RedirectURI = "http://localhost:51234/callback"
	return req
}

func TestListedClientConnectsWithoutRow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env, host := newListedEnv(t)

	req := listedRequest(host)
	prompt, err := env.svc.PrepareConsent(ctx, req)
	if err != nil {
		t.Fatalf("PrepareConsent() error = %v", err)
	}
	if prompt.ClientName != "Claude Code" || prompt.AgentID != testAgentID || !prompt.Loopback {
		t.Errorf("prompt = %+v", prompt)
	}
	exchange := exchangeRequest(mustAuthorize(t, env, req).Code)
	exchange.Client.ID, exchange.RedirectURI = req.ClientID, req.RedirectURI
	issued, err := env.svc.Token(ctx, exchange)
	if err != nil {
		t.Fatalf("Token() error = %v", err)
	}
	claims, err := env.jwt.ParseAccessToken(issued.AccessToken)
	if err != nil || claims.AgentID != testAgentID || claims.ClientID != host.id {
		t.Errorf("claims = %+v, error = %v", claims, err)
	}
	refresh := TokenRequest{GrantType: "refresh_token", RefreshToken: issued.RefreshToken, Client: ClientCredentials{ID: host.id}}
	issued, err = env.svc.Token(ctx, refresh)
	if err != nil {
		t.Fatalf("refresh error = %v", err)
	}
	if got := host.requests.Load(); got != 1 {
		t.Errorf("the gateway loaded the document %d times, want once", got)
	}

	// The document decides about new approvals only.
	host.Close()
	env.now = env.now.Add(time.Hour)
	refresh.RefreshToken = issued.RefreshToken
	if issued, err = env.svc.Token(ctx, refresh); err != nil {
		t.Fatalf("refresh while the host is down: error = %v", err)
	}

	// Without the entry in the list, the session ends.
	listed := env.svc.clients
	env.svc.clients = mustParseClients(t, "")
	refresh.RefreshToken = issued.RefreshToken
	_, err = env.svc.Token(ctx, refresh)
	requireOAuthError(t, err, "invalid_grant")
	_, err = env.svc.PrepareConsent(ctx, req)
	requireOAuthError(t, err, "invalid_client")

	// The same if it belongs to another agent.
	env.catalog.set("other-agent", "agent:other-agent", []string{"mcp:tools:read", "mcp:tools:call"})
	listed.byID[host.id].agent = "other-agent"
	env.svc.clients = listed
	_, err = env.svc.Token(ctx, refresh)
	requireOAuthError(t, err, "invalid_grant")
}

func TestListedClientLimits(t *testing.T) {
	t.Parallel()
	tests := map[string]struct {
		change func(*AuthorizeRequest)
		want   string
	}{
		"redirect URI is not in the document": {func(r *AuthorizeRequest) { r.RedirectURI = "https://attacker.example.test/callback" }, "invalid_request"},
		"path is not in the document":         {func(r *AuthorizeRequest) { r.RedirectURI = "http://localhost:51234/other" }, "invalid_request"},
		"scope is not in the policy":          {func(r *AuthorizeRequest) { r.Scope = "mcp:admin" }, "invalid_scope"},
		"address is not in the list":          {func(r *AuthorizeRequest) { r.ClientID += "?x=1" }, "invalid_client"},
		"address is spelled differently":      {func(r *AuthorizeRequest) { r.ClientID = strings.Replace(r.ClientID, "https", "HTTPS", 1) }, "invalid_client"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env, host := newListedEnv(t)
			req := listedRequest(host)
			test.change(&req)
			_, err := env.svc.Authorize(context.Background(), req)
			requireOAuthError(t, err, test.want)
			if strings.Contains(name, "address") && host.requests.Load() != 0 {
				t.Error("the gateway loaded an address that is not in the list")
			}
		})
	}
}

func TestListedClientComesBeforeTheTable(t *testing.T) {
	t.Parallel()
	env, host := newListedEnv(t)
	row := defaultClient()
	row.ID, row.AgentID, row.RedirectURIs = host.id, "other-agent", []string{"https://row.example.test/callback"}
	if err := env.store.CreateClient(context.Background(), row); err != nil {
		t.Fatal(err)
	}
	prompt, err := env.svc.PrepareConsent(context.Background(), listedRequest(host))
	if err != nil || prompt.AgentID != testAgentID {
		t.Errorf("prompt = %+v, error = %v; want the agent of the list", prompt, err)
	}
	// Clients in the table work as before.
	if _, err := env.svc.PrepareConsent(context.Background(), validAuthorizeRequest()); err != nil {
		t.Errorf("client in the table: error = %v", err)
	}
}

func TestListedClientDocumentIsRefused(t *testing.T) {
	t.Parallel()
	set := func(key string, value any) func(*clientHost) {
		return func(h *clientHost) { h.document[key] = value }
	}
	tests := map[string]func(*clientHost){
		"another client_id":        set("client_id", "https://attacker.example.test/client.json"),
		"no client_id":             func(h *clientHost) { delete(h.document, "client_id") },
		"client with a secret":     set("token_endpoint_auth_method", "client_secret_basic"),
		"client with a key":        set("token_endpoint_auth_method", "private_key_jwt"),
		"no code flow":             set("grant_types", []string{"client_credentials"}),
		"no code in the response":  set("response_types", []string{"token"}),
		"no redirect URI":          set("redirect_uris", []string{}),
		"only unsafe redirect URI": set("redirect_uris", []string{"http://client.example.test/callback", "/relative", "https://a.example.test/#x"}),
		"redirect URI is a string": set("redirect_uris", "http://localhost/callback"),
		"too large": func(h *clientHost) {
			h.answer = func(w http.ResponseWriter, _ *http.Request) {
				writeTestJSON(w, h.document)
				_, _ = w.Write(bytes.Repeat([]byte(" "), maxClientDocumentBytes))
			}
		},
		"HTML": func(h *clientHost) {
			h.answer = func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				_ = json.NewEncoder(w).Encode(h.document)
			}
		},
		"not found": func(h *clientHost) { h.answer = http.NotFound },
		"redirect": func(h *clientHost) {
			h.answer = func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == testDocumentPath {
					http.Redirect(w, r, "/elsewhere", http.StatusFound)
					return
				}
				writeTestJSON(w, h.document)
			}
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env, host := newListedEnv(t)
			change(host)
			_, err := env.svc.Authorize(context.Background(), listedRequest(host))
			requireOAuthError(t, err, "invalid_client")
			if got := host.requests.Load(); got != 1 {
				t.Errorf("the gateway sent %d requests, want 1", got)
			}
		})
	}
}

func TestListedClientDropsUnsafeRedirectURIs(t *testing.T) {
	t.Parallel()
	env, host := newListedEnv(t)
	host.document["redirect_uris"] = []string{"http://client.example.test/callback", "https://client.example.test/callback"}
	req := listedRequest(host)
	req.RedirectURI = "http://client.example.test/callback"
	_, err := env.svc.Authorize(context.Background(), req)
	requireOAuthError(t, err, "invalid_request")
	req.RedirectURI = "https://client.example.test/callback"
	if _, err := env.svc.Authorize(context.Background(), req); err != nil {
		t.Errorf("Authorize() error = %v", err)
	}
}

func TestListedClientDocumentIsKept(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env, host := newListedEnv(t)
	down := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }
	steps := []struct {
		name         string
		after        time.Duration
		answer       http.HandlerFunc
		wantError    string
		wantRequests int32
	}{
		{"the host is down", 0, down, codeUnavailable, 1},
		{"it is not asked again at once", clientDocumentRetry - time.Second, nil, codeUnavailable, 1},
		{"it is back", time.Second, nil, "", 2},
		{"a recent document counts", minClientDocumentAge - time.Second, down, "", 2},
		{"an old one still counts while the host is down", time.Second, down, "", 3},
		{"also until the next attempt", clientDocumentRetry - time.Second, down, "", 3},
		{"the client is gone", time.Second, http.NotFound, "invalid_client", 4},
		{"and stays gone while the host is down", clientDocumentRetry, down, codeUnavailable, 5},
	}
	for _, step := range steps {
		env.now = env.now.Add(step.after)
		host.answer = step.answer
		_, err := env.svc.PrepareConsent(ctx, listedRequest(host))
		if step.wantError == "" && err != nil {
			t.Fatalf("%s: error = %v", step.name, err)
		}
		if step.wantError != "" {
			requireOAuthError(t, err, step.wantError)
		}
		if got := host.requests.Load(); got != step.wantRequests {
			t.Fatalf("%s: %d requests, want %d", step.name, got, step.wantRequests)
		}
	}
}

func TestListedClientIsLoadedOnceForManyRequests(t *testing.T) {
	t.Parallel()
	env, host := newListedEnv(t)
	// None of them may decide for the others by closing the connection.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if _, err := env.svc.clients.describe(ctx, env.svc.clients.byID[host.id]); err != nil {
				t.Errorf("describe() error = %v", err)
			}
		})
	}
	wg.Wait()
	if got := host.requests.Load(); got != 1 {
		t.Errorf("%d requests, want 1", got)
	}
}

// The real transport must not reach this computer, even though the operator
// listed the address and the server would answer.
func TestListedClientNeverReachesInternalAddresses(t *testing.T) {
	t.Parallel()
	host := newClientHost(t)
	parsed, err := url.Parse(host.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"127.0.0.1", "localhost", "[::1]", "[::ffff:127.0.0.1]"} {
		env := newTestEnv(t)
		id := "https://" + name + ":" + parsed.Port() + testDocumentPath
		env.svc.clients = mustParseClients(t, `[{"client_id":"`+id+`","agent":"`+testAgentID+`"}]`)
		req := listedRequest(host)
		req.ClientID = id

		_, err := env.svc.clients.describe(context.Background(), env.svc.clients.byID[id])
		if !errors.Is(err, errNotPublic) {
			t.Errorf("%s: error = %v, want errNotPublic", name, err)
		}
		_, err = env.svc.PrepareConsent(context.Background(), req)
		requireOAuthError(t, err, codeUnavailable)
		if strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("%s: the answer names an internal address: %v", name, err)
		}
	}
	if got := host.requests.Load(); got != 0 {
		t.Errorf("the gateway sent %d requests to this computer", got)
	}
	if publicTransport().Proxy != nil {
		t.Error("a proxy would connect to addresses that the gateway cannot check")
	}
}

func TestIsPublicAddr(t *testing.T) {
	t.Parallel()
	public := []string{"8.8.8.8", "160.79.104.10", "172.32.0.1", "100.128.0.1", "2606:4700::6810:1", "::ffff:8.8.8.8", "64:ff9b::808:808"}
	internal := []string{
		"127.0.0.1", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "0.1.2.3",
		"192.0.0.170", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "fe80::1", "fc00::1", "fd00:ec2::254", "fec0::1", "ff02::1", "::127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe",
		"64:ff9b:1::1", "100::1", "2001::1", "2001:db8::1", "2002:7f00:1::1", "3fff::1", "5f00::1",
	}
	for _, addr := range public {
		if !isPublicAddr(netip.MustParseAddr(addr)) {
			t.Errorf("%s counts as internal", addr)
		}
	}
	for _, addr := range internal {
		if isPublicAddr(netip.MustParseAddr(addr)) {
			t.Errorf("%s counts as public", addr)
		}
	}
}

func TestParseListedClients(t *testing.T) {
	t.Parallel()
	valid := `[{"client_id":"https://a.example.test/client.json","agent":"a"},{"client_id":"https://b.example.test/client.json","agent":"a"}]`
	if got := mustParseClients(t, valid).Agents(); len(got) != 1 || got[0] != "a" {
		t.Errorf("Agents() = %v, want [a]", got)
	}
	if !mustParseClients(t, " ").empty() {
		t.Error("an empty setting has clients")
	}
	one := func(address string) string { return `[{"client_id":"` + address + `","agent":"a"}]` }
	for name, raw := range map[string]string{
		"not JSON":         `claude`,
		"not a list":       `{"client_id":"https://a.example.test/c","agent":"a"}`,
		"two lists":        one("https://a.example.test/c") + `[]`,
		"typing mistake":   `[{"client_id":"https://a.example.test/c","agents":"a"}]`,
		"no agent":         `[{"client_id":"https://a.example.test/c"}]`,
		"listed twice":     `[{"client_id":"https://a.example.test/c","agent":"a"},{"client_id":"https://a.example.test/c","agent":"b"}]`,
		"no client_id":     `[{"agent":"a"}]`,
		"plain http":       one("http://a.example.test/c"),
		"not an address":   one("claude-code"),
		"no host":          one("https:///c"),
		"no path":          one("https://a.example.test"),
		"username":         one("https://user@a.example.test/c"),
		"fragment":         one("https://a.example.test/c#x"),
		"empty fragment":   one("https://a.example.test/c#"),
		"path with dots":   one("https://a.example.test/x/../c"),
		"encoded dots":     one("https://a.example.test/x/%2e%2e/c"),
		"very long":        one("https://a.example.test/" + strings.Repeat("c", maxClientAddressLen)),
		"control in it":    one("https://a.example.test/\\u0000"),
		"null in the list": `[null]`,
	} {
		if _, err := ParseListedClients(raw, discardLogger()); err == nil {
			t.Errorf("%s: ParseListedClients() accepted %s", name, raw)
		}
	}
}

func TestDocumentAge(t *testing.T) {
	t.Parallel()
	for header, want := range map[string]time.Duration{
		"":                               5 * time.Minute,
		"public, max-age=300":            5 * time.Minute,
		"max-age=1":                      5 * time.Minute,
		"max-age=-1":                     5 * time.Minute,
		"max-age=x":                      5 * time.Minute,
		"Public, Max-Age=3600":           time.Hour,
		`max-age="3600"`:                 time.Hour,
		"max-age=2147483647":             24 * time.Hour,
		"max-age=99999999999999999":      5 * time.Minute,
		"no-store, no-cache, max-age=0":  5 * time.Minute,
		"max-age=3600, must-revalidate":  time.Hour,
		"no-cache, max-age=3600":         5 * time.Minute,
		"max-age=3600, no-store, public": 5 * time.Minute,
	} {
		if got := documentAge(header); got != want {
			t.Errorf("documentAge(%q) = %s, want %s", header, got, want)
		}
	}
}

func TestClientName(t *testing.T) {
	t.Parallel()
	const address = "https://client.example.test/client.json"
	for name, want := range map[string]string{
		"Claude Code":            "Claude Code",
		"  Claude\nCode\x00 ":    "ClaudeCode",
		"edoC \u202eedualC":      "edoC edualC",
		"":                       "client.example.test",
		"\u200b\u202e":           "client.example.test",
		strings.Repeat("é", 101): strings.Repeat("é", 100) + "…",
	} {
		if got := clientName(name, address); got != want {
			t.Errorf("clientName(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestListedClientsInMetadata(t *testing.T) {
	t.Parallel()
	env, _ := newListedEnv(t)
	if !env.svc.Metadata().ClientDocumentsSupported {
		t.Error("clients cannot see that they may use the address of their document")
	}
	raw, err := json.Marshal(newTestEnv(t).svc.Metadata())
	if err != nil || strings.Contains(string(raw), "client_id_metadata_document_supported") {
		t.Errorf("metadata without a list = %s, error = %v", raw, err)
	}
}

func TestApprovalPageNamesTheRiskOfLocalClients(t *testing.T) {
	t.Parallel()
	const warning = "Any program on your computer can claim to be Claude Code."
	env, host := newListedEnv(t)
	host.document["client_name"] = "Claude Code"
	for redirect, want := range map[string]bool{"http://localhost:51234/callback": true, "https://client.example.test/callback": false} {
		req := listedRequest(host)
		req.RedirectURI = redirect
		rec := httptest.NewRecorder()
		newTestMux(t, env).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authorizeQuery(req).Encode(), nil))
		if got := strings.Contains(html.UnescapeString(rec.Body.String()), warning); rec.Code != http.StatusOK || got != want {
			t.Errorf("%s: HTTP %d, warning = %t, want %t", redirect, rec.Code, got, want)
		}
	}

	prompt := ConsentPrompt{ClientName: "Claude Code", AgentID: testAgentID, Loopback: true}
	rec := httptest.NewRecorder()
	writeCompanyPage(rec, http.StatusOK, companyPage{Prompt: prompt, Ticket: "ticket"})
	if !strings.Contains(html.UnescapeString(rec.Body.String()), warning) {
		t.Error("the page of the company login has no warning")
	}
}

func TestUnreachableClientIsNotTheFaultOfTheBrowser(t *testing.T) {
	t.Parallel()
	env, host := newListedEnv(t)
	host.Close()
	rec := httptest.NewRecorder()
	newTestMux(t, env).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authorizeQuery(listedRequest(host)).Encode(), nil))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" {
		t.Errorf("HTTP %d, Retry-After %q; want 503 with a time to wait", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestFailedSignInOfListedClientIsRecorded(t *testing.T) {
	t.Parallel()
	env, host := newListedEnv(t)
	req := listedRequest(host)
	env.svc.companySignInFailed(context.Background(), req, errCompanyRejected)
	events := env.auditor.eventsByType("oauth.authorize.sign_in_failed")
	if len(events) != 1 || events[0].agentID != testAgentID {
		t.Errorf("events = %+v, want one for %s", events, testAgentID)
	}
	if _, err := env.svc.clientAgent(context.Background(), "unknown"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("clientAgent(unknown) error = %v", err)
	}
}
