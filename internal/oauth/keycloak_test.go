package oauth

import (
	"bytes"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestKeycloakSignIn clicks through a real Keycloak the way a browser does. Set
// GATEWAY_TEST_KEYCLOAK_URL to run it; docs/development.md shows how.
func TestKeycloakSignIn(t *testing.T) {
	base := os.Getenv("GATEWAY_TEST_KEYCLOAK_URL")
	if base == "" {
		t.Skip("GATEWAY_TEST_KEYCLOAK_URL is not set")
	}
	issuer := strings.TrimRight(base, "/") + "/realms/company"

	env := newTestEnv(t)
	approvers, err := ParseCompanyApprovers(`[{"group":"support-leads","agents":["` + testAgentID + `"]}]`)
	if err != nil {
		t.Fatal(err)
	}
	env.svc.approvers = approvers

	mux := http.NewServeMux()
	gateway := httptest.NewServer(mux)
	t.Cleanup(gateway.Close)
	env.svc.company, err = NewCompanySignIn(CompanySignInConfig{ //nolint:gosec // Belongs to the test realm.
		Issuer: issuer, ClientID: "mcp-gateway", ClientSecret: "keycloak-test-secret",
		Scopes: []string{"openid", "email", "profile"}, GroupsClaim: "groups",
		RedirectURL: gateway.URL + CallbackPath, Keys: [][]byte{bytes.Repeat([]byte{7}, 32)},
	})
	if err != nil {
		t.Fatal(err)
	}
	waitForKeycloak(t, env.svc.company)
	handler, err := NewHandler(env.svc)
	if err != nil {
		t.Fatal(err)
	}
	handler.Register(mux)

	t.Run("approver", func(t *testing.T) {
		browser := newBrowser(t)
		status, page := browser.signIn(t, gateway.URL, "alice", "alice-test-password")
		if status != http.StatusOK || !strings.Contains(page, "alice@example.test") {
			t.Fatalf("after the sign-in: %d\n%s", status, page)
		}
		match := ticketPattern.FindStringSubmatch(page)
		if match == nil {
			t.Fatalf("no approval page:\n%s", page)
		}
		resp, err := browser.PostForm(gateway.URL+"/oauth/authorize", url.Values{
			"decision": {"approve"}, "ticket": {html.UnescapeString(match[1])},
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		mustExchange(t, env, codeFromRedirect(t, resp.Header.Get("Location")))
		if approved := env.auditor.eventsByType("oauth.authorize.approved"); len(approved) != 1 {
			t.Errorf("approvals in the audit trail = %d, want 1", len(approved))
		}
	})
	t.Run("colleague outside of the group", func(t *testing.T) {
		status, page := newBrowser(t).signIn(t, gateway.URL, "bob", "bob-test-password")
		if status != http.StatusForbidden || !strings.Contains(page, "may not approve") {
			t.Fatalf("after the sign-in: %d, want 403\n%s", status, page)
		}
	})
}

func waitForKeycloak(t *testing.T, company *CompanySignIn) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for {
		company.retryAt = time.Time{}
		err := company.Discover(t.Context())
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Keycloak did not start: %v", err)
		}
		time.Sleep(time.Second)
	}
}

type browser struct{ *http.Client }

// newBrowser returns a client with cookies that does not leave for the MCP
// client's redirect URI.
func newBrowser(t *testing.T) browser {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return browser{&http.Client{Jar: jar, Timeout: 30 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 10 {
			return errors.New("too many redirects")
		}
		if strings.HasPrefix(req.URL.String(), "https://client.example.test/") {
			return http.ErrUseLastResponse
		}
		return nil
	}}}
}

var loginFormPattern = regexp.MustCompile(`<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"`)

func (b browser) signIn(t *testing.T, gateway, username, password string) (int, string) {
	t.Helper()
	resp, err := b.Get(gateway + authorizeURL())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	login := readBody(t, resp)
	match := loginFormPattern.FindStringSubmatch(login)
	if match == nil {
		t.Fatalf("no Keycloak login form, status %d:\n%s", resp.StatusCode, login)
	}
	page, err := b.PostForm(html.UnescapeString(match[1]), url.Values{"username": {username}, "password": {password}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = page.Body.Close() }()
	return page.StatusCode, readBody(t, page)
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}
