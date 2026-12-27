package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func approvalForm(req AuthorizeRequest) url.Values {
	form := authorizeQuery(req)
	form.Set("username", req.Username)
	form.Set("password", req.Password)
	form.Set("decision", "approve")
	return form
}

func postAuthorize(t *testing.T, env *testEnv, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	newTestMux(t, env).ServeHTTP(rec, formRequest(http.MethodPost, "/oauth/authorize", form))
	return rec
}

func TestAuthorizeGetShowsConsentWithoutIssuingCode(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	query := authorizeQuery(validAuthorizeRequest())
	query.Set("state", `"><script>alert(1)</script>`)
	// Credentials and a decision in the URL must have no effect.
	query.Set("username", testApprover)
	query.Set("password", testApproverPassword)
	query.Set("decision", "approve")

	rec := httptest.NewRecorder()
	newTestMux(t, env).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+query.Encode(), nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
		t.Fatalf("GET authorize = %d, Location %q; want the consent page", rec.Code, rec.Header().Get("Location"))
	}
	for _, want := range []string{"Support triage client", testAgentID, "mcp:tools:call", testAudience, html.EscapeString(testRedirect)} {
		if !strings.Contains(body, want) {
			t.Errorf("consent page does not show %q", want)
		}
	}
	if strings.Contains(body, ` aria-invalid="true"`) || strings.Contains(body, `aria-describedby="sign-in-error"`) || strings.Contains(body, `id="sign-in-error"`) {
		t.Error("initial consent marks fields as invalid or describes a nonexistent error")
	}
	if strings.Contains(body, "<script>") || strings.Contains(body, testApproverPassword) {
		t.Error("consent page contains unescaped input or the password")
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("Content-Security-Policy = %q", csp)
	}
	_, style, _ := strings.Cut(body, "<style>")
	style, _, _ = strings.Cut(style, "</style>")
	sum := sha256.Sum256([]byte(style))
	if want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !strings.Contains(rec.Header().Get("Content-Security-Policy"), want) || strings.Contains(style, "\r") {
		t.Error("Content-Security-Policy does not match the page's stylesheet")
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("consent headers = %v", rec.Header())
	}
	if len(env.auditor.eventsByType("oauth.authorize.approved")) != 0 {
		t.Error("GET authorize recorded an approval")
	}
}

// In trial mode, an agent can do more than the permissions on the page say.
func TestApprovalPagesWarnAboutTrialMode(t *testing.T) {
	t.Parallel()
	const warning = "This agent can use every tool of the server."
	for _, trialMode := range []bool{false, true} {
		env := newTestEnv(t)
		env.svc.resources[testAudience] = Resource{Address: testAudience, Agents: env.catalog, TrialMode: trialMode}
		rec := httptest.NewRecorder()
		newTestMux(t, env).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authorizeQuery(validAuthorizeRequest()).Encode(), nil))
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), warning) != trialMode {
			t.Errorf("trial mode %t: page = %d %s", trialMode, rec.Code, rec.Body)
		}

		company := newCompanyEnv(t)
		company.svc.resources[testAudience] = Resource{Address: testAudience, Agents: company.catalog, TrialMode: trialMode}
		page := company.do(company.start(t))
		if page.Code != http.StatusOK || strings.Contains(page.Body.String(), warning) != trialMode {
			t.Errorf("trial mode %t: page after the company login = %d %s", trialMode, page.Code, page.Body)
		}
	}
}

func TestAuthorizePostRejectsMissingOrWrongSignIn(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name         string
		mutate       func(url.Values)
		wantStatus   int
		wantApprover string
	}{
		{name: "no credentials", mutate: func(f url.Values) { f.Del("username"); f.Del("password") }, wantStatus: http.StatusForbidden, wantApprover: "(unknown)"},
		{name: "wrong password", mutate: func(f url.Values) { f.Set("password", "nope") }, wantStatus: http.StatusForbidden, wantApprover: testApprover},
		{name: "unknown user", mutate: func(f url.Values) { f.Set("username", "mallory") }, wantStatus: http.StatusForbidden, wantApprover: "(unknown)"},
		{name: "approver of another agent", mutate: func(f url.Values) { f.Set("username", "bob"); f.Set("password", "bob-password") }, wantStatus: http.StatusForbidden, wantApprover: "bob"},
		{name: "no decision", mutate: func(f url.Values) { f.Del("decision") }, wantStatus: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			env := newTestEnv(t)
			form := approvalForm(validAuthorizeRequest())
			test.mutate(form)
			rec := postAuthorize(t, env, form)
			if rec.Code != test.wantStatus || rec.Header().Get("Location") != "" {
				t.Fatalf("status = %d, Location %q; want %d and no redirect", rec.Code, rec.Header().Get("Location"), test.wantStatus)
			}
			if password := form.Get("password"); password != "" && strings.Contains(rec.Body.String(), password) {
				t.Error("response repeats the password")
			}
			if test.wantApprover == "" {
				return
			}
			body := rec.Body.String()
			if !strings.Contains(body, `id="sign-in-error" role="alert"`) {
				t.Error("sign-in error has no associated accessible alert ID")
			}
			for _, field := range []string{"username", "password"} {
				_, input, found := strings.Cut(body, `<input name="`+field+`"`)
				input, _, _ = strings.Cut(input, ">")
				if !found || !strings.Contains(input, `aria-invalid="true"`) || !strings.Contains(input, `aria-describedby="sign-in-error"`) {
					t.Errorf("failed sign-in does not associate %s with the error", field)
				}
			}
			events := env.auditor.eventsByType("oauth.authorize.sign_in_failed")
			if len(events) != 1 || events[0].trace.(map[string]any)["approver"] != test.wantApprover {
				t.Errorf("sign-in failure audit events = %+v, want approver %q", events, test.wantApprover)
			}
		})
	}
}

func TestAuthorizePostTooManyAttempts(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	form := approvalForm(validAuthorizeRequest())
	form.Set("password", "nope")
	for range signInBurst {
		postAuthorize(t, env, form)
	}
	rec := postAuthorize(t, env, approvalForm(validAuthorizeRequest()))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "10" {
		t.Fatalf("status = %d, Retry-After %q; want 429 and 10", rec.Code, rec.Header().Get("Retry-After"))
	}
	body := rec.Body.String()
	if !strings.Contains(body, `id="sign-in-error" role="alert"`) || strings.Count(body, `aria-describedby="sign-in-error"`) != 2 {
		t.Error("rate-limit retry does not associate fields with the alert")
	}
	if strings.Contains(body, ` aria-invalid="true"`) {
		t.Error("rate-limit retry incorrectly marks credentials invalid")
	}
}

func TestAuthorizePostDenyReturnsToClient(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	form := authorizeQuery(validAuthorizeRequest())
	form.Set("decision", "deny")
	rec := postAuthorize(t, env, form)
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusSeeOther {
		t.Fatalf("deny = %d, Location error %v", rec.Code, err)
	}
	query := location.Query()
	if query.Get("error") != "access_denied" || query.Get("state") != "state-123" || query.Get("existing") != "1" || query.Has("code") {
		t.Errorf("deny Location = %q", location)
	}

	form.Set("redirect_uri", "https://attacker.example.test/")
	if rec := postAuthorize(t, env, form); rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
		t.Errorf("deny with an unregistered redirect = %d, Location %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestAuthorizeRecordsApproverAndFailsWithoutAudit(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	mustAuthorize(t, env, validAuthorizeRequest())
	events := env.auditor.eventsByType("oauth.authorize.approved")
	if len(events) != 1 || events[0].agentID != testAgentID || events[0].trace.(map[string]any)["approver"] != testApprover {
		t.Fatalf("approval audit events = %+v", events)
	}

	env.svc.auditor = failingAuditor{}
	if result, err := env.svc.Authorize(context.Background(), validAuthorizeRequest()); err == nil || result.Code != "" {
		t.Fatalf("Authorize() without audit = %+v, %v; want an error and no code", result, err)
	}
}
