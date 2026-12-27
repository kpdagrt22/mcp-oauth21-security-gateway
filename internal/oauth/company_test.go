package oauth

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	testCompanyClient = "mcp-gateway"
	testCompanySecret = "company-secret"
	testCompanyGroup  = "support-leads"
)

// fakeProvider is an OpenID Connect provider that signs whatever a test tells
// it to.
type fakeProvider struct {
	*httptest.Server
	key *rsa.PrivateKey
	// claims are what the next ID token contains, on top of valid defaults.
	claims map[string]any
	// signWith replaces the published key.
	signWith *rsa.PrivateKey
	alg      string
	status   int

	nonce, challenge string
	exchanges        int
}

func newFakeProvider(t *testing.T) *fakeProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProvider{key: key, signWith: key, alg: "RS256", claims: map[string]any{"groups": []string{testCompanyGroup}}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, map[string]any{
			"issuer":                                p.URL,
			"authorization_endpoint":                p.URL + "/authorize",
			"token_endpoint":                        p.URL + "/token",
			"jwks_uri":                              p.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "1",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		p.exchanges++
		if p.status != 0 {
			w.WriteHeader(p.status)
			return
		}
		id, secret, _ := r.BasicAuth()
		if id != testCompanyClient || secret != testCompanySecret || r.FormValue("code") != "provider-code" ||
			S256Challenge(r.FormValue("code_verifier")) != p.challenge {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		writeTestJSON(w, map[string]any{"access_token": "unused", "token_type": "Bearer", "id_token": p.idToken(t)})
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

func (p *fakeProvider) idToken(t *testing.T) string {
	t.Helper()
	claims := map[string]any{
		"iss": p.URL, "aud": testCompanyClient, "sub": "user-1", "nonce": p.nonce,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		"email": "Alice@Example.test", "email_verified": true,
	}
	for name, value := range p.claims {
		claims[name] = value
		if value == nil {
			delete(claims, name)
		}
	}
	header, _ := json.Marshal(map[string]string{"alg": p.alg, "kid": "1"})
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Error(err)
	}
	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	if p.alg == "none" {
		return signed + "."
	}
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(nil, p.signWith, crypto.SHA256, digest[:])
	if err != nil {
		t.Error(err)
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func writeTestJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

type companyEnv struct {
	*testEnv
	provider *fakeProvider
	mux      *http.ServeMux
}

func newCompanyEnv(t *testing.T) *companyEnv {
	t.Helper()
	env := &companyEnv{testEnv: newTestEnv(t), provider: newFakeProvider(t), mux: http.NewServeMux()}
	approvers, err := ParseCompanyApprovers(`[
		{"group":"` + testCompanyGroup + `","agents":["` + testAgentID + `"]},
		{"group":"other-team","agents":["another-agent"]},
		{"email":"alice@example.test","agents":["` + testAgentID + `"]}]`)
	if err != nil {
		t.Fatal(err)
	}
	env.svc.approvers = approvers
	env.svc.company = newTestCompanySignIn(t, env.provider.URL)
	handler, err := NewHandler(env.svc)
	if err != nil {
		t.Fatal(err)
	}
	handler.Register(env.mux)
	return env
}

func newTestCompanySignIn(t *testing.T, issuer string, keys ...byte) *CompanySignIn {
	t.Helper()
	if keys == nil {
		keys = []byte{7}
	}
	var fullKeys [][]byte
	for _, key := range keys {
		fullKeys = append(fullKeys, bytes.Repeat([]byte{key}, 32))
	}
	company, err := NewCompanySignIn(CompanySignInConfig{
		Issuer: issuer, ClientID: testCompanyClient, ClientSecret: testCompanySecret,
		Scopes: []string{"openid", "email"}, GroupsClaim: "groups",
		RedirectURL: testIssuer + CallbackPath, Keys: fullKeys,
	})
	if err != nil {
		t.Fatal(err)
	}
	return company
}

func (e *companyEnv) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func authorizeURL() string {
	req := validAuthorizeRequest()
	return "/oauth/authorize?" + url.Values{
		"response_type": {req.ResponseType}, "client_id": {req.ClientID}, "redirect_uri": {req.RedirectURI},
		"scope": {req.Scope}, "state": {req.State}, "code_challenge": {req.CodeChallenge},
		"code_challenge_method": {req.CodeChallengeMethod}, "resource": {req.Resource},
	}.Encode()
}

// start opens the authorization page and returns the request that the provider
// sends the browser back with.
func (e *companyEnv) start(t *testing.T) *http.Request {
	t.Helper()
	rec := e.do(httptest.NewRequest(http.MethodGet, authorizeURL(), nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("GET /oauth/authorize = %d %s, want 302", rec.Code, rec.Body)
	}
	target, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || !strings.HasPrefix(target.String(), e.provider.URL+"/authorize?") {
		t.Fatalf("Location = %v, %v, want the provider", target, err)
	}
	query := target.Query()
	if query.Get("redirect_uri") != testIssuer+"/oauth/callback" || query.Get("code_challenge_method") != "S256" ||
		query.Get("response_type") != "code" || len(query.Get("state")) < 20 || len(query.Get("nonce")) < 20 {
		t.Fatalf("provider request = %v", query)
	}
	e.provider.nonce, e.provider.challenge = query.Get("nonce"), query.Get("code_challenge")
	callback := httptest.NewRequest(http.MethodGet, "/oauth/callback?"+url.Values{
		"code": {"provider-code"}, "state": {query.Get("state")},
	}.Encode(), nil)
	for _, cookie := range rec.Result().Cookies() {
		if !strings.HasPrefix(cookie.Name, "__Host-") || !cookie.Secure || !cookie.HttpOnly ||
			cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "" {
			t.Errorf("unsafe cookie: %v", cookie)
		}
		callback.AddCookie(cookie)
	}
	return callback
}

var ticketPattern = regexp.MustCompile(`name="ticket" value="([^"]+)"`)

func ticketFrom(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	match := ticketPattern.FindStringSubmatch(rec.Body.String())
	if rec.Code != http.StatusOK || match == nil {
		t.Fatalf("callback = %d, want the approval page, got:\n%s", rec.Code, rec.Body)
	}
	return html.UnescapeString(match[1])
}

func (e *companyEnv) decide(form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return e.do(req)
}

func TestCompanySignInIssuesTokenAfterApproval(t *testing.T) {
	t.Parallel()
	env := newCompanyEnv(t)
	page := env.do(env.start(t))
	ticket := ticketFrom(t, page)

	body := page.Body.String()
	for _, want := range []string{"Alice@Example.test", testClientID, testAgentID, "mcp:tools:call", testAudience} {
		if !strings.Contains(body, want) {
			t.Errorf("page does not show %q", want)
		}
	}
	if strings.Contains(body, `type="password"`) {
		t.Error("page asks for a password")
	}
	if page.Header().Get("X-Frame-Options") != "DENY" || page.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("headers = %v", page.Header())
	}
	if len(page.Result().Cookies()) != 1 || page.Result().Cookies()[0].MaxAge >= 0 {
		t.Error("the callback does not delete its cookie")
	}
	if approved := env.auditor.eventsByType("oauth.authorize.approved"); len(approved) != 0 {
		t.Fatal("signing in alone approved the agent")
	}

	rec := env.decide(url.Values{"decision": {"approve"}, "ticket": {ticket}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body)
	}
	location := rec.Header().Get("Location")
	if !strings.HasPrefix(location, "https://client.example.test/callback?") || !strings.Contains(location, "state=state-123") {
		t.Errorf("Location = %q", location)
	}
	mustExchange(t, env.testEnv, codeFromRedirect(t, location))

	approved := env.auditor.eventsByType("oauth.authorize.approved")
	if len(approved) != 1 {
		t.Fatalf("approvals in the audit trail = %d, want 1", len(approved))
	}
	trace := approved[0].trace.(map[string]any)
	if trace["approver"] != "Alice@Example.test" || trace["approver_subject"] != "user-1" || trace["approver_issuer"] != env.provider.URL {
		t.Errorf("audit trace = %v", trace)
	}
}

func TestCompanySignInDeny(t *testing.T) {
	t.Parallel()
	env := newCompanyEnv(t)
	ticket := ticketFrom(t, env.do(env.start(t)))
	rec := env.decide(url.Values{"decision": {"deny"}, "ticket": {ticket}})
	if rec.Code != http.StatusSeeOther || !strings.Contains(rec.Header().Get("Location"), "error=access_denied") {
		t.Fatalf("deny = %d %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestCompanySignInRefusesIdentity(t *testing.T) {
	t.Parallel()
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tests := map[string]struct {
		change     func(*fakeProvider)
		wantStatus int
		wantReason string
	}{
		"signed with another key": {func(p *fakeProvider) { p.signWith = otherKey }, 403, "failed to verify"},
		"not signed":              {func(p *fakeProvider) { p.alg = "none" }, 403, "not accepted"},
		"another issuer":          {func(p *fakeProvider) { p.claims["iss"] = "https://evil.example.test" }, 403, "different provider"},
		"another audience":        {func(p *fakeProvider) { p.claims["aud"] = "another-app" }, 403, "audience"},
		"token for another app":   {func(p *fakeProvider) { p.claims["aud"] = []string{testCompanyClient, "another-app"} }, 403, "another application"},
		"expired":                 {func(p *fakeProvider) { p.claims["exp"] = time.Now().Add(-time.Minute).Unix() }, 403, "expired"},
		"another nonce":           {func(p *fakeProvider) { p.claims["nonce"] = "replayed" }, 403, "another sign-in"},
		"no nonce":                {func(p *fakeProvider) { p.claims["nonce"] = nil }, 403, "another sign-in"},
		"no subject":              {func(p *fakeProvider) { p.claims["sub"] = nil }, 403, "no subject"},
		"too many groups for the token": {func(p *fakeProvider) {
			p.claims["groups"] = nil
			p.claims["_claim_names"] = map[string]string{"groups": "src1"}
			p.claims["_claim_sources"] = map[string]any{"src1": map[string]string{"endpoint": "https://graph.example.test/groups"}}
		}, 403, "too many groups"},
		"outside of the group": {func(p *fakeProvider) {
			p.claims["groups"] = []string{"everyone", "Support-Leads"}
			p.claims["email"] = "mallory@example.test"
		}, 403, "may not approve"},
		"group of another agent": {func(p *fakeProvider) {
			p.claims["groups"] = []string{"other-team"}
			p.claims["email"] = nil
		}, 403, "may not approve"},
		"address not verified": {func(p *fakeProvider) {
			p.claims["groups"] = nil
			p.claims["email_verified"] = false
		}, 403, "may not approve"},
		"provider says nothing about the address": {func(p *fakeProvider) {
			p.claims["groups"] = nil
			p.claims["email_verified"] = nil
		}, 403, "may not approve"},
		"provider is broken": {func(p *fakeProvider) { p.status = 500 }, 502, "did not answer"},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := newCompanyEnv(t)
			callback := env.start(t)
			test.change(env.provider)
			rec := env.do(callback)
			if rec.Code != test.wantStatus || strings.Contains(rec.Body.String(), `name="ticket"`) {
				t.Fatalf("callback = %d, want %d without a ticket:\n%s", rec.Code, test.wantStatus, rec.Body)
			}
			failed := env.auditor.eventsByType("oauth.authorize.sign_in_failed")
			if len(failed) != 1 {
				t.Fatalf("failed sign-ins in the audit trail = %d, want 1", len(failed))
			}
			if reason, _ := failed[0].trace.(map[string]any)["reason"].(string); !strings.Contains(reason, test.wantReason) {
				t.Errorf("reason = %q, want %q", reason, test.wantReason)
			}
		})
	}
}

func TestCompanySignInAcceptsVerifiedAddress(t *testing.T) {
	t.Parallel()
	for _, verified := range []any{true, "true"} {
		env := newCompanyEnv(t)
		env.provider.claims = map[string]any{"groups": "not-listed", "email_verified": verified}
		ticketFrom(t, env.do(env.start(t)))
	}
}

func TestCompanyCallbackNeedsTheBrowserThatStarted(t *testing.T) {
	t.Parallel()
	tests := map[string]func(*companyEnv, *http.Request) *http.Request{
		"no cookie": func(_ *companyEnv, r *http.Request) *http.Request {
			r.Header.Del("Cookie")
			return r
		},
		"changed cookie": func(_ *companyEnv, r *http.Request) *http.Request {
			cookie := r.Cookies()[0]
			r.Header.Del("Cookie")
			cookie.Value = cookie.Value[:len(cookie.Value)-1] + string("AB"[strings.Count(cookie.Value[len(cookie.Value)-1:], "A")])
			r.AddCookie(cookie)
			return r
		},
		"state of somebody else": func(_ *companyEnv, r *http.Request) *http.Request {
			cookie := r.Cookies()[0]
			other := httptest.NewRequest(http.MethodGet, "/oauth/callback?code=provider-code&state=attacker", nil)
			cookie.Name = "__Host-mcp-sign-in-attacker"
			other.AddCookie(cookie)
			return other
		},
		"too late": func(env *companyEnv, r *http.Request) *http.Request {
			env.svc.company.now = func() time.Time { return time.Now().Add(companySignInTTL) }
			return r
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := newCompanyEnv(t)
			rec := env.do(change(env, env.start(t)))
			if rec.Code != http.StatusBadRequest || env.provider.exchanges != 0 {
				t.Fatalf("callback = %d after %d exchanges, want 400 after none", rec.Code, env.provider.exchanges)
			}
		})
	}
}

// TestCompanySignInDuringKeyReplacement starts a sign-in with the old key. The person
// comes back to a gateway that has a new one.
func TestCompanySignInDuringKeyReplacement(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		keys []byte
		want int
	}{
		{"the old key is still accepted", []byte{8, 7}, http.StatusOK},
		{"only the new key", []byte{8}, http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			env := newCompanyEnv(t)
			callback := env.start(t)
			env.svc.company = newTestCompanySignIn(t, env.provider.URL, test.keys...)
			if rec := env.do(callback); rec.Code != test.want {
				t.Errorf("callback = %d, want %d", rec.Code, test.want)
			}
		})
	}
}

func TestCompanyCallbackProviderErrors(t *testing.T) {
	t.Parallel()
	for name, extra := range map[string]string{
		"refused by the provider":       "&error=access_denied",
		"answer from another issuer":    "&iss=https%3A%2F%2Fevil.example.test",
		"code from a different sign-in": "&code=other",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env := newCompanyEnv(t)
			callback := env.start(t)
			if strings.HasPrefix(extra, "&code") {
				callback.URL.RawQuery = strings.Replace(callback.URL.RawQuery, "code=provider-code", extra[1:], 1)
			} else {
				callback.URL.RawQuery += extra
			}
			if rec := env.do(callback); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), `name="ticket"`) {
				t.Fatalf("callback = %d:\n%s", rec.Code, rec.Body)
			}
		})
	}
}

func TestCompanyDecisionNeedsValidTicket(t *testing.T) {
	t.Parallel()
	env := newCompanyEnv(t)
	callback := env.start(t)
	cookie := callback.Cookies()[0].Value
	ticket := ticketFrom(t, env.do(callback))

	password := url.Values{"decision": {"approve"}, "username": {testApprover}, "password": {testApproverPassword}}
	for name, form := range map[string]url.Values{
		"no ticket":      {"decision": {"approve"}},
		"password":       password,
		"sign-in cookie": {"decision": {"approve"}, "ticket": {cookie}},
		"changed ticket": {"decision": {"approve"}, "ticket": {"A" + ticket[1:] + "A"}},
	} {
		if rec := env.decide(form); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, rec.Code)
		}
	}
	if rec := env.decide(url.Values{"decision": {"maybe"}, "ticket": {ticket}}); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown decision: %d, want 400", rec.Code)
	}

	// Removing a person from the settings has to work for open pages, too.
	approvers := env.svc.approvers
	env.svc.approvers = &Approvers{}
	if rec := env.decide(url.Values{"decision": {"approve"}, "ticket": {ticket}}); rec.Code != http.StatusForbidden {
		t.Errorf("removed approver: %d, want 403", rec.Code)
	}
	env.svc.approvers = approvers

	env.svc.company.now = func() time.Time { return time.Now().Add(approvalTicketTTL) }
	if rec := env.decide(url.Values{"decision": {"approve"}, "ticket": {ticket}}); rec.Code != http.StatusBadRequest {
		t.Errorf("old ticket: %d, want 400", rec.Code)
	}
	if approved := env.auditor.eventsByType("oauth.authorize.approved"); len(approved) != 0 {
		t.Errorf("approvals = %d, want none", len(approved))
	}
}

func TestCompanySignInRecoversAfterOutage(t *testing.T) {
	t.Parallel()
	env := newCompanyEnv(t)
	down := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(down.Close)
	issuer := env.svc.company.cfg.Issuer
	env.svc.company.cfg.Issuer = down.URL

	if rec := env.do(httptest.NewRequest(http.MethodGet, authorizeURL(), nil)); rec.Code != http.StatusBadGateway {
		t.Fatalf("while the provider is down: %d, want 502", rec.Code)
	}
	env.svc.company.cfg.Issuer = issuer
	if rec := env.do(httptest.NewRequest(http.MethodGet, authorizeURL(), nil)); rec.Code != http.StatusBadGateway {
		t.Fatalf("right after a failure: %d, want 502 without another request", rec.Code)
	}
	env.svc.company.now = func() time.Time { return time.Now().Add(companyRetryBackoff) }
	env.start(t)
}

func TestCompanySignInRefusesOversizedRequest(t *testing.T) {
	t.Parallel()
	env := newCompanyEnv(t)
	target := strings.Replace(authorizeURL(), "state=state-123", "state="+strings.Repeat("x", 4000), 1)
	if rec := env.do(httptest.NewRequest(http.MethodGet, target, nil)); rec.Code != http.StatusBadRequest {
		t.Fatalf("GET = %d, want 400", rec.Code)
	}
}

func TestPasswordModeHasNoCallback(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	handler, err := NewHandler(env.svc)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	handler.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oauth/callback?code=a&state=b", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("callback = %d, want 404", rec.Code)
	}
}

func TestParseCompanyApprovers(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{ //nolint:gosec // Not real passwords.
		"password":         `[{"username":"alice","password_hash":"x","agents":["a"]}]`,
		"password as well": `[{"group":"g","username":"alice","agents":["a"]}]`,
		"group and email":  `[{"group":"g","email":"a@example.test","agents":["a"]}]`,
		"nobody":           `[{"agents":["a"]}]`,
		"no agents":        `[{"group":"g"}]`,
		"no address":       `[{"email":"alice","agents":["a"]}]`,
		"twice":            `[{"email":"a@example.test","agents":["a"]},{"email":"A@example.test","agents":["b"]}]`,
		"unknown field":    `[{"role":"g","agents":["a"]}]`,
	} {
		if _, err := ParseCompanyApprovers(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseApprovers(`[{"group":"g","agents":["a"]}]`); err == nil {
		t.Error("a group without the company login: accepted")
	}
	approvers, err := ParseCompanyApprovers(`[{"group":"g","agents":["b","a"]},{"email":"K@example.test","agents":["a"]}]`)
	if err != nil {
		t.Fatal(err)
	}
	if got := approvers.Agents(); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("Agents() = %v", got)
	}
	if !approvers.mayApprove(Identity{Email: "k@example.test"}, "a") {
		t.Error("upper and lower case letters in an address matter")
	}
	if approvers.mayApprove(Identity{Email: "\u212a@example.test"}, "a") {
		t.Error("an address with a Kelvin sign counts as one with a K")
	}
	if approvers.mayApprove(Identity{}, "a") {
		t.Error("a person without groups and address may approve")
	}
}
