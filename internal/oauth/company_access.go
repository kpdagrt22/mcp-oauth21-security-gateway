package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

const (
	grantTypeCompanyAccess = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	companyAccessProfile   = "urn:ietf:params:oauth:grant-profile:id-jag"
	companyStatementType   = "oauth-id-jag+jwt"

	// noAgent is in the audit records of people who did not get one.
	noAgent = "(none)"
)

// CompanyAccess lets people use an agent because the company's identity provider allows it,
// without an approval at the gateway. The client brings a statement about the person that
// the provider signed: an Identity Assertion JWT Authorization Grant (ID-JAG).
type CompanyAccess struct {
	issuer      string
	tenant      string
	groupsClaim string
	// secrets has every client, with the hashes of its secrets. A client without one
	// signs its requests.
	secrets map[string][][]byte
	// dpop says which clients require DPoP-bound tokens.
	dpop   map[string]bool
	people []companyRule
	keys   *remoteKeys
}

// companyRule says which agent somebody acts as. The first one that fits counts.
type companyRule struct {
	// One of these three says who.
	Group    string `json:"group"`
	Email    string `json:"email"`
	Everyone bool   `json:"everyone"`
	// Client limits the rule to one client.
	Client string `json:"client_id"`
	Agent  string `json:"agent"`
}

// ParseCompanyAccess reads the settings, a JSON object. An empty string means that nobody
// has access this way, and yields nil. It does not contact the provider.
func ParseCompanyAccess(raw string) (*CompanyAccess, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	settings := struct {
		Issuer      string `json:"issuer"`
		Tenant      string `json:"tenant"`
		GroupsClaim string `json:"groups_claim"`
		Clients     []struct {
			ID          string   `json:"client_id"`
			Secrets     []string `json:"secrets_sha256"`
			RequireDPoP bool     `json:"require_dpop"`
		} `json:"clients"`
		People []companyRule `json:"people"`
	}{GroupsClaim: "groups"}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&settings); err != nil {
		return nil, fmt.Errorf("oauth: company access must be a JSON object with issuer, clients and people: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("oauth: company access must be a single JSON object")
	}
	parsed, err := url.Parse(settings.Issuer)
	if err != nil || parsed.Scheme != "https" && parsed.Scheme != "http" || parsed.Host == "" || strings.ContainsAny(settings.Issuer, "?#") {
		return nil, errors.New("oauth: company access: issuer must be the address of the identity provider, without ? and #")
	}
	if settings.GroupsClaim == "" {
		return nil, errors.New("oauth: company access: groups_claim must not be empty")
	}
	if len(settings.Clients) == 0 || len(settings.People) == 0 {
		return nil, errors.New("oauth: company access: clients and people must each have an entry")
	}

	access := &CompanyAccess{
		issuer: settings.Issuer, tenant: settings.Tenant, groupsClaim: settings.GroupsClaim,
		secrets: map[string][][]byte{}, dpop: map[string]bool{}, people: settings.People,
		keys: issuerKeys(&http.Client{Timeout: companyHTTPTimeout}, settings.Issuer, time.Now),
	}
	for i, client := range settings.Clients {
		if client.ID == "" {
			return nil, fmt.Errorf("oauth: company access: client %d has no client_id", i)
		}
		if _, twice := access.secrets[client.ID]; twice {
			return nil, fmt.Errorf("oauth: company access: client %q is listed twice", client.ID)
		}
		if len(client.Secrets) == 0 && !signsRequests(client.ID) {
			return nil, fmt.Errorf("oauth: company access: client %q needs secrets_sha256, unless its client_id is the https address of its document", client.ID)
		}
		access.secrets[client.ID] = nil
		access.dpop[client.ID] = client.RequireDPoP
		for _, secret := range client.Secrets {
			hash, err := hex.DecodeString(secret)
			if err != nil || len(hash) != sha256.Size {
				return nil, fmt.Errorf("oauth: company access: client %q: secrets_sha256 must have the output of mcp-gateway -new-client-secret, not the secret", client.ID)
			}
			access.secrets[client.ID] = append(access.secrets[client.ID], hash)
		}
	}
	for i := range access.people {
		rule := &access.people[i]
		ways := 0
		for _, set := range []bool{rule.Group != "", rule.Email != "", rule.Everyone} {
			if set {
				ways++
			}
		}
		if ways != 1 {
			return nil, fmt.Errorf("oauth: company access: person %d: set exactly one of group, email and everyone", i)
		}
		if rule.Email != "" && !strings.Contains(rule.Email, "@") {
			return nil, fmt.Errorf("oauth: company access: person %d: %q is not an email address", i, rule.Email)
		}
		rule.Email = lowerASCII(rule.Email)
		if rule.Agent == "" {
			return nil, fmt.Errorf("oauth: company access: person %d: agent is required", i)
		}
		if _, known := access.secrets[rule.Client]; rule.Client != "" && !known {
			return nil, fmt.Errorf("oauth: company access: person %d: client %q is not in clients", i, rule.Client)
		}
	}
	return access, nil
}

// Issuer returns the address of the identity provider.
func (a *CompanyAccess) Issuer() string { return a.issuer }

// Agents returns every agent that somebody can act as.
func (a *CompanyAccess) Agents() []string {
	if a == nil {
		return nil
	}
	var agents []string
	for _, rule := range a.people {
		agents = append(agents, rule.Agent)
	}
	slices.Sort(agents)
	return slices.Compact(agents)
}

// SigningClients returns the clients that describe themselves in a document.
func (a *CompanyAccess) SigningClients() []string {
	if a == nil {
		return nil
	}
	var clients []string
	for clientID, hashes := range a.secrets {
		if len(hashes) == 0 {
			clients = append(clients, clientID)
		}
	}
	slices.Sort(clients)
	return clients
}

func (a *CompanyAccess) secretsOf(clientID string) [][]byte {
	if a == nil {
		return nil
	}
	return a.secrets[clientID]
}

func (a *CompanyAccess) knowsClient(clientID string) bool {
	if a == nil {
		return false
	}
	_, ok := a.secrets[clientID]
	return ok
}

func (a *CompanyAccess) requiresDPoP(clientID string) bool {
	if a == nil {
		return false
	}
	return a.dpop[clientID]
}

// Check loads the keys of the provider once, so that the log shows a mistake before
// somebody tries to connect.
func (a *CompanyAccess) Check(ctx context.Context) error {
	_, err := a.keys.load(ctx, false)
	return err
}

// agentFor returns the agent of the first rule that fits. It skips agents that this MCP
// server does not know, because a person can be a different one at each.
func (a *CompanyAccess) agentFor(who Identity, clientID string, agents AgentCatalog) (string, bool) {
	email := lowerASCII(who.Email)
	for _, rule := range a.people {
		matches := rule.Everyone ||
			rule.Group != "" && slices.Contains(who.Groups, rule.Group) ||
			rule.Email != "" && rule.Email == email
		if !matches || rule.Client != "" && rule.Client != clientID {
			continue
		}
		if _, _, known := agents.AgentForToken(rule.Agent); known {
			return rule.Agent, true
		}
	}
	return "", false
}

// companyStatement is what the provider says about a person. Everything in it is checked,
// except whether it was used before.
type companyStatement struct {
	claims jwt.Claims
	who    Identity
	// personHash is the same in every statement about this person.
	personHash []byte
	// resources are the MCP servers that the person may reach, or empty if the statement
	// does not say it.
	resources []string
	// scopes are only a limit if limited is true.
	scopes  []string
	limited bool
}

// open checks a statement that a client got for this gateway. The errors tell why the
// gateway refuses it.
func (a *CompanyAccess) open(ctx context.Context, raw, clientID, audience string, now time.Time) (companyStatement, error) {
	signed, err := parseStatement(raw)
	if err != nil {
		return companyStatement{}, err
	}
	// The messages show at most a part of what the statement says, because anybody can
	// write a long one.
	if signed.alleged.Issuer != a.issuer {
		return companyStatement{}, fmt.Errorf("it is from %.200q, not from the identity provider in the settings", signed.alleged.Issuer)
	}
	// Otherwise an ID token of the same provider would do.
	if !strings.EqualFold(signed.typ, companyStatementType) {
		return companyStatement{}, fmt.Errorf("its type is %.200q, not %s", signed.typ, companyStatementType)
	}
	payload, err := a.keys.verify(ctx, signed)
	if err != nil {
		return companyStatement{}, err
	}
	statement := companyStatement{}
	var details struct {
		ClientID     string          `json:"client_id"`
		Tenant       string          `json:"tenant"`
		Resource     jwt.Audience    `json:"resource"` // also a text or a list
		Scope        *string         `json:"scope"`
		Confirmation json.RawMessage `json:"cnf"`
	}
	var claims map[string]any
	if err := errors.Join(json.Unmarshal(payload, &statement.claims), json.Unmarshal(payload, &details), json.Unmarshal(payload, &claims)); err != nil {
		return companyStatement{}, errors.New("its content is malformed")
	}
	issued := statement.claims
	switch {
	case details.Tenant != a.tenant:
		// Without this, every customer of a shared provider could sign in.
		return companyStatement{}, fmt.Errorf("it is for the tenant %.200q, not for the one in the settings", details.Tenant)
	case len(issued.Audience) != 1 || issued.Audience[0] != audience:
		return companyStatement{}, fmt.Errorf("its audience is %.200q, not only %q", strings.Join(issued.Audience, " "), audience)
	case details.ClientID != clientID:
		return companyStatement{}, fmt.Errorf("it is for the client %.200q", details.ClientID)
	case issued.Subject == "":
		return companyStatement{}, errors.New("it does not say who the person is")
	case len(details.Confirmation) > 0:
		return companyStatement{}, errors.New("only the holder of a key may use it, and the gateway cannot check that")
	}
	if err := checkLifetime(issued, now); err != nil {
		return companyStatement{}, err
	}

	person := sha256.Sum256([]byte(a.issuer + "\x00" + a.tenant + "\x00" + issued.Subject))
	statement.personHash = person[:]
	statement.who = a.identity(issued, claims)
	statement.resources = details.Resource
	if details.Scope != nil {
		statement.scopes, statement.limited = strings.Fields(*details.Scope), true
	}
	return statement, nil
}

// identity reads who the person is. Most providers leave out whether they checked the
// address, so it only does not count if they say that they did not.
func (a *CompanyAccess) identity(issued jwt.Claims, claims map[string]any) Identity {
	who := Identity{Issuer: issued.Issuer, Subject: issued.Subject, Groups: claimList(claims[a.groupsClaim])}
	if verified, said := claims["email_verified"]; !said || verified == true || verified == "true" {
		who.Email, _ = claims["email"].(string)
	}
	who.Name = who.Email
	for _, claim := range []string{"preferred_username", "name"} {
		if who.Name == "" {
			who.Name, _ = claims[claim].(string)
		}
	}
	if who.Name == "" {
		who.Name = who.Subject
	}
	return who
}

// companyToken exchanges a statement of the identity provider for an access token. There is
// no refresh token: the client gets a new statement each time, so that the provider decides
// every few minutes whether the person still has access.
func (s *Service) companyToken(ctx context.Context, req TokenRequest, proven bool) (TokenResponse, error) {
	if s.access == nil {
		return TokenResponse{}, oauthError("unsupported_grant_type", "company access is not set up at this gateway")
	}
	// Without it, whoever finds a statement could use it.
	if !proven {
		return TokenResponse{}, oauthError("invalid_client", "this grant needs a client that proves who it is, with a client secret or a client assertion")
	}
	if _, listed := s.access.secrets[req.Client.ID]; !listed {
		return TokenResponse{}, oauthError("unauthorized_client", "this client is not set up for company access")
	}
	if req.Assertion == "" {
		return TokenResponse{}, oauthError("invalid_request", "assertion is required")
	}
	now := s.now().UTC()
	statement, err := s.access.open(ctx, req.Assertion, req.Client.ID, s.cfg.Issuer, now)
	if errors.Is(err, errKeysUnavailable) {
		s.logger.WarnContext(ctx, "keys of the identity provider cannot be loaded", "issuer", s.access.issuer, "error", err)
		return TokenResponse{}, oauthError(codeUnavailable, "the gateway cannot load the keys of the identity provider right now, try again in a moment")
	}
	who := statement.who
	refuse := func(code, why string) error {
		record := map[string]any{"client_id": req.Client.ID, "reason": why, "approver": "(unknown)"}
		if who.Subject != "" {
			addIdentity(record, who)
		}
		s.recordAudit(ctx, "oauth.company_access.refused", noAgent, record)
		return oauthError(code, why)
	}
	if err != nil {
		return TokenResponse{}, refuse("invalid_grant", "the gateway cannot accept this statement: "+err.Error())
	}
	address, code, why := s.companyResource(statement.resources, req.Resource)
	if why != "" {
		return TokenResponse{}, refuse(code, why)
	}
	agentID, ok := s.access.agentFor(who, req.Client.ID, s.resources[address].Agents)
	if !ok {
		return TokenResponse{}, refuse("access_denied", "the identity provider confirmed who this is, but the gateway has no agent for them at "+address)
	}
	subject, agentScopes, ok := s.agentAt(address, agentID)
	if !ok || subject != "agent:"+agentID {
		return TokenResponse{}, refuse("access_denied", "the policy of this MCP server does not have the agent of this person")
	}
	if statement.limited {
		agentScopes = slices.DeleteFunc(slices.Clone(agentScopes), func(scope string) bool { return !slices.Contains(statement.scopes, scope) })
	}
	scopes, err := selectGrantedScopes(req.Scope, agentScopes, agentScopes)
	if err != nil {
		return TokenResponse{}, refuse("invalid_scope", "the agent, the statement and the request have no permission in common, or the request asks for more")
	}
	binding, err := s.resolveTokenBinding(ctx, req.Client.ID, address, req.dpop, req.Client.Certificate, "", TokenBinding{})
	if err != nil {
		return TokenResponse{}, err
	}
	if err := s.checkAgentRegistry(ctx, agentID, req.Client.ID, req.Client.Certificate, binding, scopes, now); err != nil {
		var registryErr *OAuthError
		if errors.As(err, &registryErr) {
			return TokenResponse{}, refuse(registryErr.Code, registryErr.Description)
		}
		return TokenResponse{}, err
	}

	first, err := s.useOnce(ctx, statement.claims, now)
	if err != nil {
		return TokenResponse{}, err
	}
	if !first {
		return TokenResponse{}, refuse("invalid_grant", "the gateway cannot accept this statement: it was used before")
	}
	sessionID, err := s.saveCompanySession(ctx, store.RefreshToken{
		ClientID: req.Client.ID, AgentID: agentID, Subject: subject, Audience: address, Scopes: scopes,
		CreatedAt: now, ExpiresAt: now.Add(s.cfg.AccessTokenTTL),
		ApprovedBy: who.Name, ApprovedAt: now, PersonHash: statement.personHash,
		DPoPJKT: binding.DPoPJKT, CertThumbprint: binding.CertThumbprint,
	})
	if err != nil {
		return TokenResponse{}, err
	}
	record := map[string]any{"client_id": req.Client.ID, "session_id": sessionID, "resource": address, "scopes": scopes, "statement_id": statement.claims.ID}
	addIdentity(record, who)
	if err := s.auditor.Record(ctx, "oauth.company_access.granted", agentID, record); err != nil {
		return TokenResponse{}, operationError("audit company access", err)
	}
	accessToken, err := s.signAccessToken(now, req.Client.ID, agentID, subject, address, sessionID, scopes, binding)
	if err != nil {
		return TokenResponse{}, operationError("sign access token", err)
	}
	return TokenResponse{
		AccessToken: accessToken,
		TokenType:   binding.tokenType(),
		ExpiresIn:   int64(s.cfg.AccessTokenTTL / time.Second),
		Scope:       strings.Join(scopes, " "),
	}, nil
}

// companyResource decides for which MCP server a token is. If it is unclear, it returns an
// error code and the reason.
func (s *Service) companyResource(stated []string, requested string) (address, code, why string) {
	for _, resource := range stated {
		if _, ok := s.resources[resource]; !ok {
			return "", "invalid_grant", fmt.Sprintf("the statement is for %.200q, and the gateway has no MCP server with this address", resource)
		}
	}
	if len(stated) == 0 {
		// Only with one server is it clear what the provider allowed.
		if len(s.resources) > 1 {
			return "", "invalid_grant", "the statement does not say for which MCP server it is"
		}
		for address := range s.resources {
			stated = []string{address}
		}
	}
	switch {
	case requested != "" && !slices.Contains(stated, requested):
		return "", "invalid_target", "resource is not the MCP server in the statement"
	case requested != "":
		return requested, "", ""
	case len(stated) > 1:
		return "", "invalid_target", "the statement is for several MCP servers, so the request must say for which one with resource"
	}
	return stated[0], "", ""
}

// saveCompanySession makes the access token appear among the sessions, and end with them.
func (s *Service) saveCompanySession(ctx context.Context, session store.RefreshToken) (string, error) {
	familyID, err := store.NewID()
	if err != nil {
		return "", operationError("generate session ID", err)
	}
	// Nobody learns this token, so it cannot refresh anything.
	unused, err := s.newOpaqueToken()
	if err != nil {
		return "", operationError("generate session", err)
	}
	session.FamilyID, session.TokenHash = familyID, hashOpaqueToken(unused)
	sessionID, err := s.store.SaveCompanySession(ctx, session)
	if err != nil {
		return "", operationError("store session", err)
	}
	return sessionID, nil
}

func addIdentity(record map[string]any, who Identity) {
	for name, value := range auditIdentity(who) {
		record[name] = value
	}
}
