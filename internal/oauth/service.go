package oauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/attestation"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
)

// AgentCatalog resolves a client-bound agent ID to its subject and allowed
// scopes.
type AgentCatalog interface {
	AgentForToken(agentID string) (subject string, allowedScopes []string, ok bool)
}

// Auditor receives security audit events. Implementations must encrypt traces
// before persistence.
type Auditor interface {
	Record(ctx context.Context, eventType, agentID string, trace any) error
}

// ServiceConfig controls issuer and token lifetimes.
type ServiceConfig struct {
	Issuer          string
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
	AuthCodeTTL     time.Duration
	// RequireDPoP makes every token issued by this service DPoP-bound.
	RequireDPoP bool
	// RequireMTLS makes every token issued by this service certificate-bound.
	RequireMTLS bool
	// RequireDPoPNonce makes DPoP proofs include a server-issued nonce.
	RequireDPoPNonce bool
	// AgentRegistryRequired rejects agents that are not active and attested in
	// the agent registry.
	AgentRegistryRequired bool
	// AgentAttestation lists required evidence kinds; nil means client_id.
	AgentAttestation []string
}

// DPoPNonceError tells a client to retry with the server nonce in the
// DPoP-Nonce response header (RFC 9449 use_dpop_nonce).
type DPoPNonceError struct {
	Nonce string
}

func (e *DPoPNonceError) Error() string {
	return "oauth: use_dpop_nonce"
}

// Resource is an MCP server at the gateway. A token is valid for only one.
type Resource struct {
	// Address is what clients ask for, and the audience of the tokens.
	Address string
	// Agents are the ones that may use this server.
	Agents AgentCatalog
	// TrialMode puts a warning on the approval page, because the agent can do
	// more than the permissions there say.
	TrialMode bool
	// RequireDPoP requires DPoP-bound tokens for this MCP server.
	RequireDPoP bool
	// RequireMTLS requires certificate-bound tokens for this MCP server.
	RequireMTLS bool
}

// ServiceDependencies are the collaborators required by Service.
type ServiceDependencies struct {
	Store     store.OAuthStore
	Resources []Resource
	JWT       *JWTManager
	Approvers *Approvers
	// Company replaces the password sign-in if it is set.
	Company *CompanySignIn
	// Clients come before the clients in the store.
	Clients *ListedClients
	// Access is nil if every person needs an approval. Its signing clients must be
	// among Clients.
	Access *CompanyAccess
	// MTLS configures tls_client_auth clients. Nil disables mTLS client auth.
	MTLS      *MTLSClientAuth
	Auditor   Auditor
	Logger    *slog.Logger
	Telemetry *observability.Telemetry
}

// OAuthError is an OAuth protocol error safe to expose in Problem Details.
type OAuthError struct {
	Code        string
	Description string
}

func (e *OAuthError) Error() string {
	return e.Code + ": " + e.Description
}

// codeUnavailable is the only OAuth error that is not the fault of the client.
const codeUnavailable = "temporarily_unavailable"

func oauthError(code, description string) error {
	return &OAuthError{Code: code, Description: description}
}

// Service implements OAuth 2.1 authorization, token rotation, and revocation.
type Service struct {
	cfg       ServiceConfig
	store     store.OAuthStore
	resources map[string]Resource // by address
	jwt       *JWTManager
	approvers *Approvers
	company   *CompanySignIn
	clients   *ListedClients
	access    *CompanyAccess
	mtls      *MTLSClientAuth
	auditor   Auditor
	logger    *slog.Logger
	telemetry *observability.Telemetry
	now       func() time.Time
	random    io.Reader
}

// NewService validates dependencies and creates an OAuth service.
func NewService(cfg ServiceConfig, deps ServiceDependencies) (*Service, error) {
	if strings.TrimSpace(cfg.Issuer) == "" {
		return nil, errors.New("oauth: issuer is required")
	}
	if cfg.AccessTokenTTL < time.Second {
		return nil, errors.New("oauth: access token TTL must be at least one second")
	}
	if cfg.RefreshTokenTTL < time.Second {
		return nil, errors.New("oauth: refresh token TTL must be at least one second")
	}
	if cfg.AuthCodeTTL < time.Second {
		return nil, errors.New("oauth: authorization code TTL must be at least one second")
	}
	if deps.Store == nil {
		return nil, errors.New("oauth: store is required")
	}
	resources := make(map[string]Resource, len(deps.Resources))
	for _, resource := range deps.Resources {
		if _, twice := resources[resource.Address]; twice || strings.TrimSpace(resource.Address) == "" {
			return nil, errors.New("oauth: each resource needs its own address")
		}
		if resource.Agents == nil {
			return nil, errors.New("oauth: agent catalog is required")
		}
		resources[resource.Address] = resource
	}
	if len(resources) == 0 {
		return nil, errors.New("oauth: a resource is required")
	}
	if deps.JWT == nil {
		return nil, errors.New("oauth: JWT manager is required")
	}
	if deps.Approvers == nil {
		return nil, errors.New("oauth: approvers are required")
	}
	if deps.Auditor == nil {
		return nil, errors.New("oauth: auditor is required")
	}
	if cfg.AgentRegistryRequired && cfg.AgentAttestation == nil {
		cfg.AgentAttestation = []string{attestation.EvidenceClientID}
	}
	logger := deps.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		cfg:       cfg,
		store:     deps.Store,
		resources: resources,
		jwt:       deps.JWT,
		approvers: deps.Approvers,
		company:   deps.Company,
		clients:   deps.Clients,
		access:    deps.Access,
		mtls:      deps.MTLS,
		auditor:   deps.Auditor,
		logger:    logger,
		telemetry: deps.Telemetry,
		now:       time.Now,
		random:    rand.Reader,
	}, nil
}

// AuthorizeRequest holds the inputs of the authorization endpoint. Username and
// Password identify the person approving the request.
type AuthorizeRequest struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	Resource            string
	// DPoPJKT optionally binds the authorization code to a DPoP key before the
	// token request (RFC 9449 §10).
	DPoPJKT  string
	Username string
	Password string
}

// AuthorizeResult is returned after a successful authorization request.
type AuthorizeResult struct {
	Code        string
	RedirectURL string
}

// ConsentPrompt describes what an approver is asked to allow.
type ConsentPrompt struct {
	ClientName string
	AgentID    string
	Scopes     []string
	TrialMode  bool
	// Loopback means that the client runs on the approver's computer, where any
	// program can claim to be this client.
	Loopback bool
}

// validatedAuthorization is a request that passed every check except the
// approver's sign-in.
type validatedAuthorization struct {
	client      store.Client
	resource    Resource
	scopes      []string
	redirectURL *url.URL
}

func (s *Service) consentPrompt(valid validatedAuthorization) ConsentPrompt {
	return ConsentPrompt{
		ClientName: valid.client.Name, AgentID: valid.client.AgentID, Scopes: valid.scopes, TrialMode: valid.resource.TrialMode,
		Loopback: isLoopbackURI(valid.redirectURL.String()),
	}
}

// PrepareConsent validates an authorization request and returns what to show
// the approver. It never issues a code.
func (s *Service) PrepareConsent(ctx context.Context, req AuthorizeRequest) (_ ConsentPrompt, err error) {
	ctx, span := s.telemetry.Start(ctx, "oauth.authorize", trace.SpanKindServer)
	defer span.End()
	defer func() { s.observeAuthorizeError(span, err) }()

	valid, err := s.validateAuthorization(ctx, req)
	if err != nil {
		return ConsentPrompt{}, err
	}
	return s.consentPrompt(valid), nil
}

// Authorize validates the request and the approver's password, then issues an
// authorization code.
func (s *Service) Authorize(ctx context.Context, req AuthorizeRequest) (AuthorizeResult, error) {
	return s.authorize(ctx, req, func(ctx context.Context, client store.Client) (map[string]any, error) {
		if err := s.verifyPassword(ctx, req, client); err != nil {
			return nil, err
		}
		return map[string]any{"approver": req.Username}, nil
	})
}

// AuthorizeAs issues an authorization code on behalf of a person who signed in
// at the company login and approved the request.
func (s *Service) AuthorizeAs(ctx context.Context, req AuthorizeRequest, who Identity) (AuthorizeResult, error) {
	return s.authorize(ctx, req, func(ctx context.Context, client store.Client) (map[string]any, error) {
		return auditIdentity(who), s.checkCompanyApprover(ctx, client, who)
	})
}

// prepareCompanyApproval returns what to show a signed-in person, and that
// person with only the groups that matter here.
func (s *Service) prepareCompanyApproval(ctx context.Context, req AuthorizeRequest, who Identity) (_ ConsentPrompt, _ Identity, err error) {
	ctx, span := s.telemetry.Start(ctx, "oauth.authorize", trace.SpanKindServer)
	defer span.End()
	defer func() { s.observeAuthorizeError(span, err) }()

	valid, err := s.validateAuthorization(ctx, req)
	if err != nil {
		return ConsentPrompt{}, Identity{}, err
	}
	who.Groups = s.approvers.knownGroups(who.Groups)
	if err := s.checkCompanyApprover(ctx, valid.client, who); err != nil {
		return ConsentPrompt{}, Identity{}, err
	}
	return s.consentPrompt(valid), who, nil
}

func (s *Service) checkCompanyApprover(ctx context.Context, client store.Client, who Identity) error {
	if s.approvers.mayApprove(who, client.AgentID) {
		return nil
	}
	trace := auditIdentity(who)
	trace["client_id"] = client.ID
	trace["reason"] = "the account may not approve this agent"
	s.recordAudit(ctx, "oauth.authorize.sign_in_failed", client.AgentID, trace)
	return errSignInFailed
}

// companySignInFailed records a sign-in that the provider or the gateway
// refused, so that nobody is known yet.
func (s *Service) companySignInFailed(ctx context.Context, req AuthorizeRequest, cause error) {
	s.telemetry.OAuthEvent("rejected")
	s.telemetry.OAuthRejected("access_denied")
	agentID, err := s.clientAgent(ctx, req.ClientID)
	if err != nil {
		return
	}
	s.recordAudit(ctx, "oauth.authorize.sign_in_failed", agentID, map[string]any{
		"client_id": req.ClientID,
		"approver":  "(unknown)",
		"reason":    cause.Error(),
	})
}

func auditIdentity(who Identity) map[string]any {
	return map[string]any{"approver": who.Name, "approver_subject": who.Subject, "approver_issuer": who.Issuer}
}

// authorize stores a hashed single-use authorization code if signIn accepts the
// approver. The approval must reach the audit log before a code is issued.
func (s *Service) authorize(ctx context.Context, req AuthorizeRequest, signIn func(context.Context, store.Client) (map[string]any, error)) (_ AuthorizeResult, err error) {
	ctx, span := s.telemetry.Start(ctx, "oauth.authorize", trace.SpanKindServer)
	defer span.End()
	defer func() {
		s.observeAuthorizeError(span, err)
		if err == nil {
			s.telemetry.OAuthEvent("authorize")
		}
	}()

	valid, err := s.validateAuthorization(ctx, req)
	if err != nil {
		return AuthorizeResult{}, err
	}
	client := valid.client
	now := s.now().UTC()

	approval, err := signIn(ctx, client)
	if err != nil {
		return AuthorizeResult{}, err
	}
	approver, _ := approval["approver"].(string)
	approval["client_id"] = client.ID
	approval["resource"] = req.Resource
	approval["scopes"] = valid.scopes

	rawCode, err := s.newOpaqueToken()
	if err != nil {
		return AuthorizeResult{}, operationError("generate authorization code", err)
	}
	if err := s.auditor.Record(ctx, "oauth.authorize.approved", client.AgentID, approval); err != nil {
		return AuthorizeResult{}, operationError("audit approval", err)
	}
	code := store.AuthCode{
		CodeHash:            hashOpaqueToken(rawCode),
		ClientID:            client.ID,
		AgentID:             client.AgentID,
		RedirectURI:         req.RedirectURI,
		Audience:            req.Resource,
		Scopes:              valid.scopes,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: pkceMethodS256,
		DPoPJKT:             req.DPoPJKT,
		ApprovedBy:          approver,
		CreatedAt:           now,
		ExpiresAt:           now.Add(s.cfg.AuthCodeTTL),
	}
	if err := s.store.CreateAuthCode(ctx, code); err != nil {
		return AuthorizeResult{}, operationError("store authorization code", err)
	}
	return AuthorizeResult{
		Code:        rawCode,
		RedirectURL: s.redirectWith(valid.redirectURL, req.State, "code", rawCode),
	}, nil
}

func (s *Service) verifyPassword(ctx context.Context, req AuthorizeRequest, client store.Client) error {
	err := s.approvers.verify(ctx, s.now().UTC(), req.Username, req.Password, client.AgentID)
	if err == nil {
		return nil
	}
	var denied *OAuthError
	if !errors.As(err, &denied) {
		return operationError("verify approver", err)
	}
	// People sometimes type a password into the username field, so an unknown
	// name is not recorded.
	username := "(unknown)"
	if s.approvers.known(req.Username) {
		username = req.Username
	}
	s.recordAudit(ctx, "oauth.authorize.sign_in_failed", client.AgentID, map[string]any{
		"client_id": client.ID,
		"approver":  username,
		"reason":    denied.Description,
	})
	return err
}

// DenyAuthorization returns the redirect that tells the client its request was
// denied. It needs no sign-in because it grants nothing.
func (s *Service) DenyAuthorization(ctx context.Context, req AuthorizeRequest) (redirectURL string, err error) {
	ctx, span := s.telemetry.Start(ctx, "oauth.authorize", trace.SpanKindServer)
	defer span.End()
	defer func() { s.observeAuthorizeError(span, err) }()

	valid, err := s.validateAuthorization(ctx, req)
	if err != nil {
		return "", err
	}
	s.telemetry.OAuthEvent("rejected")
	s.telemetry.OAuthRejected("access_denied")
	return s.redirectWith(valid.redirectURL, req.State, "error", "access_denied"), nil
}

func (s *Service) observeAuthorizeError(span trace.Span, err error) {
	if err == nil {
		return
	}
	code := oauthErrorCode(err)
	span.SetAttributes(attribute.String("oauth.error_code", code))
	span.SetStatus(codes.Error, code)
	s.telemetry.OAuthEvent("rejected")
	s.telemetry.OAuthRejected(code)
}

// redirectWith adds the result to the redirect URI. The issuer lets the client
// check which server answered (RFC 9207).
func (s *Service) redirectWith(target *url.URL, state, key, value string) string {
	query := target.Query()
	query.Set(key, value)
	query.Set("iss", s.cfg.Issuer)
	if state != "" {
		query.Set("state", state)
	}
	out := *target
	out.RawQuery = query.Encode()
	return out.String()
}

// validateAuthorization checks the client, redirect URI, audience, scopes and
// PKCE S256 challenge.
func (s *Service) validateAuthorization(ctx context.Context, req AuthorizeRequest) (validatedAuthorization, error) {
	if req.ResponseType != "code" {
		return validatedAuthorization{}, oauthError("unsupported_response_type", "response_type must be code")
	}
	if strings.TrimSpace(req.ClientID) == "" || strings.TrimSpace(req.RedirectURI) == "" {
		return validatedAuthorization{}, oauthError("invalid_request", "client_id and redirect_uri are required")
	}
	if req.CodeChallengeMethod != pkceMethodS256 || !ValidCodeChallenge(req.CodeChallenge) {
		return validatedAuthorization{}, oauthError("invalid_request", "PKCE S256 code_challenge is required")
	}
	if req.DPoPJKT != "" && !validThumbprint(req.DPoPJKT) {
		return validatedAuthorization{}, oauthError("invalid_request", "dpop_jkt must be a base64url SHA-256 JWK thumbprint")
	}
	if strings.TrimSpace(req.Resource) == "" {
		return validatedAuthorization{}, oauthError("invalid_target", "resource is required")
	}
	resource, ok := s.resources[req.Resource]
	if !ok {
		return validatedAuthorization{}, oauthError("invalid_target", "the gateway has no MCP server with this address")
	}

	client, err := s.loadClient(ctx, req.ClientID, req.Resource)
	if err != nil {
		return validatedAuthorization{}, err
	}
	if !client.Enabled {
		return validatedAuthorization{}, oauthError("invalid_client", "client is disabled")
	}
	if !redirectURIAllowed(client.RedirectURIs, req.RedirectURI) {
		return validatedAuthorization{}, oauthError("invalid_request", "redirect_uri is not registered for client")
	}
	if !slices.Contains(client.AllowedAudiences, req.Resource) {
		return validatedAuthorization{}, oauthError("invalid_target", "resource is not allowed for client")
	}

	subject, agentScopes, ok := s.agentAt(req.Resource, client.AgentID)
	if !ok || subject != "agent:"+client.AgentID {
		return validatedAuthorization{}, oauthError("unauthorized_client", "the policy of this MCP server does not have the agent of this client")
	}
	grantedScopes, err := selectGrantedScopes(req.Scope, client.AllowedScopes, agentScopes)
	if err != nil {
		return validatedAuthorization{}, err
	}
	if s.cfg.AgentRegistryRequired {
		grantedScopes, err = s.preflightAgentRegistry(ctx, client.AgentID, client.ID, grantedScopes, s.now().UTC())
		if err != nil {
			return validatedAuthorization{}, err
		}
	}

	redirectURL, err := url.Parse(req.RedirectURI)
	if err != nil || !redirectURL.IsAbs() || redirectURL.Fragment != "" {
		return validatedAuthorization{}, oauthError("invalid_request", "redirect_uri must be an absolute URI without a fragment")
	}
	return validatedAuthorization{client: client, resource: resource, scopes: grantedScopes, redirectURL: redirectURL}, nil
}

// agentAt finds an agent in the policy of an MCP server.
func (s *Service) agentAt(address, agentID string) (subject string, scopes []string, ok bool) {
	resource, ok := s.resources[address]
	if !ok {
		return "", nil, false
	}
	return resource.Agents.AgentForToken(agentID)
}

// loadClient returns a client for a new approval. A listed client describes
// itself. Its agent comes from the list, and its scopes from the policy.
func (s *Service) loadClient(ctx context.Context, clientID, address string) (store.Client, error) {
	listed, ok := s.clients.find(clientID)
	if ok && listed.agent == "" {
		return store.Client{}, oauthError("invalid_client", "nobody can approve this client, it only has company access")
	}
	if !ok {
		client, err := s.store.GetClient(ctx, clientID)
		if errors.Is(err, store.ErrNotFound) {
			return store.Client{}, oauthError("invalid_client", "client is not registered")
		}
		if err != nil {
			return store.Client{}, operationError("load client", err)
		}
		return client, nil
	}
	description, err := s.clients.describe(ctx, listed)
	switch {
	case errors.Is(err, errClientUnreachable):
		// The cause may name internal addresses, so it is only in the log.
		return store.Client{}, oauthError(codeUnavailable, "the gateway cannot load the document of this client right now, try again in a moment")
	case err != nil:
		return store.Client{}, oauthError("invalid_client", "the gateway cannot use this client: "+err.Error())
	}
	_, scopes, _ := s.agentAt(address, listed.agent)
	return store.Client{
		ID:               clientID,
		Name:             description.name,
		AgentID:          listed.agent,
		RedirectURIs:     description.redirectURIs,
		AllowedAudiences: []string{address},
		AllowedScopes:    scopes,
		Enabled:          true,
		RequireDPoP:      listed.requireDPoP,
	}, nil
}

// clientAgent returns the agent of a client that may be used. It does not load
// the document of a listed client.
func (s *Service) clientAgent(ctx context.Context, clientID string) (string, error) {
	if listed, ok := s.clients.find(clientID); ok {
		return listed.agent, nil
	}
	client, err := s.store.GetClient(ctx, clientID)
	if err == nil && !client.Enabled {
		return "", store.ErrNotFound
	}
	return client.AgentID, err
}

// checkClient refuses a grant if its client was disabled, removed or given to
// another agent after the approval.
func (s *Service) checkClient(ctx context.Context, clientID, agentID string) error {
	current, err := s.clientAgent(ctx, clientID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return operationError("load client", err)
	}
	if err != nil || current != agentID {
		return oauthError("invalid_grant", "client is disabled or belongs to another agent")
	}
	return nil
}

// TokenRequest holds the inputs of all grants.
type TokenRequest struct {
	GrantType    string
	Code         string
	RedirectURI  string
	Client       ClientCredentials
	Assertion    string
	CodeVerifier string
	Resource     string
	RefreshToken string
	Scope        string
	// DPoPProof is the raw DPoP proof header of the token request.
	DPoPProof string

	// dpop is the verified proof of this request.
	dpop *DPoPProof
}

// TokenResponse is the OAuth 2.1 token response.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope"`
}

// Token authenticates the client and dispatches the grants.
func (s *Service) Token(ctx context.Context, req TokenRequest) (_ TokenResponse, err error) {
	ctx, span := s.telemetry.Start(ctx, "oauth.token", trace.SpanKindServer)
	defer span.End()
	defer func() {
		if err != nil {
			code := oauthErrorCode(err)
			span.SetAttributes(attribute.String("oauth.error_code", code))
			span.SetStatus(codes.Error, code)
			s.telemetry.OAuthEvent("rejected")
			s.telemetry.OAuthRejected(code)
			return
		}
		switch req.GrantType {
		case "authorization_code", grantTypeCompanyAccess:
			s.telemetry.OAuthEvent("token_issued")
		case "refresh_token":
			s.telemetry.OAuthEvent("refresh_rotated")
		}
	}()

	if req.DPoPProof != "" {
		now := s.now().UTC()
		proof, verifyErr := VerifyDPoPProof(req.DPoPProof, http.MethodPost, s.tokenEndpoint(), now)
		if verifyErr != nil {
			return TokenResponse{}, dpopOAuthError()
		}
		if s.cfg.RequireDPoPNonce && (proof.Nonce == "" || !s.jwt.ValidDPoPNonce(proof.Nonce, now)) {
			return TokenResponse{}, &DPoPNonceError{Nonce: s.jwt.DPoPNonce(now)}
		}
		first, storeErr := s.store.UseOnce(ctx, DPoPReplayHash(proof.JKT, proof.JTI), now.Add(2*dpopMaxAge), now)
		if storeErr != nil {
			return TokenResponse{}, operationError("remember DPoP proof", storeErr)
		}
		if !first {
			return TokenResponse{}, oauthError("invalid_dpop_proof", "the DPoP proof was already used")
		}
		req.dpop = &proof
	}
	clientID, proven, err := s.authenticateClient(ctx, req.Client)
	if err != nil {
		return TokenResponse{}, err
	}
	req.Client.ID = clientID
	switch req.GrantType {
	case "authorization_code":
		return s.exchangeAuthorizationCode(ctx, req)
	case "refresh_token":
		return s.refresh(ctx, req)
	case grantTypeCompanyAccess:
		return s.companyToken(ctx, req, proven)
	default:
		return TokenResponse{}, oauthError("unsupported_grant_type", "grant_type must be one of grant_types_supported in the metadata")
	}
}

func (s *Service) exchangeAuthorizationCode(ctx context.Context, req TokenRequest) (TokenResponse, error) {
	if req.Code == "" || req.Client.ID == "" || req.RedirectURI == "" || req.CodeVerifier == "" {
		return TokenResponse{}, oauthError("invalid_request", "code, client_id, redirect_uri, and code_verifier are required")
	}
	if !ValidCodeVerifier(req.CodeVerifier) {
		return TokenResponse{}, oauthError("invalid_grant", "invalid code_verifier")
	}

	codeHash := hashOpaqueToken(req.Code)
	now := s.now().UTC()
	code, err := s.store.GetAuthCode(ctx, codeHash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return TokenResponse{}, oauthError("invalid_grant", "authorization code is invalid")
		}
		return TokenResponse{}, operationError("load authorization code", err)
	}
	if code.ConsumedAt != nil {
		s.revokeFamilyAndAudit(ctx, "oauth.auth_code.replay", code.FamilyID, code.AgentID, now, map[string]any{
			"client_id":  code.ClientID,
			"session_id": code.FamilyID,
			"reason":     "authorization_code_replay",
		})
		return TokenResponse{}, oauthError("invalid_grant", "authorization code has already been used")
	}
	if !code.ExpiresAt.After(now) {
		return TokenResponse{}, oauthError("invalid_grant", "authorization code has expired")
	}
	if code.ClientID != req.Client.ID || code.RedirectURI != req.RedirectURI {
		return TokenResponse{}, oauthError("invalid_grant", "authorization code binding mismatch")
	}
	if req.Resource != "" && req.Resource != code.Audience {
		return TokenResponse{}, oauthError("invalid_target", "resource does not match authorization code")
	}
	if code.CodeChallengeMethod != pkceMethodS256 || !VerifyPKCE(req.CodeVerifier, code.CodeChallenge) {
		return TokenResponse{}, oauthError("invalid_grant", "PKCE verification failed")
	}

	if err := s.checkClient(ctx, code.ClientID, code.AgentID); err != nil {
		return TokenResponse{}, err
	}
	subject, agentScopes, ok := s.agentAt(code.Audience, code.AgentID)
	if !ok || subject != "agent:"+code.AgentID {
		return TokenResponse{}, oauthError("invalid_grant", "bound agent is no longer registered")
	}
	for _, scope := range code.Scopes {
		if !slices.Contains(agentScopes, scope) {
			return TokenResponse{}, oauthError("invalid_grant", "authorization code scope is no longer allowed")
		}
	}
	binding, err := s.resolveTokenBinding(ctx, code.ClientID, code.Audience, req.dpop, req.Client.Certificate, code.DPoPJKT, TokenBinding{})
	if err != nil {
		return TokenResponse{}, err
	}
	if err := s.checkAgentRegistry(ctx, code.AgentID, code.ClientID, req.Client.Certificate, binding, code.Scopes, now); err != nil {
		return TokenResponse{}, err
	}

	familyID, err := store.NewID()
	if err != nil {
		return TokenResponse{}, operationError("generate token family ID", err)
	}
	rawRefresh, err := s.newOpaqueToken()
	if err != nil {
		return TokenResponse{}, operationError("generate refresh token", err)
	}
	consumed, err := s.store.ConsumeAuthCode(ctx, codeHash, store.RefreshToken{
		TokenHash:      hashOpaqueToken(rawRefresh),
		FamilyID:       familyID,
		ClientID:       code.ClientID,
		AgentID:        code.AgentID,
		Subject:        subject,
		Audience:       code.Audience,
		Scopes:         cloneStrings(code.Scopes),
		CreatedAt:      now,
		ExpiresAt:      now.Add(s.cfg.RefreshTokenTTL),
		ApprovedBy:     code.ApprovedBy,
		ApprovedAt:     code.CreatedAt,
		DPoPJKT:        binding.DPoPJKT,
		CertThumbprint: binding.CertThumbprint,
	}, now)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrAuthCodeReplayed):
			s.revokeFamilyAndAudit(ctx, "oauth.auth_code.replay", consumed.FamilyID, consumed.AgentID, now, map[string]any{
				"client_id":  consumed.ClientID,
				"session_id": consumed.FamilyID,
				"reason":     "authorization_code_replay",
			})
			return TokenResponse{}, oauthError("invalid_grant", "authorization code has already been used")
		case errors.Is(err, store.ErrAuthCodeExpired), errors.Is(err, store.ErrNotFound):
			return TokenResponse{}, oauthError("invalid_grant", "authorization code is invalid or expired")
		default:
			return TokenResponse{}, operationError("consume authorization code", err)
		}
	}

	accessToken, err := s.signAccessToken(now, consumed.ClientID, consumed.AgentID, subject, consumed.Audience, consumed.FamilyID, consumed.Scopes, binding)
	if err != nil {
		s.revokeFamilyAndAudit(ctx, "oauth.token.cleanup", consumed.FamilyID, consumed.AgentID, now, map[string]any{
			"client_id":  consumed.ClientID,
			"session_id": consumed.FamilyID,
			"reason":     "access_token_sign_failed",
		})
		return TokenResponse{}, operationError("sign access token", err)
	}

	return TokenResponse{
		AccessToken:  accessToken,
		TokenType:    binding.tokenType(),
		ExpiresIn:    int64(s.cfg.AccessTokenTTL / time.Second),
		RefreshToken: rawRefresh,
		Scope:        strings.Join(consumed.Scopes, " "),
	}, nil
}

func (s *Service) refresh(ctx context.Context, req TokenRequest) (TokenResponse, error) {
	if req.RefreshToken == "" || req.Client.ID == "" {
		return TokenResponse{}, oauthError("invalid_request", "refresh_token and client_id are required")
	}
	now := s.now().UTC()
	oldHash := hashOpaqueToken(req.RefreshToken)
	existing, err := s.store.GetRefreshToken(ctx, oldHash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return TokenResponse{}, oauthError("invalid_grant", "refresh token is invalid")
		}
		return TokenResponse{}, operationError("load refresh token", err)
	}
	if existing.RevokedAt != nil || len(existing.ReplacedByHash) > 0 {
		s.telemetry.OAuthEvent("refresh_reuse_detected")
		s.revokeFamilyAndAudit(ctx, "oauth.refresh_token.reuse", existing.FamilyID, existing.AgentID, now, map[string]any{
			"client_id":  existing.ClientID,
			"session_id": existing.FamilyID,
			"reason":     "refresh_token_reuse",
		})
		return TokenResponse{}, oauthError("invalid_grant", "refresh token is no longer active")
	}
	if !existing.ExpiresAt.After(now) {
		return TokenResponse{}, oauthError("invalid_grant", "refresh token has expired")
	}
	if existing.ClientID != req.Client.ID {
		return TokenResponse{}, oauthError("invalid_grant", "refresh token client binding mismatch")
	}
	if req.Resource != "" && req.Resource != existing.Audience {
		return TokenResponse{}, oauthError("invalid_target", "resource does not match refresh token")
	}

	if err := s.checkClient(ctx, existing.ClientID, existing.AgentID); err != nil {
		return TokenResponse{}, err
	}
	subject, agentScopes, ok := s.agentAt(existing.Audience, existing.AgentID)
	if !ok || subject != existing.Subject || subject != "agent:"+existing.AgentID {
		return TokenResponse{}, oauthError("invalid_grant", "bound agent is no longer registered")
	}
	grantedScopes, err := narrowGrantedScopes(req.Scope, existing.Scopes, agentScopes)
	if err != nil {
		return TokenResponse{}, err
	}
	binding, err := s.resolveTokenBinding(ctx, existing.ClientID, existing.Audience, req.dpop, req.Client.Certificate, "",
		TokenBinding{DPoPJKT: existing.DPoPJKT, CertThumbprint: existing.CertThumbprint})
	if err != nil {
		return TokenResponse{}, err
	}
	if err := s.checkAgentRegistry(ctx, existing.AgentID, existing.ClientID, req.Client.Certificate, binding, grantedScopes, now); err != nil {
		return TokenResponse{}, err
	}

	rawRefresh, err := s.newOpaqueToken()
	if err != nil {
		return TokenResponse{}, operationError("generate refresh token", err)
	}
	newHash := hashOpaqueToken(rawRefresh)
	rotated, err := s.store.RotateRefreshToken(ctx, oldHash, newHash, grantedScopes, binding.DPoPJKT, binding.CertThumbprint, now.Add(s.cfg.RefreshTokenTTL), now)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrRefreshTokenReuse):
			s.telemetry.OAuthEvent("refresh_reuse_detected")
			s.revokeFamilyAndAudit(ctx, "oauth.refresh_token.reuse", rotated.FamilyID, rotated.AgentID, now, map[string]any{
				"client_id":  rotated.ClientID,
				"session_id": rotated.FamilyID,
				"reason":     "refresh_token_reuse",
			})
			return TokenResponse{}, oauthError("invalid_grant", "refresh token is no longer active")
		case errors.Is(err, store.ErrRefreshTokenExpired), errors.Is(err, store.ErrNotFound):
			return TokenResponse{}, oauthError("invalid_grant", "refresh token is invalid or expired")
		default:
			return TokenResponse{}, operationError("rotate refresh token", err)
		}
	}

	accessToken, err := s.signAccessToken(now, rotated.ClientID, rotated.AgentID, rotated.Subject, rotated.Audience, rotated.FamilyID, rotated.Scopes, binding)
	if err != nil {
		s.revokeFamilyAndAudit(ctx, "oauth.token.cleanup", rotated.FamilyID, rotated.AgentID, now, map[string]any{
			"client_id":  rotated.ClientID,
			"session_id": rotated.FamilyID,
			"reason":     "access_token_sign_failed",
		})
		return TokenResponse{}, operationError("sign access token", err)
	}

	return TokenResponse{
		AccessToken:  accessToken,
		TokenType:    binding.tokenType(),
		ExpiresIn:    int64(s.cfg.AccessTokenTTL / time.Second),
		RefreshToken: rawRefresh,
		Scope:        strings.Join(rotated.Scopes, " "),
	}, nil
}

// Revoke processes a token revocation request. Unknown, already revoked, and
// mismatched-client tokens return nil after a well-formed request to avoid
// token-state enumeration.
func (s *Service) Revoke(ctx context.Context, token string, client ClientCredentials) (err error) {
	ctx, span := s.telemetry.Start(ctx, "oauth.revoke", trace.SpanKindServer)
	defer span.End()
	revoked := false
	defer func() {
		if err != nil {
			code := oauthErrorCode(err)
			span.SetAttributes(attribute.String("oauth.error_code", code))
			span.SetStatus(codes.Error, code)
			s.telemetry.OAuthEvent("rejected")
			s.telemetry.OAuthRejected(code)
			return
		}
		if revoked {
			s.telemetry.OAuthEvent("revoked")
		}
	}()

	clientID, _, err := s.authenticateClient(ctx, client)
	if err != nil {
		return err
	}
	if strings.TrimSpace(token) == "" || strings.TrimSpace(clientID) == "" {
		return oauthError("invalid_request", "token and client_id are required")
	}
	now := s.now().UTC()

	refreshRecord, err := s.store.GetRefreshToken(ctx, hashOpaqueToken(token))
	if err == nil {
		if refreshRecord.ClientID == clientID {
			if err := s.store.RevokeTokenFamily(ctx, refreshRecord.FamilyID, now); err != nil {
				return operationError("revoke token family", err)
			}
			revoked = true
			s.recordAudit(ctx, "oauth.token.revoked", refreshRecord.AgentID, map[string]any{
				"client_id":  refreshRecord.ClientID,
				"session_id": refreshRecord.FamilyID,
				"reason":     "client_revocation",
			})
		}
		return nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return operationError("lookup refresh token for revocation", err)
	}

	claims, parseErr := s.jwt.ParseAccessToken(token)
	if parseErr == nil && claims.ClientID == clientID && claims.SessionID != "" {
		if err := s.store.RevokeTokenFamily(ctx, claims.SessionID, now); err != nil {
			return operationError("revoke token family from access token", err)
		}
		revoked = true
		s.recordAudit(ctx, "oauth.token.revoked", claims.AgentID, map[string]any{
			"client_id":  claims.ClientID,
			"session_id": claims.SessionID,
			"reason":     "client_revocation",
		})
	}
	return nil
}

// MetadataResponse is the RFC 8414-style authorization server metadata document.
type MetadataResponse struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RevocationEndpoint                string   `json:"revocation_endpoint"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthAlgsSupported    []string `json:"token_endpoint_auth_signing_alg_values_supported,omitempty"`
	DPoPSigningAlgValuesSupported     []string `json:"dpop_signing_alg_values_supported,omitempty"`
	GrantProfilesSupported            []string `json:"authorization_grant_profiles_supported,omitempty"`
	AuthorizationResponseIssSupported bool     `json:"authorization_response_iss_parameter_supported"`
	ClientDocumentsSupported          bool     `json:"client_id_metadata_document_supported,omitempty"`
}

// Metadata returns authorization server metadata matching api/openapi.yaml.
func (s *Service) Metadata() MetadataResponse {
	base := strings.TrimRight(s.cfg.Issuer, "/")
	metadata := MetadataResponse{
		Issuer:                            s.cfg.Issuer,
		AuthorizationEndpoint:             base + "/oauth/authorize",
		TokenEndpoint:                     base + "/oauth/token",
		RevocationEndpoint:                base + "/oauth/revoke",
		ResponseTypesSupported:            []string{"code"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		TokenEndpointAuthMethodsSupported: []string{"none"},
		DPoPSigningAlgValuesSupported:     DPoPSigningAlgorithms(),
		AuthorizationResponseIssSupported: true,
		ClientDocumentsSupported:          !s.clients.empty(),
	}
	if s.mtls != nil && len(s.mtls.byClient) > 0 {
		metadata.TokenEndpointAuthMethodsSupported = append(metadata.TokenEndpointAuthMethodsSupported, "tls_client_auth")
	}
	if s.access == nil {
		return metadata
	}
	metadata.GrantTypesSupported = append(metadata.GrantTypesSupported, grantTypeCompanyAccess)
	metadata.GrantProfilesSupported = []string{companyAccessProfile}
	signing := len(s.access.SigningClients())
	if signing < len(s.access.secrets) {
		metadata.TokenEndpointAuthMethodsSupported = append(metadata.TokenEndpointAuthMethodsSupported, "client_secret_basic", "client_secret_post")
	}
	if signing > 0 {
		metadata.TokenEndpointAuthMethodsSupported = append(metadata.TokenEndpointAuthMethodsSupported, "private_key_jwt")
		for _, algorithm := range statementAlgorithms {
			metadata.TokenEndpointAuthAlgsSupported = append(metadata.TokenEndpointAuthAlgsSupported, string(algorithm))
		}
	}
	return metadata
}

// ProtectedResourceMetadata describes an MCP server at the gateway as an OAuth resource.
// The path is the one of the metadata. Without the path of a server, it is only clear
// which one is meant if there is only one. The metadata leaves out scopes_supported so
// that clients do not request scopes they are not allowed: without a scope, a client gets
// everything it may have.
func (s *Service) ProtectedResourceMetadata(path string) (ProtectedResourceMetadata, bool) {
	for address := range s.resources {
		canonical, err := ProtectedResourceMetadataURL(address)
		if err != nil {
			continue
		}
		parsed, err := url.Parse(canonical)
		if err == nil && parsed.Path == path || path == protectedResourcePath && len(s.resources) == 1 {
			return ProtectedResourceMetadata{
				Resource:               address,
				AuthorizationServers:   []string{s.cfg.Issuer},
				BearerMethodsSupported: []string{"header"},
			}, true
		}
	}
	return ProtectedResourceMetadata{}, false
}

func (s *Service) signAccessToken(now time.Time, clientID, agentID, subject, audience, familyID string, scopes []string, binding TokenBinding) (string, error) {
	jti, err := store.NewID()
	if err != nil {
		return "", err
	}
	claims := Claims{
		Issuer:       s.cfg.Issuer,
		Subject:      subject,
		Audience:     audience,
		ExpiresAt:    now.Add(s.cfg.AccessTokenTTL).Unix(),
		IssuedAt:     now.Unix(),
		JWTID:        jti,
		Scope:        strings.Join(scopes, " "),
		AgentID:      agentID,
		SessionID:    familyID,
		ClientID:     clientID,
		Confirmation: binding.confirmation(),
	}
	return s.jwt.SignAccessToken(claims)
}

func (s *Service) tokenEndpoint() string {
	return strings.TrimRight(s.cfg.Issuer, "/") + "/oauth/token"
}

// requirements reports whether tokens for this client and MCP server must be
// DPoP-bound or certificate-bound. Requirements combine service, resource and
// client settings; a requirement can only make binding stricter.
func (s *Service) requirements(ctx context.Context, clientID, audience string) (requireDPoP, requireMTLS bool, err error) {
	resource, ok := s.resources[audience]
	if !ok {
		return false, false, oauthError("invalid_target", "the gateway has no MCP server with this address")
	}
	clientDPoP, err := s.clientRequiresDPoP(ctx, clientID)
	if err != nil {
		return false, false, operationError("load client", err)
	}
	return s.cfg.RequireDPoP || resource.RequireDPoP || clientDPoP, s.cfg.RequireMTLS || resource.RequireMTLS, nil
}

func (s *Service) clientRequiresDPoP(ctx context.Context, clientID string) (bool, error) {
	if s.access != nil && s.access.knowsClient(clientID) {
		return s.access.requiresDPoP(clientID), nil
	}
	if listed, ok := s.clients.find(clientID); ok {
		return listed.requireDPoP, nil
	}
	client, err := s.store.GetClient(ctx, clientID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return client.RequireDPoP, nil
}

// resolveTokenBinding enforces DPoP/mTLS requirements and existing session
// bindings, and returns the binding for the tokens being issued.
func (s *Service) resolveTokenBinding(ctx context.Context, clientID, audience string, proof *DPoPProof, cert *ClientCertificate, codeDPoPJKT string, existing TokenBinding) (TokenBinding, error) {
	requireDPoP, requireMTLS, err := s.requirements(ctx, clientID, audience)
	if err != nil {
		return TokenBinding{}, err
	}
	if codeDPoPJKT != "" && (proof == nil || proof.JKT != codeDPoPJKT) {
		return TokenBinding{}, oauthError("invalid_dpop_proof", "the DPoP proof does not match the key bound to the authorization code")
	}
	if existing.DPoPJKT != "" && (proof == nil || proof.JKT != existing.DPoPJKT) {
		return TokenBinding{}, oauthError("invalid_dpop_proof", "the DPoP proof does not match the key bound to this session")
	}
	if existing.CertThumbprint != "" && (cert == nil || cert.Thumbprint != existing.CertThumbprint) {
		return TokenBinding{}, oauthError("invalid_grant", "the TLS client certificate does not match the one bound to this session")
	}
	if requireDPoP && proof == nil {
		return TokenBinding{}, oauthError("invalid_dpop_proof", "a DPoP proof is required for this client or MCP server")
	}
	if requireMTLS && cert == nil {
		return TokenBinding{}, oauthError("invalid_request", "a verified TLS client certificate is required for this client or MCP server")
	}

	binding := TokenBinding{}
	if proof != nil {
		binding.DPoPJKT = proof.JKT
	}
	if existing.DPoPJKT != "" {
		binding.DPoPJKT = existing.DPoPJKT
	}
	if cert != nil {
		binding.CertThumbprint = cert.Thumbprint
	}
	if existing.CertThumbprint != "" {
		binding.CertThumbprint = existing.CertThumbprint
	}
	if codeDPoPJKT != "" {
		binding.DPoPJKT = codeDPoPJKT
	}
	return binding, nil
}

func dpopOAuthError() error {
	return oauthError("invalid_dpop_proof", "the DPoP proof is missing, malformed, already used, or does not match the request")
}

func (s *Service) newOpaqueToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(s.random, raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (s *Service) revokeFamilyAndAudit(ctx context.Context, eventType, familyID, agentID string, now time.Time, trace map[string]any) {
	if familyID != "" {
		if err := s.store.RevokeTokenFamily(ctx, familyID, now); err != nil {
			s.logger.ErrorContext(ctx, "failed to revoke token family", "event_type", eventType, "error", err)
		}
	}
	s.recordAudit(ctx, eventType, agentID, trace)
}

func (s *Service) recordAudit(ctx context.Context, eventType, agentID string, trace map[string]any) {
	if err := s.auditor.Record(ctx, eventType, agentID, trace); err != nil {
		s.logger.ErrorContext(ctx, "failed to record security audit event", "event_type", eventType, "error", err)
	}
}

func selectGrantedScopes(requested string, clientScopes, agentScopes []string) ([]string, error) {
	if strings.TrimSpace(requested) == "" {
		intersection := make([]string, 0, len(agentScopes))
		for _, scope := range agentScopes {
			if slices.Contains(clientScopes, scope) {
				intersection = append(intersection, scope)
			}
		}
		if len(intersection) == 0 {
			return nil, oauthError("invalid_scope", "no scopes are permitted for this client and agent")
		}
		return intersection, nil
	}

	seen := make(map[string]struct{})
	granted := make([]string, 0)
	for _, scope := range strings.Fields(requested) {
		if _, exists := seen[scope]; exists {
			continue
		}
		if !slices.Contains(clientScopes, scope) || !slices.Contains(agentScopes, scope) {
			return nil, oauthError("invalid_scope", "requested scope is not allowed for this client and agent")
		}
		seen[scope] = struct{}{}
		granted = append(granted, scope)
	}
	if len(granted) == 0 {
		return nil, oauthError("invalid_scope", "at least one scope is required")
	}
	return granted, nil
}

func narrowGrantedScopes(requested string, previous, agentScopes []string) ([]string, error) {
	if strings.TrimSpace(requested) == "" {
		for _, scope := range previous {
			if !slices.Contains(agentScopes, scope) {
				return nil, oauthError("invalid_grant", "refresh token scope is no longer allowed")
			}
		}
		return cloneStrings(previous), nil
	}
	seen := make(map[string]struct{})
	granted := make([]string, 0)
	for _, scope := range strings.Fields(requested) {
		if _, exists := seen[scope]; exists {
			continue
		}
		if !slices.Contains(previous, scope) || !slices.Contains(agentScopes, scope) {
			return nil, oauthError("invalid_scope", "requested scope exceeds the original grant")
		}
		seen[scope] = struct{}{}
		granted = append(granted, scope)
	}
	if len(granted) == 0 {
		return nil, oauthError("invalid_scope", "at least one scope is required")
	}
	return granted, nil
}

func cloneStrings(values []string) []string {
	out := make([]string, len(values))
	copy(out, values)
	return out
}

func oauthErrorCode(err error) string {
	var nonceErr *DPoPNonceError
	if errors.As(err, &nonceErr) {
		return "use_dpop_nonce"
	}
	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) && oauthErr.Code != "" {
		return oauthErr.Code
	}
	return "server_error"
}
