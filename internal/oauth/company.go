package oauth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// CallbackPath is where the provider sends a person back to.
const CallbackPath = "/oauth/callback"

const (
	companySignInTTL    = 10 * time.Minute
	approvalTicketTTL   = 5 * time.Minute
	companyHTTPTimeout  = 10 * time.Second
	companyRetryBackoff = 5 * time.Second
	companyMaxExchanges = 8

	// Browsers drop a cookie above 4096 bytes, including its name and
	// attributes.
	maxSignInCookieBytes = 3800

	purposeSignIn   = "company-sign-in:v1"
	purposeApproval = "approval-ticket:v1"
)

var (
	errCompanyUnavailable = errors.New("oauth: the company login did not answer")
	errCompanyRejected    = errors.New("oauth: the company login was not accepted")
	errSealedInvalid      = errors.New("oauth: sealed value is altered, expired or from another gateway")
)

// CompanySignInConfig connects the approval page to an OpenID Connect provider.
type CompanySignInConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	Scopes       []string
	// GroupsClaim is the ID token claim that lists a person's groups.
	GroupsClaim string
	// RedirectURL is the callback of this gateway. It has to be registered at
	// the provider.
	RedirectURL string
	// Keys encrypt what the browser carries between the steps of a sign-in. The first
	// one is for new values, the others are only for reading. All replicas need the
	// same keys.
	Keys [][]byte
}

// CompanySignIn signs approvers in at the company's identity provider. It keeps
// no state: the browser carries it, encrypted, in a cookie and a form field.
type CompanySignIn struct {
	cfg   CompanySignInConfig
	aeads []cipher.AEAD
	http  *http.Client
	slots chan struct{}
	now   func() time.Time

	mu       sync.Mutex
	provider *oidc.Provider
	retryAt  time.Time
}

// Identity is a person whose sign-in the provider confirmed.
type Identity struct {
	Issuer string `json:"iss"`
	// Subject never changes for an account, unlike names and addresses.
	Subject string `json:"sub"`
	Name    string `json:"name"`
	// Email is set only if the provider says that it verified the address.
	Email  string   `json:"email,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

// pendingSignIn is what the gateway has to remember while a person is at the
// provider.
type pendingSignIn struct {
	State    string           `json:"s"`
	Nonce    string           `json:"n"`
	Verifier string           `json:"v"`
	Request  AuthorizeRequest `json:"r"`
	Expires  int64            `json:"e"`
}

// approvalTicket proves that a person signed in and saw this request. Only the
// page that the person sees contains it, so another website cannot approve in
// their name.
type approvalTicket struct {
	Request  AuthorizeRequest `json:"r"`
	Approver Identity         `json:"a"`
	Expires  int64            `json:"e"`
}

// NewCompanySignIn checks the configuration. It does not contact the provider,
// so that an outage there does not stop the gateway from starting.
func NewCompanySignIn(cfg CompanySignInConfig) (*CompanySignIn, error) {
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.ClientSecret == "" || cfg.RedirectURL == "" || cfg.GroupsClaim == "" {
		return nil, errors.New("oauth: company sign-in needs an issuer, client ID, client secret, redirect URL and groups claim")
	}
	if !slices.Contains(cfg.Scopes, oidc.ScopeOpenID) {
		return nil, errors.New("oauth: company sign-in scopes must contain openid")
	}
	if len(cfg.Keys) == 0 {
		return nil, errors.New("oauth: company sign-in needs a key")
	}
	var aeads []cipher.AEAD
	for _, key := range cfg.Keys {
		if len(key) != 32 {
			return nil, errors.New("oauth: company sign-in key must have 32 bytes")
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, fmt.Errorf("oauth: company sign-in cipher: %w", err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, fmt.Errorf("oauth: company sign-in cipher: %w", err)
		}
		aeads = append(aeads, aead)
	}
	return &CompanySignIn{
		cfg:   cfg,
		aeads: aeads,
		http:  &http.Client{Timeout: companyHTTPTimeout},
		slots: make(chan struct{}, companyMaxExchanges),
		now:   time.Now,
	}, nil
}

// Discover loads the provider's metadata, unless it is already there. After a
// failure it waits a moment before it asks again, so that requests do not pile
// up while the provider is down.
func (c *CompanySignIn) Discover(ctx context.Context) error {
	_, err := c.discover(ctx)
	return err
}

func (c *CompanySignIn) discover(ctx context.Context) (*oidc.Provider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.provider != nil {
		return c.provider, nil
	}
	if c.now().Before(c.retryAt) {
		return nil, errCompanyUnavailable
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, c.http), c.cfg.Issuer)
	if err != nil {
		c.retryAt = c.now().Add(companyRetryBackoff)
		return nil, fmt.Errorf("%w: %w", errCompanyUnavailable, err)
	}
	c.provider = provider
	return provider, nil
}

func (c *CompanySignIn) oauthConfig(provider *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     c.cfg.ClientID,
		ClientSecret: c.cfg.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  c.cfg.RedirectURL,
		Scopes:       c.cfg.Scopes,
	}
}

// begin returns the provider's sign-in page for a validated request, and the
// cookie that brings the person back to it.
func (c *CompanySignIn) begin(ctx context.Context, req AuthorizeRequest) (string, *http.Cookie, error) {
	provider, err := c.discover(ctx)
	if err != nil {
		return "", nil, err
	}
	req.Username, req.Password = "", ""
	pending := pendingSignIn{
		State:    rand.Text(),
		Nonce:    rand.Text(),
		Verifier: oauth2.GenerateVerifier(),
		Request:  req,
		Expires:  c.now().Add(companySignInTTL).Unix(),
	}
	sealed, err := c.seal(purposeSignIn, pending)
	if err != nil {
		return "", nil, err
	}
	if len(sealed) > maxSignInCookieBytes {
		return "", nil, oauthError("invalid_request", "authorization request is too long")
	}
	cookie := c.cookie(pending.State)
	cookie.Value = sealed
	cookie.MaxAge = int(companySignInTTL.Seconds())
	target := c.oauthConfig(provider).AuthCodeURL(pending.State,
		oidc.Nonce(pending.Nonce), oauth2.S256ChallengeOption(pending.Verifier))
	return target, cookie, nil
}

// cookie has a name of its own for each sign-in, so that a person can approve
// two agents in two tabs.
func (c *CompanySignIn) cookie(state string) *http.Cookie {
	name, https := "mcp-sign-in-"+state, strings.HasPrefix(c.cfg.RedirectURL, "https://")
	if https {
		// The prefix keeps other hosts of the same domain from setting it.
		name = "__Host-" + name
	}
	return &http.Cookie{
		Name:     name,
		Path:     "/",
		Secure:   https,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// resume returns the sign-in that this browser started with state.
func (c *CompanySignIn) resume(r *http.Request, state string) (pendingSignIn, error) {
	var pending pendingSignIn
	cookie, err := r.Cookie(c.cookie(state).Name)
	if err != nil {
		return pendingSignIn{}, errSealedInvalid
	}
	if err := c.unseal(purposeSignIn, cookie.Value, &pending); err != nil {
		return pendingSignIn{}, err
	}
	if pending.State != state || !c.now().Before(time.Unix(pending.Expires, 0)) {
		return pendingSignIn{}, errSealedInvalid
	}
	return pending, nil
}

// finish exchanges the provider's code and checks the ID token.
func (c *CompanySignIn) finish(ctx context.Context, pending pendingSignIn, code string) (Identity, error) {
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-ctx.Done():
		return Identity{}, ctx.Err()
	}
	provider, err := c.discover(ctx)
	if err != nil {
		return Identity{}, err
	}
	token, err := c.oauthConfig(provider).Exchange(oidc.ClientContext(ctx, c.http), code, oauth2.VerifierOption(pending.Verifier))
	if err != nil {
		var refused *oauth2.RetrieveError
		if !errors.As(err, &refused) || refused.Response == nil {
			return Identity{}, fmt.Errorf("%w: %w", errCompanyUnavailable, err)
		}
		cause := errCompanyRejected
		if refused.Response.StatusCode >= http.StatusInternalServerError {
			cause = errCompanyUnavailable
		}
		// The text of a RetrieveError can contain the whole response.
		return Identity{}, fmt.Errorf("%w: token endpoint answered %d %q", cause, refused.Response.StatusCode, refused.ErrorCode)
	}
	rawIDToken, _ := token.Extra("id_token").(string)
	if rawIDToken == "" {
		return Identity{}, fmt.Errorf("%w: no ID token", errCompanyRejected)
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: c.cfg.ClientID, Now: c.now}).Verify(ctx, rawIDToken)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %w", errCompanyRejected, err)
	}
	if idToken.Nonce != pending.Nonce {
		return Identity{}, fmt.Errorf("%w: ID token belongs to another sign-in", errCompanyRejected)
	}
	var claims map[string]any
	if err := idToken.Claims(&claims); err != nil {
		return Identity{}, fmt.Errorf("%w: %w", errCompanyRejected, err)
	}
	if len(idToken.Audience) > 1 && claims["azp"] != c.cfg.ClientID {
		return Identity{}, fmt.Errorf("%w: ID token was issued to another application", errCompanyRejected)
	}
	if idToken.Subject == "" {
		return Identity{}, fmt.Errorf("%w: ID token has no subject", errCompanyRejected)
	}
	return c.identity(idToken, claims)
}

func (c *CompanySignIn) identity(idToken *oidc.IDToken, claims map[string]any) (Identity, error) {
	who := Identity{Issuer: idToken.Issuer, Subject: idToken.Subject}
	// Without the provider's word, anyone could enter the address of an
	// approver in their own profile. Some providers send the flag as text.
	if verified := claims["email_verified"]; verified == true || verified == "true" {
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
	who.Groups = claimList(claims[c.cfg.GroupsClaim])
	// Entra ID leaves the groups out if a person is in more than 200.
	if names, ok := claims["_claim_names"].(map[string]any); ok && claims[c.cfg.GroupsClaim] == nil && names[c.cfg.GroupsClaim] != nil {
		return Identity{}, fmt.Errorf("%w: the person is in too many groups for the ID token; send only the groups that are assigned to the application", errCompanyRejected)
	}
	return who, nil
}

// claimList reads a claim that is a text or a list of texts.
func claimList(claim any) []string {
	switch values := claim.(type) {
	case string:
		return []string{values}
	case []any:
		var list []string
		for _, value := range values {
			if text, ok := value.(string); ok {
				list = append(list, text)
			}
		}
		return list
	}
	return nil
}

func (c *CompanySignIn) newTicket(req AuthorizeRequest, who Identity) (string, error) {
	return c.seal(purposeApproval, approvalTicket{Request: req, Approver: who, Expires: c.now().Add(approvalTicketTTL).Unix()})
}

func (c *CompanySignIn) openTicket(sealed string) (approvalTicket, error) {
	var ticket approvalTicket
	if err := c.unseal(purposeApproval, sealed, &ticket); err != nil {
		return approvalTicket{}, err
	}
	if !c.now().Before(time.Unix(ticket.Expires, 0)) {
		return approvalTicket{}, errSealedInvalid
	}
	return ticket, nil
}

// seal encrypts value. The purpose keeps a sign-in cookie from being used as an
// approval ticket.
func (c *CompanySignIn) seal(purpose string, value any) (string, error) {
	plaintext, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("oauth: seal %s: %w", purpose, err)
	}
	aead := c.aeads[0]
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plaintext)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("oauth: seal %s: %w", purpose, err)
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, plaintext, []byte(purpose))), nil
}

func (c *CompanySignIn) unseal(purpose, sealed string, value any) error {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(sealed)
	if err != nil {
		return errSealedInvalid
	}
	for _, aead := range c.aeads {
		if len(raw) < aead.NonceSize() {
			break
		}
		plaintext, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(purpose))
		if err != nil {
			continue
		}
		if err := json.Unmarshal(plaintext, value); err != nil {
			break
		}
		return nil
	}
	return errSealedInvalid
}
