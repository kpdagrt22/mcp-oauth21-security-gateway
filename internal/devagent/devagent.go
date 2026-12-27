// Package devagent is the agent of the demo and the load test: it signs in with a password
// at a gateway that runs only for them, and calls tools.
package devagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/postgres"
)

const (
	clientID     = "support-triage-client"
	agentID      = "support-triage"
	readyPoll    = 500 * time.Millisecond
	maxBodyBytes = 1 << 20
)

// Agent is a client of one gateway. It uses the agent support-triage of the policy.
type Agent struct {
	HTTP     *http.Client
	BaseURL  string
	Username string
	Password string
}

// Tokens are what the gateway issues after a sign-in.
type Tokens struct {
	Access  string `json:"access_token"`
	Refresh string `json:"refresh_token"`
}

// New returns an agent that can have this many calls at the same time without new connections.
func New(baseURL, username, password string, connections int) *Agent {
	return &Agent{
		HTTP: &http.Client{
			Timeout:   10 * time.Second,
			Transport: &http.Transport{MaxIdleConnsPerHost: connections},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		BaseURL: strings.TrimRight(baseURL, "/"), Username: username, Password: password,
	}
}

// Address is the one of the MCP server behind the gateway.
func (a *Agent) Address() string { return a.BaseURL + "/mcp" }

func (a *Agent) redirectURI() string { return a.BaseURL + "/callback" }

// Prepare waits until the gateway is ready, and then adds the client to its database. The
// gateway applies the database migrations before it is ready.
func (a *Agent) Prepare(ctx context.Context, databaseURL string) error {
	for {
		status, _, _, err := a.do(ctx, http.MethodGet, "/readyz", "", "", nil)
		if err == nil && status == http.StatusOK {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s did not become ready (last error: %v)", a.BaseURL, err)
		case <-time.After(readyPoll):
		}
	}
	db, err := postgres.Open(ctx, databaseURL)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer db.Close()
	err = db.CreateClient(ctx, store.Client{
		ID:               clientID,
		Name:             "Demo client",
		AgentID:          agentID,
		RedirectURIs:     []string{a.redirectURI()},
		AllowedAudiences: []string{a.Address()},
		AllowedScopes:    []string{"mcp:tools:read", "mcp:tools:call"},
		Enabled:          true,
	})
	if err != nil && !errors.Is(err, store.ErrAlreadyExists) {
		return fmt.Errorf("register client: %w", err)
	}
	return nil
}

// SignIn approves the client with this password and exchanges the code for tokens. It
// returns the status of the first request that did not succeed.
func (a *Agent) SignIn(ctx context.Context, password string) (Tokens, int, error) {
	verifier := rand.Text() + rand.Text()
	challenge := sha256.Sum256([]byte(verifier))
	form := url.Values{
		"username":              {a.Username},
		"password":              {password},
		"decision":              {"approve"},
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {a.redirectURI()},
		"scope":                 {"mcp:tools:read mcp:tools:call"},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
		"resource":              {a.Address()},
	}
	status, header, _, err := a.do(ctx, http.MethodPost, "/oauth/authorize", "application/x-www-form-urlencoded", "", []byte(form.Encode()))
	if err != nil || status != http.StatusSeeOther {
		return Tokens{}, status, err
	}
	location, err := url.Parse(header.Get("Location"))
	if err != nil {
		return Tokens{}, 0, fmt.Errorf("parse authorize redirect: %w", err)
	}
	return a.token(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {location.Query().Get("code")},
		"redirect_uri":  {a.redirectURI()},
		"client_id":     {clientID},
		"code_verifier": {verifier},
		"resource":      {a.Address()},
	})
}

// Refresh exchanges a refresh token.
func (a *Agent) Refresh(ctx context.Context, refreshToken string) (Tokens, int, error) {
	return a.token(ctx, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {clientID},
	})
}

func (a *Agent) token(ctx context.Context, form url.Values) (Tokens, int, error) {
	status, _, body, err := a.do(ctx, http.MethodPost, "/oauth/token", "application/x-www-form-urlencoded", "", []byte(form.Encode()))
	if err != nil || status != http.StatusOK {
		return Tokens{}, status, err
	}
	var tokens Tokens
	if err := json.Unmarshal(body, &tokens); err != nil {
		return Tokens{}, 0, fmt.Errorf("decode token response: %w", err)
	}
	return tokens, status, nil
}

// CallTool calls a tool and returns the status and the body. The arguments are JSON.
func (a *Agent) CallTool(ctx context.Context, accessToken, tool, arguments string) (int, []byte, error) {
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, tool, arguments)
	status, _, answer, err := a.do(ctx, http.MethodPost, "/mcp", "application/json", accessToken, []byte(body))
	return status, answer, err
}

func (a *Agent) do(ctx context.Context, method, path, contentType, bearer string, body []byte) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, a.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := a.HTTP.Do(req) //nolint:gosec // The URL is the operator-supplied address of a test gateway.
	if err != nil {
		return 0, nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return 0, nil, nil, err
	}
	return resp.StatusCode, resp.Header, data, nil
}
