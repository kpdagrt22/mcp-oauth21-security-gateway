package oauth

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
)

const (
	clientDocumentTimeout  = 5 * time.Second
	clientDocumentRetry    = 5 * time.Second
	maxClientDocumentBytes = 64 << 10
	maxClientAddressLen    = 512
	maxClientNameLen       = 100

	minClientDocumentAge = 5 * time.Minute
	maxClientDocumentAge = 24 * time.Hour
)

var (
	// errClientUnreachable means that the document could not be loaded. The
	// last good one may still be used.
	errClientUnreachable = errors.New("its document could not be loaded")
	// errClientDocument means that the document was loaded, but does not fit.
	errClientDocument = errors.New("its document cannot be used")

	errNotPublic = errors.New("the address is not on the public internet")
)

// ListedClients are the clients that describe themselves in a document on the
// web, a Client ID Metadata Document. The operator lists the address of each
// document and the agent of the client, so the gateway never loads an address
// that a stranger chose.
type ListedClients struct {
	byID   map[string]*listedClient
	http   *http.Client
	logger *slog.Logger
	now    func() time.Time
}

type listedClient struct {
	id string
	// agent is empty if nobody can approve this client, because it is only listed for
	// company access.
	agent string
	// requireDPoP makes tokens issued to this client DPoP-bound.
	requireDPoP bool

	mu      sync.Mutex // for loading
	good    atomic.Pointer[clientDescription]
	expires time.Time
	// After a failure, err is returned until retryAt, so that requests to the
	// open sign-in page cannot turn into many requests to the client's host.
	err     error
	retryAt time.Time
}

// clientDescription is the part of a document that the gateway uses.
type clientDescription struct {
	name         string
	redirectURIs []string
	// keys are only there if the client signs its requests at the token endpoint.
	keysURL string
	keys    *remoteKeys
}

// ParseListedClients reads a JSON array of clients. An empty string yields an
// empty list.
func ParseListedClients(raw string, logger *slog.Logger) (*ListedClients, error) {
	clients := &ListedClients{
		byID: make(map[string]*listedClient),
		http: &http.Client{
			Transport: publicTransport(),
			Timeout:   clientDocumentTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		logger: logger,
		now:    time.Now,
	}
	if strings.TrimSpace(raw) == "" {
		return clients, nil
	}
	var list []struct {
		ID          string `json:"client_id"`
		Agent       string `json:"agent"`
		RequireDPoP bool   `json:"require_dpop"`
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&list); err != nil {
		return nil, fmt.Errorf("oauth: clients must be a JSON array of objects with client_id and agent: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("oauth: clients must be a single JSON array")
	}
	for i, entry := range list {
		if err := validateClientAddress(entry.ID); err != nil {
			return nil, fmt.Errorf("oauth: client %d: client_id %w", i, err)
		}
		if entry.Agent == "" {
			return nil, fmt.Errorf("oauth: client %d: agent is required", i)
		}
		if clients.byID[entry.ID] != nil {
			return nil, fmt.Errorf("oauth: client %q is listed twice", entry.ID)
		}
		clients.byID[entry.ID] = &listedClient{id: entry.ID, agent: entry.Agent, requireDPoP: entry.RequireDPoP}
	}
	return clients, nil
}

// Include adds clients that have no agent of their own.
func (c *ListedClients) Include(clientIDs []string) error {
	for _, clientID := range clientIDs {
		if err := validateClientAddress(clientID); err != nil {
			return fmt.Errorf("oauth: client %q: client_id %w", clientID, err)
		}
		if c.byID[clientID] == nil {
			c.byID[clientID] = &listedClient{id: clientID}
		}
	}
	return nil
}

// validateClientAddress applies the rules for the address of a Client ID
// Metadata Document.
func validateClientAddress(raw string) error {
	parsed, err := url.Parse(raw)
	switch {
	case err != nil || parsed.Scheme != "https" || parsed.Hostname() == "":
		return errors.New("must be an https address")
	case len(raw) > maxClientAddressLen:
		return fmt.Errorf("must have at most %d characters", maxClientAddressLen)
	case parsed.User != nil || strings.Contains(raw, "#"):
		return errors.New("must not contain a username or a fragment")
	case parsed.Path == "":
		return errors.New("must contain a path")
	}
	for segment := range strings.SplitSeq(parsed.Path, "/") {
		if segment == "." || segment == ".." {
			return errors.New("must not contain . or .. in the path")
		}
	}
	return nil
}

// Agents returns the agents of all listed clients.
func (c *ListedClients) Agents() []string {
	if c == nil {
		return nil
	}
	var agents []string
	for _, client := range c.byID {
		if client.agent != "" {
			agents = append(agents, client.agent)
		}
	}
	slices.Sort(agents)
	return slices.Compact(agents)
}

// Check loads each document once, so that the log shows a mistake before
// somebody tries to connect.
func (c *ListedClients) Check(ctx context.Context) {
	if c == nil {
		return
	}
	var wg sync.WaitGroup
	for _, client := range c.byID {
		wg.Go(func() {
			if description, err := c.describe(ctx, client); err == nil {
				c.logger.InfoContext(ctx, "listed client is ready", "client_id", client.id, "name", description.name, "agent_id", client.agent, "signs_requests", description.keys != nil)
			}
		})
	}
	wg.Wait()
}

func (c *ListedClients) find(clientID string) (*listedClient, bool) {
	if c == nil {
		return nil, false
	}
	client, ok := c.byID[clientID]
	return client, ok
}

func (c *ListedClients) empty() bool {
	return c == nil || len(c.byID) == 0
}

// describe returns what the document of a client says. It loads the document if
// there is no recent one. If that fails because of the network, the last good
// one still counts.
func (c *ListedClients) describe(ctx context.Context, client *listedClient) (clientDescription, error) {
	client.mu.Lock()
	defer client.mu.Unlock()
	now := c.now()
	good := client.good.Load()
	if good != nil && now.Before(client.expires) {
		return *good, nil
	}
	if !now.Before(client.retryAt) {
		// Others wait for the result too, so it must not depend on whether this
		// browser stays connected.
		description, age, err := c.load(context.WithoutCancel(ctx), client.id)
		client.err = err
		if err == nil {
			if good != nil && good.keysURL == description.keysURL {
				description.keys = good.keys
			}
			client.good.Store(&description)
			client.expires, client.retryAt = now.Add(age), time.Time{}
			return description, nil
		}
		client.retryAt = c.now().Add(clientDocumentRetry)
		if !errors.Is(err, errClientUnreachable) {
			good = nil
			client.good.Store(nil)
		}
		c.logger.WarnContext(ctx, "listed client cannot be loaded", "client_id", client.id, "error", err, "using_last_good", good != nil)
	}
	if good != nil {
		return *good, nil
	}
	return clientDescription{}, client.err
}

func (c *ListedClients) load(ctx context.Context, address string) (clientDescription, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return clientDescription{}, 0, fmt.Errorf("%w: %w", errClientDocument, err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return clientDescription{}, 0, fmt.Errorf("%w: %w", errClientUnreachable, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		return clientDescription{}, 0, fmt.Errorf("%w: HTTP %d", errClientUnreachable, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return clientDescription{}, 0, fmt.Errorf("%w: HTTP %d", errClientDocument, resp.StatusCode)
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json") {
		return clientDescription{}, 0, fmt.Errorf("%w: it is not JSON but %q", errClientDocument, mediaType)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxClientDocumentBytes+1))
	if err != nil {
		return clientDescription{}, 0, fmt.Errorf("%w: %w", errClientUnreachable, err)
	}
	if len(body) > maxClientDocumentBytes {
		return clientDescription{}, 0, fmt.Errorf("%w: it has more than %d bytes", errClientDocument, maxClientDocumentBytes)
	}
	description, err := parseClientDocument(address, body)
	if err != nil {
		return clientDescription{}, 0, fmt.Errorf("%w: %w", errClientDocument, err)
	}
	if description.keysURL != "" {
		description.keys = &remoteKeys{http: c.http, now: c.now, address: func(context.Context) (string, error) {
			return description.keysURL, nil
		}}
	}
	return description, documentAge(resp.Header.Get("Cache-Control")), nil
}

func parseClientDocument(address string, body []byte) (clientDescription, error) {
	var document struct {
		ClientID      string   `json:"client_id"`
		Name          string   `json:"client_name"`
		RedirectURIs  []string `json:"redirect_uris"`
		AuthMethod    string   `json:"token_endpoint_auth_method"`
		KeysURL       string   `json:"jwks_uri"`
		GrantTypes    []string `json:"grant_types"`
		ResponseTypes []string `json:"response_types"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		return clientDescription{}, err
	}
	if document.ClientID != address {
		return clientDescription{}, fmt.Errorf("its client_id is %q, not its own address", document.ClientID)
	}
	switch document.AuthMethod {
	case "", "none":
		document.KeysURL = ""
	case "private_key_jwt":
		if !strings.HasPrefix(document.KeysURL, "https://") {
			return clientDescription{}, errors.New("it signs its requests, but has no https address in jwks_uri")
		}
	default:
		return clientDescription{}, fmt.Errorf("it wants to sign in with %q, but the gateway only supports none and private_key_jwt here", document.AuthMethod)
	}
	if len(document.GrantTypes) > 0 && !slices.Contains(document.GrantTypes, "authorization_code") ||
		len(document.ResponseTypes) > 0 && !slices.Contains(document.ResponseTypes, "code") {
		return clientDescription{}, errors.New("it does not use the authorization code flow")
	}
	// Over plain http, somebody on the network could read the code. Only the
	// computer itself is an exception.
	redirectURIs := slices.DeleteFunc(document.RedirectURIs, func(uri string) bool {
		parsed, err := url.Parse(uri)
		return err != nil || !parsed.IsAbs() || parsed.Fragment != "" || parsed.Scheme == "http" && !isLoopbackURI(uri)
	})
	if len(redirectURIs) == 0 {
		return clientDescription{}, errors.New("it has no redirect URI that is safe to use")
	}
	return clientDescription{name: clientName(document.Name, address), redirectURIs: redirectURIs, keysURL: document.KeysURL}, nil
}

// clientName removes characters that could make the approval page say something
// else, such as those that change the direction of the text.
func clientName(name, address string) string {
	printable := strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, name))
	if printable == "" {
		if parsed, err := url.Parse(address); err == nil {
			return parsed.Host
		}
	}
	if runes := []rune(printable); len(runes) > maxClientNameLen {
		return string(runes[:maxClientNameLen]) + "…"
	}
	return printable
}

// documentAge returns how long a document may be used, from its cache header.
func documentAge(cacheControl string) time.Duration {
	age := minClientDocumentAge
	for directive := range strings.SplitSeq(strings.ToLower(cacheControl), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(directive), "=")
		switch name {
		case "no-store", "no-cache":
			return minClientDocumentAge
		case "max-age":
			if seconds, err := strconv.ParseInt(strings.Trim(value, `"`), 10, 32); err == nil {
				age = time.Duration(seconds) * time.Second
			}
		}
	}
	return min(max(age, minClientDocumentAge), maxClientDocumentAge)
}

// publicTransport connects only to the public internet. It checks the address
// that it really connects to, so a changed DNS answer does not help.
func publicTransport() *http.Transport {
	dialer := &net.Dialer{
		Timeout: clientDocumentTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			target, err := netip.ParseAddrPort(address)
			if err != nil || !isPublicAddr(target.Addr()) {
				return fmt.Errorf("%w: %s", errNotPublic, address)
			}
			return nil
		},
	}
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    clientDocumentTimeout,
		MaxResponseHeaderBytes: maxClientDocumentBytes,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      true,
	}
}

var (
	// nat64 is how a network with IPv6 only reaches IPv4 addresses. The last
	// four bytes are the IPv4 address.
	nat64 = netip.MustParsePrefix("64:ff9b::/96")

	publicIPv6 = netip.MustParsePrefix("2000::/3")

	// reservedPrefixes are the special-purpose ranges of IANA that netip has no
	// method for.
	reservedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
	}
)

func isPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if nat64.Contains(addr) {
		bytes := addr.As16()
		addr = netip.AddrFrom4([4]byte(bytes[12:]))
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.Is6() && !publicIPv6.Contains(addr) {
		return false
	}
	return !slices.ContainsFunc(reservedPrefixes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) })
}
