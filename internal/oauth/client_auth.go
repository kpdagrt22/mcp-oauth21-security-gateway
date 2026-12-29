package oauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
)

const clientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// ClientCredentials is what a client sends to say who it is, and to prove it.
type ClientCredentials struct {
	ID     string
	Secret string
	// Assertion is a statement that the client signed with its own key.
	Assertion     string
	AssertionType string
	// Certificate is the verified TLS client certificate, if the request used mTLS.
	Certificate *ClientCertificate
}

// clientCredentials reads the credentials from the form or from the Authorization header.
func clientCredentials(r *http.Request, form url.Values) (ClientCredentials, error) {
	credentials := ClientCredentials{
		ID:            form.Get("client_id"),
		Secret:        form.Get("client_secret"),
		Assertion:     form.Get("client_assertion"),
		AssertionType: form.Get("client_assertion_type"),
		Certificate:   VerifiedClientCertificate(r),
	}
	if user, password, ok := r.BasicAuth(); ok {
		// RFC 6749 encodes both like form fields first.
		id, idErr := url.QueryUnescape(user)
		secret, secretErr := url.QueryUnescape(password)
		if idErr != nil || secretErr != nil {
			return ClientCredentials{}, oauthError("invalid_request", "malformed Authorization header")
		}
		if credentials.ID != "" && credentials.ID != id || credentials.Secret != "" {
			return ClientCredentials{}, oauthError("invalid_request", "the Authorization header and the form must not both identify the client")
		}
		credentials.ID, credentials.Secret = id, secret
	}
	if credentials.Secret != "" && credentials.Assertion != "" {
		return ClientCredentials{}, oauthError("invalid_request", "use either a client secret or a client assertion")
	}
	return credentials, nil
}

// authenticateClient returns the ID of a client, and whether it proved who it is. Clients
// that cannot keep a secret only have an ID. One that has a secret or a key must use it.
func (s *Service) authenticateClient(ctx context.Context, credentials ClientCredentials) (clientID string, proven bool, err error) {
	if expected, ok := s.mtls.expected(credentials.ID); ok {
		if credentials.Secret != "" || credentials.Assertion != "" || credentials.AssertionType != "" {
			return "", false, oauthError("invalid_request", "use only the registered TLS client certificate to authenticate this client")
		}
		if !expected.matches(credentials.Certificate) {
			return "", false, oauthError("invalid_client", "the client certificate is missing or does not match the registered identity")
		}
		return credentials.ID, true, nil
	}
	if credentials.Assertion != "" || credentials.AssertionType != "" {
		clientID, err = s.verifyClientAssertion(ctx, credentials)
		return clientID, err == nil, err
	}
	if hashes := s.access.secretsOf(credentials.ID); len(hashes) > 0 {
		sent := sha256.Sum256([]byte(credentials.Secret))
		if !slices.ContainsFunc(hashes, func(hash []byte) bool { return subtle.ConstantTimeCompare(hash, sent[:]) == 1 }) {
			return "", false, oauthError("invalid_client", "the client secret is missing or wrong")
		}
		return credentials.ID, true, nil
	}
	// This does not load the document, so that sessions go on while the website of the
	// client is down.
	if listed, ok := s.clients.find(credentials.ID); ok {
		if known := listed.good.Load(); known != nil && known.keys != nil {
			return "", false, oauthError("invalid_client", "this client has a key, so it must send a client_assertion")
		}
	}
	return credentials.ID, false, nil
}

// verifyClientAssertion checks a statement that a client signed (private_key_jwt). Its
// document says where the public keys are.
func (s *Service) verifyClientAssertion(ctx context.Context, credentials ClientCredentials) (string, error) {
	refuse := func(why string) error { return oauthError("invalid_client", "client assertion: "+why) }
	if credentials.AssertionType != clientAssertionType {
		return "", refuse("client_assertion_type must be " + clientAssertionType)
	}
	statement, err := parseStatement(credentials.Assertion)
	if err != nil {
		return "", refuse(err.Error())
	}
	// The client may leave out client_id, because the statement has it too.
	clientID := statement.alleged.Subject
	if credentials.ID != "" && credentials.ID != clientID {
		return "", refuse("it is not from the client in client_id")
	}
	listed, ok := s.clients.find(clientID)
	if !ok {
		return "", refuse("client is not registered")
	}
	description, err := s.clients.describe(ctx, listed)
	switch {
	case errors.Is(err, errClientUnreachable):
		return "", oauthError(codeUnavailable, "the gateway cannot load the document of this client right now, try again in a moment")
	case err != nil:
		return "", refuse("the gateway cannot use this client: " + err.Error())
	case description.keys == nil:
		return "", refuse("the document of this client has no keys")
	}
	payload, err := description.keys.verify(ctx, statement)
	if errors.Is(err, errKeysUnavailable) {
		s.logger.WarnContext(ctx, "keys of a client cannot be loaded", "client_id", clientID, "error", err)
		return "", oauthError(codeUnavailable, "the gateway cannot load the keys of this client right now, try again in a moment")
	}
	if err != nil {
		return "", refuse(err.Error())
	}
	var claims jwt.Claims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", refuse("its content is malformed")
	}
	if claims.Issuer != clientID {
		return "", refuse("iss and sub must both be the client ID")
	}
	// If it was also for somebody else, they could use it here.
	metadata := s.Metadata()
	if len(claims.Audience) == 0 || slices.ContainsFunc(claims.Audience, func(audience string) bool {
		return audience != metadata.Issuer && audience != metadata.TokenEndpoint
	}) {
		return "", refuse("aud must be the issuer of this gateway")
	}
	now := s.now().UTC()
	if err := checkLifetime(claims, now); err != nil {
		return "", refuse(err.Error())
	}
	if first, err := s.useOnce(ctx, claims, now); err != nil {
		return "", err
	} else if !first {
		return "", refuse("it was used before")
	}
	return clientID, nil
}

// useOnce reports whether nobody has used a statement before. The database remembers it, so
// this also holds if the second use is at another gateway.
func (s *Service) useOnce(ctx context.Context, claims jwt.Claims, now time.Time) (bool, error) {
	id := sha256.Sum256([]byte(claims.Issuer + "\x00" + claims.ID))
	// The clocks of the gateways can differ too.
	first, err := s.store.UseOnce(ctx, id[:], claims.Expiry.Time().Add(2*clockSkew), now)
	if err != nil {
		return false, operationError("remember signed statement", err)
	}
	return first, nil
}

// signsRequests reports whether a client with this ID describes itself in a document.
func signsRequests(clientID string) bool { return strings.HasPrefix(clientID, "https://") }
