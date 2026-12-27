package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	// After this time, the gateway looks whether a key was withdrawn.
	maxKeyAge = time.Hour
	// Statements with an unknown key make the gateway look for new ones, but not more
	// often than this, so that they cannot turn into many requests to another host.
	keyRetry    = 5 * time.Second
	maxKeyBytes = 256 << 10

	// clockSkew is how far the clock of whoever signed a statement may be off.
	clockSkew = time.Minute
	// maxStatementLife limits how long a stolen statement could be useful, and how
	// long the gateway has to remember that it was used.
	maxStatementLife = time.Hour
)

var (
	errKeysUnavailable = errors.New("the public keys could not be loaded")
	errBadSignature    = errors.New("its signature is not from a key of the issuer")

	// These two are what the specification asks for. HS256 must never be among them,
	// because then the public key would be the secret.
	statementAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.RS256}
)

// remoteKeys are the public keys that an identity provider or a client publishes.
type remoteKeys struct {
	http *http.Client
	now  func() time.Time
	// address finds out where the keys are.
	address func(ctx context.Context) (string, error)

	mu      sync.Mutex
	keys    []jose.JSONWebKey
	loaded  time.Time
	err     error // of the last attempt
	retryAt time.Time
}

// signedStatement is a JWT. Its claims are only an allegation until remoteKeys.verify
// returns the content.
type signedStatement struct {
	jws     *jose.JSONWebSignature
	typ     string
	alleged jwt.Claims
}

func parseStatement(raw string) (signedStatement, error) {
	jws, err := jose.ParseSignedCompact(raw, statementAlgorithms)
	if err != nil {
		return signedStatement{}, errors.New("it is not a JWT that is signed with ES256 or RS256")
	}
	statement := signedStatement{jws: jws}
	statement.typ, _ = jws.Signatures[0].Protected.ExtraHeaders[jose.HeaderType].(string)
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &statement.alleged); err != nil {
		return signedStatement{}, errors.New("its content is malformed")
	}
	return statement, nil
}

// verify returns the content of a statement if one of the keys fits.
func (k *remoteKeys) verify(ctx context.Context, statement signedStatement) ([]byte, error) {
	keyID := statement.jws.Signatures[0].Protected.KeyID
	// The second time, there may be a new key.
	for _, reload := range []bool{false, true} {
		keys, err := k.load(ctx, reload)
		for _, key := range keys {
			if key.Use == "enc" || keyID != "" && key.KeyID != keyID {
				continue
			}
			if payload, err := statement.jws.Verify(key); err == nil {
				return payload, nil
			}
		}
		if reload && err != nil {
			return nil, fmt.Errorf("%w: %w", errKeysUnavailable, err)
		}
	}
	return nil, errBadSignature
}

// load returns the keys, and the error of the last attempt to load them. The old ones stay
// valid if that failed.
func (k *remoteKeys) load(ctx context.Context, reload bool) ([]jose.JSONWebKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	now := k.now()
	if (reload || now.Sub(k.loaded) >= maxKeyAge) && !now.Before(k.retryAt) {
		// Others wait for the result too, so it must not depend on this request.
		var keys []jose.JSONWebKey
		if keys, k.err = k.fetch(context.WithoutCancel(ctx)); k.err == nil {
			k.keys, k.loaded = keys, now
		}
		k.retryAt = k.now().Add(keyRetry)
	}
	return k.keys, k.err
}

func (k *remoteKeys) fetch(ctx context.Context) ([]jose.JSONWebKey, error) {
	address, err := k.address(ctx)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := fetchJSON(ctx, k.http, address, &set); err != nil {
		return nil, err
	}
	var keys []jose.JSONWebKey
	for _, raw := range set.Keys {
		// Some have a type that the gateway does not know, which is no reason to
		// refuse the others.
		var key jose.JSONWebKey
		if err := key.UnmarshalJSON(raw); err == nil && key.IsPublic() {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%s has no public key", address)
	}
	return keys, nil
}

// issuerKeys finds the keys of an identity provider through its discovery document. Not
// every issuer of statements is a complete OpenID Connect provider.
func issuerKeys(client *http.Client, issuer string, now func() time.Time) *remoteKeys {
	return &remoteKeys{http: client, now: now, address: func(ctx context.Context) (string, error) {
		var document struct {
			Issuer  string `json:"issuer"`
			KeysURL string `json:"jwks_uri"`
		}
		address := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
		if err := fetchJSON(ctx, client, address, &document); err != nil {
			return "", err
		}
		if document.Issuer != issuer {
			return "", fmt.Errorf("%s says that the issuer is %q, not %q", address, document.Issuer, issuer)
		}
		if !strings.HasPrefix(document.KeysURL, "https://") && !strings.HasPrefix(issuer, "http://") {
			return "", fmt.Errorf("%s has no https address for the keys", address)
		}
		return document.KeysURL, nil
	}}
}

func fetchJSON(ctx context.Context, client *http.Client, address string, target any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered HTTP %d", address, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKeyBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxKeyBytes {
		return fmt.Errorf("%s has more than %d bytes", address, maxKeyBytes)
	}
	if err := json.Unmarshal(body, target); err != nil {
		return fmt.Errorf("%s: %w", address, err)
	}
	return nil
}

// checkLifetime applies the rules that all signed statements have in common.
func checkLifetime(claims jwt.Claims, now time.Time) error {
	switch {
	case claims.Expiry == nil || claims.IssuedAt == nil:
		return errors.New("it does not say when it was issued and when it expires")
	case !now.Before(claims.Expiry.Time().Add(clockSkew)):
		return errors.New("it has expired")
	case claims.IssuedAt.Time().After(now.Add(clockSkew)),
		claims.NotBefore != nil && claims.NotBefore.Time().After(now.Add(clockSkew)):
		return errors.New("it is not valid yet; compare the clocks")
	case claims.Expiry.Time().Sub(claims.IssuedAt.Time()) > maxStatementLife:
		return fmt.Errorf("it is valid for longer than %s", maxStatementLife)
	case claims.ID == "":
		return errors.New("it has no jti, so the gateway cannot tell whether it was used before")
	}
	return nil
}
