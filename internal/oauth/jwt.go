package oauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ErrInvalidToken indicates JWT parsing, signature, or claim validation failed.
var ErrInvalidToken = errors.New("oauth: invalid access token")

// Claims are the access-token claims issued and verified by the gateway.
type Claims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Audience  string `json:"aud"`
	ExpiresAt int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	JWTID     string `json:"jti"`
	Scope     string `json:"scope"`
	AgentID   string `json:"agent_id"`
	SessionID string `json:"sid"`
	ClientID  string `json:"client_id"`
	// Confirmation binds the token to a DPoP key and/or TLS client certificate.
	Confirmation *Confirmation `json:"cnf,omitempty"`
}

// Scopes returns the space-delimited scope claim split into tokens.
func (c Claims) Scopes() []string {
	return strings.Fields(c.Scope)
}

// AccessTokenVerifier verifies a raw bearer token against an expected audience.
type AccessTokenVerifier interface {
	VerifyAccessToken(raw, expectedAudience string, now time.Time) (Claims, error)
}

// JWTManager signs and verifies Ed25519 (EdDSA) JWTs using the standard library.
type JWTManager struct {
	issuer     string
	privateKey ed25519.PrivateKey
	publicKeys []ed25519.PublicKey // also the one of privateKey
	nonceKeys  [][]byte
}

// DPoPNonceManager issues and validates short-lived server nonces for DPoP
// proofs (RFC 9449 §8/§9). Nonces are derived from the token signing keys so
// every gateway replica that accepts the same keys also accepts the nonce.
type DPoPNonceManager interface {
	DPoPNonce(now time.Time) string
	ValidDPoPNonce(nonce string, now time.Time) bool
}

const dpopNonceWindowSeconds = 60

// NewJWTManager constructs an Ed25519 JWT manager from 32-byte seeds. It signs with
// seed. It also accepts tokens that were signed with the others, so that a key can be
// replaced while tokens are in use.
func NewJWTManager(issuer string, seed []byte, others ...[]byte) (*JWTManager, error) {
	if strings.TrimSpace(issuer) == "" {
		return nil, errors.New("oauth: JWT issuer is required")
	}
	manager := &JWTManager{issuer: issuer}
	for i, seed := range append([][]byte{seed}, others...) {
		if len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("oauth: Ed25519 seed must be %d bytes", ed25519.SeedSize)
		}
		privateKey := ed25519.NewKeyFromSeed(seed)
		if i == 0 {
			manager.privateKey = privateKey
		}
		manager.publicKeys = append(manager.publicKeys, privateKey.Public().(ed25519.PublicKey))
		nonceKey := sha256.Sum256(append([]byte("mcp-oauth21-gateway:dpop-nonce:v1\x00"), seed...))
		manager.nonceKeys = append(manager.nonceKeys, nonceKey[:])
	}
	return manager, nil
}

// DPoPNonce returns a fresh opaque nonce for the current time window.
func (m *JWTManager) DPoPNonce(now time.Time) string {
	window := now.UTC().Unix() / dpopNonceWindowSeconds
	return nonceForWindow(m.nonceKeys[0], window)
}

// ValidDPoPNonce checks that a nonce was issued by this manager's signing keys
// for the current, previous or next 60-second window.
func (m *JWTManager) ValidDPoPNonce(nonce string, now time.Time) bool {
	parts := strings.Split(nonce, ".")
	if len(parts) != 2 {
		return false
	}
	window, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	current := now.UTC().Unix() / dpopNonceWindowSeconds
	if window < current-1 || window > current+1 {
		return false
	}
	got, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil || len(got) != sha256.Size {
		return false
	}
	for _, key := range m.nonceKeys {
		if hmac.Equal(got, nonceMAC(key, window)) {
			return true
		}
	}
	return false
}

func nonceForWindow(key []byte, window int64) string {
	return strconv.FormatInt(window, 10) + "." + base64.RawURLEncoding.EncodeToString(nonceMAC(key, window))
}

func nonceMAC(key []byte, window int64) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(mac, "dpop-nonce:%d", window)
	return mac.Sum(nil)
}

// Issuer returns the configured token issuer.
func (m *JWTManager) Issuer() string {
	return m.issuer
}

// SignAccessToken signs claims with EdDSA. The header is fixed to alg=EdDSA,
// typ=JWT.
func (m *JWTManager) SignAccessToken(claims Claims) (string, error) {
	headerJSON := []byte(`{"alg":"EdDSA","typ":"JWT"}`)
	header := base64.RawURLEncoding.EncodeToString(headerJSON)

	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("oauth: marshal JWT claims: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := header + "." + payload
	signature := ed25519.Sign(m.privateKey, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

// VerifyAccessToken verifies signature, header, issuer, audience, timestamps,
// and required bound-agent claims.
func (m *JWTManager) VerifyAccessToken(raw, expectedAudience string, now time.Time) (Claims, error) {
	if strings.TrimSpace(expectedAudience) == "" {
		return Claims{}, fmt.Errorf("%w: expected audience is required", ErrInvalidToken)
	}
	claims, err := m.parseVerified(raw)
	if err != nil {
		return Claims{}, err
	}
	if claims.Audience != expectedAudience {
		return Claims{}, fmt.Errorf("%w: audience mismatch", ErrInvalidToken)
	}
	if claims.ExpiresAt <= now.Unix() {
		return Claims{}, fmt.Errorf("%w: token expired", ErrInvalidToken)
	}
	if claims.IssuedAt > now.Add(time.Minute).Unix() {
		return Claims{}, fmt.Errorf("%w: token issued in the future", ErrInvalidToken)
	}
	return claims, nil
}

// ParseAccessToken verifies the header, signature, issuer, and required claim
// presence while ignoring expiration. It is used for revocation lookups only.
func (m *JWTManager) ParseAccessToken(raw string) (Claims, error) {
	return m.parseVerified(raw)
}

func (m *JWTManager) parseVerified(raw string) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Claims{}, fmt.Errorf("%w: malformed JWT", ErrInvalidToken)
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: malformed header encoding", ErrInvalidToken)
	}
	var header struct {
		Algorithm string `json:"alg"`
		Type      string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return Claims{}, fmt.Errorf("%w: malformed header", ErrInvalidToken)
	}
	if header.Algorithm != "EdDSA" {
		return Claims{}, fmt.Errorf("%w: unsupported algorithm", ErrInvalidToken)
	}
	if header.Type != "JWT" {
		return Claims{}, fmt.Errorf("%w: unsupported token type", ErrInvalidToken)
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(signature) != ed25519.SignatureSize {
		return Claims{}, fmt.Errorf("%w: malformed signature", ErrInvalidToken)
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !slices.ContainsFunc(m.publicKeys, func(key ed25519.PublicKey) bool {
		return ed25519.Verify(key, signingInput, signature)
	}) {
		return Claims{}, fmt.Errorf("%w: signature verification failed", ErrInvalidToken)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Claims{}, fmt.Errorf("%w: malformed payload encoding", ErrInvalidToken)
	}
	decoder := json.NewDecoder(bytes.NewReader(payloadBytes))
	decoder.DisallowUnknownFields()
	var claims Claims
	if err := decoder.Decode(&claims); err != nil {
		return Claims{}, fmt.Errorf("%w: malformed claims", ErrInvalidToken)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return Claims{}, fmt.Errorf("%w: trailing payload data", ErrInvalidToken)
	}

	if claims.Issuer != m.issuer {
		return Claims{}, fmt.Errorf("%w: issuer mismatch", ErrInvalidToken)
	}
	if claims.Subject == "" || claims.Audience == "" || claims.AgentID == "" ||
		claims.JWTID == "" || claims.SessionID == "" || claims.ClientID == "" ||
		strings.TrimSpace(claims.Scope) == "" {
		return Claims{}, fmt.Errorf("%w: missing required claim", ErrInvalidToken)
	}
	if claims.IssuedAt <= 0 || claims.ExpiresAt <= claims.IssuedAt {
		return Claims{}, fmt.Errorf("%w: invalid token timestamps", ErrInvalidToken)
	}
	if claims.Confirmation != nil {
		if claims.Confirmation.JKT == "" && claims.Confirmation.X5TS256 == "" {
			return Claims{}, fmt.Errorf("%w: empty token confirmation", ErrInvalidToken)
		}
		if claims.Confirmation.JKT != "" && !validThumbprint(claims.Confirmation.JKT) {
			return Claims{}, fmt.Errorf("%w: invalid DPoP confirmation", ErrInvalidToken)
		}
		if claims.Confirmation.X5TS256 != "" && !validThumbprint(claims.Confirmation.X5TS256) {
			return Claims{}, fmt.Errorf("%w: invalid certificate confirmation", ErrInvalidToken)
		}
	}
	return claims, nil
}
