package oauth

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	// DPoPHeader is the HTTP header that carries a DPoP proof (RFC 9449).
	DPoPHeader = "DPoP"
	// dpopProofType is the required typ header of a DPoP proof JWT.
	dpopProofType = "dpop+jwt"
	// dpopMaxProofBytes bounds the work spent on a client-supplied proof.
	dpopMaxProofBytes = 16 << 10
	// dpopMaxAge is how far a proof's iat may be from the server clock.
	dpopMaxAge = 60 * time.Second
)

var (
	// ErrInvalidDPoPProof marks a missing, malformed or mismatched DPoP proof.
	ErrInvalidDPoPProof = errors.New("oauth: invalid DPoP proof")

	// dpopAlgorithms are the asymmetric JWS algorithms accepted for DPoP
	// proofs. Symmetric algorithms and "none" are never accepted.
	dpopAlgorithms = []jose.SignatureAlgorithm{
		jose.ES256, jose.ES384, jose.ES512,
		jose.PS256, jose.PS384, jose.PS512,
		jose.RS256, jose.RS384, jose.RS512,
		jose.EdDSA,
	}

	dpopAlgorithmNames = []string{
		"ES256", "ES384", "ES512",
		"PS256", "PS384", "PS512",
		"RS256", "RS384", "RS512",
		"EdDSA",
	}
)

// DPoPSigningAlgorithms returns the supported DPoP proof signing algorithms
// for authorization server metadata.
func DPoPSigningAlgorithms() []string {
	return append([]string(nil), dpopAlgorithmNames...)
}

// DPoPProof is a verified DPoP proof. It contains no secret material.
type DPoPProof struct {
	// JKT is the base64url SHA-256 JWK thumbprint of the proof key.
	JKT      string
	JTI      string
	HTM      string
	HTU      string
	IssuedAt time.Time
	Nonce    string
	ATH      string
}

func invalidDPoP(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalidDPoPProof, reason)
}

// VerifyDPoPProof verifies a DPoP proof for an HTTP method and target URI.
// It checks the protected header, embedded public JWK, signature, typ, htm,
// htu, iat and jti. Replay protection is the caller's responsibility (see
// consumeProof) so that it can use shared storage.
func VerifyDPoPProof(raw, method, expectedURI string, now time.Time) (DPoPProof, error) {
	if strings.TrimSpace(raw) == "" {
		return DPoPProof{}, invalidDPoP("proof is missing")
	}
	if len(raw) > dpopMaxProofBytes {
		return DPoPProof{}, invalidDPoP("proof is too large")
	}

	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return DPoPProof{}, invalidDPoP("proof is not a compact JWS")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return DPoPProof{}, invalidDPoP("header is not base64url")
	}
	var header map[string]json.RawMessage
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return DPoPProof{}, invalidDPoP("header is not JSON")
	}
	for name := range header {
		switch name {
		case "typ", "alg", "jwk":
		default:
			return DPoPProof{}, invalidDPoP("header has an unsupported parameter")
		}
	}
	var typ, alg string
	if err := unmarshalHeaderField(header, "typ", &typ); err != nil || !strings.EqualFold(typ, dpopProofType) {
		return DPoPProof{}, invalidDPoP("typ must be dpop+jwt")
	}
	if err := unmarshalHeaderField(header, "alg", &alg); err != nil || alg == "" {
		return DPoPProof{}, invalidDPoP("alg is required")
	}
	if !allowedDPoPAlgorithm(alg) {
		return DPoPProof{}, invalidDPoP("alg is not supported")
	}
	if _, ok := header["jwk"]; !ok {
		return DPoPProof{}, invalidDPoP("jwk is required")
	}

	jws, err := jose.ParseSignedCompact(raw, dpopAlgorithms)
	if err != nil {
		return DPoPProof{}, invalidDPoP("proof is malformed")
	}
	if len(jws.Signatures) != 1 {
		return DPoPProof{}, invalidDPoP("proof must have one signature")
	}
	signature := jws.Signatures[0]
	jwk := signature.Protected.JSONWebKey
	if jwk == nil || jwk.Key == nil || !jwk.Valid() || !jwk.IsPublic() {
		return DPoPProof{}, invalidDPoP("jwk must be a valid public key")
	}
	if jwk.Use != "" && jwk.Use != "sig" {
		return DPoPProof{}, invalidDPoP("jwk use must be sig")
	}
	if jwk.Algorithm != "" && jwk.Algorithm != alg {
		return DPoPProof{}, invalidDPoP("jwk alg does not match header alg")
	}
	payload, err := jws.Verify(jwk.Key)
	if err != nil {
		return DPoPProof{}, invalidDPoP("signature verification failed")
	}
	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil || len(thumbprint) != sha256.Size {
		return DPoPProof{}, invalidDPoP("cannot compute key thumbprint")
	}

	var claims struct {
		JTI   string `json:"jti"`
		HTM   string `json:"htm"`
		HTU   string `json:"htu"`
		IAT   int64  `json:"iat"`
		Nonce string `json:"nonce"`
		ATH   string `json:"ath"`
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&claims); err != nil {
		return DPoPProof{}, invalidDPoP("claims are malformed")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return DPoPProof{}, invalidDPoP("claims have trailing data")
	}
	if claims.JTI == "" || len(claims.JTI) > 256 {
		return DPoPProof{}, invalidDPoP("jti is required")
	}
	if claims.HTM == "" || claims.HTM != method {
		return DPoPProof{}, invalidDPoP("htm does not match the request method")
	}
	if claims.HTU == "" || !dpopHTUMatches(claims.HTU, expectedURI) {
		return DPoPProof{}, invalidDPoP("htu does not match the request URI")
	}
	if claims.IAT <= 0 {
		return DPoPProof{}, invalidDPoP("iat is required")
	}
	issuedAt := time.Unix(claims.IAT, 0).UTC()
	if issuedAt.After(now.Add(dpopMaxAge)) || issuedAt.Before(now.Add(-dpopMaxAge)) {
		return DPoPProof{}, invalidDPoP("iat is outside the allowed window")
	}

	return DPoPProof{
		JKT:      base64.RawURLEncoding.EncodeToString(thumbprint),
		JTI:      claims.JTI,
		HTM:      claims.HTM,
		HTU:      claims.HTU,
		IssuedAt: issuedAt,
		Nonce:    claims.Nonce,
		ATH:      claims.ATH,
	}, nil
}

// VerifyAccessTokenDPoP verifies a proof for a protected resource request and
// checks the ath claim against the presented access token (RFC 9449 §4.2).
func VerifyAccessTokenDPoP(raw, method, expectedURI, accessToken string, now time.Time) (DPoPProof, error) {
	proof, err := VerifyDPoPProof(raw, method, expectedURI, now)
	if err != nil {
		return DPoPProof{}, err
	}
	if proof.ATH == "" {
		return DPoPProof{}, invalidDPoP("ath is required for a protected resource request")
	}
	hash := sha256.Sum256([]byte(accessToken))
	want := base64.RawURLEncoding.EncodeToString(hash[:])
	if proof.ATH != want {
		return DPoPProof{}, invalidDPoP("ath does not match the access token")
	}
	return proof, nil
}

// DPoPReplayHash returns the key used to remember a proof in shared storage.
// The key is scoped to the proof key so two clients cannot collide by jti.
func DPoPReplayHash(jkt, jti string) []byte {
	hash := sha256.Sum256([]byte("dpop-proof\x00" + jkt + "\x00" + jti))
	return hash[:]
}

func unmarshalHeaderField(header map[string]json.RawMessage, name string, target *string) error {
	raw, ok := header[name]
	if !ok {
		return errors.New("missing header parameter")
	}
	return json.Unmarshal(raw, target)
}

func allowedDPoPAlgorithm(alg string) bool {
	for _, candidate := range dpopAlgorithmNames {
		if alg == candidate {
			return true
		}
	}
	return false
}

// dpopHTUMatches compares a proof's htu with the configured target URI,
// ignoring case in scheme/host and default ports, and requiring the exact path.
func dpopHTUMatches(htu, expected string) bool {
	proof, err := url.Parse(htu)
	if err != nil || proof.User != nil || proof.Opaque != "" || proof.Fragment != "" || proof.RawQuery != "" {
		return false
	}
	target, err := url.Parse(expected)
	if err != nil || target.User != nil || target.Opaque != "" || target.Fragment != "" || target.RawQuery != "" {
		return false
	}
	if proof.Scheme == "" || proof.Host == "" || target.Scheme == "" || target.Host == "" {
		return false
	}
	if !strings.EqualFold(proof.Scheme, target.Scheme) || !strings.EqualFold(proof.Hostname(), target.Hostname()) {
		return false
	}
	if normalizedPort(proof) != normalizedPort(target) {
		return false
	}
	return urlPath(proof) == urlPath(target)
}

func normalizedPort(u *url.URL) string {
	port := u.Port()
	if (strings.EqualFold(u.Scheme, "https") && port == "443") || (strings.EqualFold(u.Scheme, "http") && port == "80") {
		return ""
	}
	return port
}

func urlPath(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		return "/"
	}
	return path
}
