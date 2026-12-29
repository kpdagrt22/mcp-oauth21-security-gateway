package oauth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

type testDPoPKey struct {
	alg     jose.SignatureAlgorithm
	private any
	public  any
	jkt     string
}

func newTestDPoPKey(t *testing.T, alg jose.SignatureAlgorithm) testDPoPKey {
	t.Helper()
	var privateKey, publicKey any
	switch alg {
	case jose.ES256:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		privateKey, publicKey = key, &key.PublicKey
	case jose.EdDSA:
		public, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		privateKey, publicKey = private, public
	case jose.RS256, jose.PS256:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		privateKey, publicKey = key, &key.PublicKey
	default:
		t.Fatalf("unsupported test DPoP algorithm %s", alg)
	}
	jwk := jose.JSONWebKey{Key: publicKey}
	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return testDPoPKey{alg: alg, private: privateKey, public: publicKey, jkt: base64.RawURLEncoding.EncodeToString(thumbprint)}
}

func (k testDPoPKey) proofCustom(t *testing.T, typ string, includeJWK bool, claims map[string]any, extraHeader map[string]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ))
	for name, value := range extraHeader {
		opts = opts.WithHeader(jose.HeaderKey(name), value)
	}
	if includeJWK {
		opts = opts.WithHeader("jwk", jose.JSONWebKey{Key: k.public})
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: k.alg, Key: k.private}, opts)
	if err != nil {
		t.Fatalf("NewSigner() error = %v", err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	object, err := signer.Sign(payload)
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	compact, err := object.CompactSerialize()
	if err != nil {
		t.Fatalf("CompactSerialize() error = %v", err)
	}
	return compact
}

func (k testDPoPKey) proof(t *testing.T, method, htu string, iat time.Time, jti string, extra map[string]any) string {
	t.Helper()
	claims := map[string]any{"jti": jti, "htm": method, "htu": htu, "iat": iat.Unix()}
	for name, value := range extra {
		claims[name] = value
	}
	return k.proofCustom(t, dpopProofType, true, claims, nil)
}

func TestVerifyDPoPProof(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	tokenURL := testIssuer + "/oauth/token"
	for _, alg := range []jose.SignatureAlgorithm{jose.ES256, jose.EdDSA, jose.RS256, jose.PS256} {
		key := newTestDPoPKey(t, alg)
		proof := key.proof(t, http.MethodPost, tokenURL, now, "jti-valid", nil)
		got, err := VerifyDPoPProof(proof, http.MethodPost, tokenURL, now)
		if err != nil {
			t.Fatalf("%s: VerifyDPoPProof() error = %v", alg, err)
		}
		if got.JKT != key.jkt || got.JTI != "jti-valid" || got.HTM != http.MethodPost || got.HTU != tokenURL || !got.IssuedAt.Equal(now) {
			t.Errorf("%s: proof = %+v", alg, got)
		}
	}

	key := newTestDPoPKey(t, jose.ES256)
	valid := key.proof(t, http.MethodPost, tokenURL, now, "jti-1", nil)

	tests := []struct {
		name        string
		raw         string
		method, uri string
		now         time.Time
	}{
		{name: "empty", raw: "", method: http.MethodPost, uri: tokenURL, now: now},
		{name: "oversized", raw: strings.Repeat("a", dpopMaxProofBytes+1), method: http.MethodPost, uri: tokenURL, now: now},
		{name: "not compact", raw: "a.b", method: http.MethodPost, uri: tokenURL, now: now},
		{name: "wrong typ", raw: key.proofCustom(t, "JWT", true, map[string]any{"jti": "j", "htm": "POST", "htu": tokenURL, "iat": now.Unix()}, nil), method: http.MethodPost, uri: tokenURL, now: now},
		{name: "missing jwk", raw: key.proofCustom(t, dpopProofType, false, map[string]any{"jti": "j", "htm": "POST", "htu": tokenURL, "iat": now.Unix()}, nil), method: http.MethodPost, uri: tokenURL, now: now},
		{name: "extra header parameter", raw: key.proofCustom(t, dpopProofType, true, map[string]any{"jti": "j", "htm": "POST", "htu": tokenURL, "iat": now.Unix()}, map[string]any{"kid": "k"}), method: http.MethodPost, uri: tokenURL, now: now},
		{name: "wrong method", raw: key.proof(t, http.MethodGet, tokenURL, now, "jti-2", nil), method: http.MethodPost, uri: tokenURL, now: now},
		{name: "wrong uri", raw: key.proof(t, http.MethodPost, testIssuer+"/other", now, "jti-3", nil), method: http.MethodPost, uri: tokenURL, now: now},
		{name: "uri with query", raw: key.proof(t, http.MethodPost, tokenURL+"?x=1", now, "jti-4", nil), method: http.MethodPost, uri: tokenURL, now: now},
		{name: "missing jti", raw: key.proofCustom(t, dpopProofType, true, map[string]any{"htm": "POST", "htu": tokenURL, "iat": now.Unix()}, nil), method: http.MethodPost, uri: tokenURL, now: now},
		{name: "old iat", raw: key.proof(t, http.MethodPost, tokenURL, now.Add(-2*dpopMaxAge), "jti-6", nil), method: http.MethodPost, uri: tokenURL, now: now},
		{name: "future iat", raw: key.proof(t, http.MethodPost, tokenURL, now.Add(2*dpopMaxAge), "jti-7", nil), method: http.MethodPost, uri: tokenURL, now: now},
		{name: "unknown claim", raw: key.proof(t, http.MethodPost, tokenURL, now, "jti-8", map[string]any{"extra": true}), method: http.MethodPost, uri: tokenURL, now: now},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := VerifyDPoPProof(test.raw, test.method, test.uri, test.now); !errors.Is(err, ErrInvalidDPoPProof) {
				t.Fatalf("VerifyDPoPProof() error = %v, want ErrInvalidDPoPProof", err)
			}
		})
	}

	if _, err := VerifyDPoPProof(tamperCompactSignature(valid), http.MethodPost, tokenURL, now); !errors.Is(err, ErrInvalidDPoPProof) {
		t.Errorf("tampered proof error = %v, want ErrInvalidDPoPProof", err)
	}

	algNone := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"dpop+jwt","jwk":{}}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"jti":"j","htm":"POST","htu":"`+tokenURL+`","iat":`)) + "."
	if _, err := VerifyDPoPProof(algNone, http.MethodPost, tokenURL, now); !errors.Is(err, ErrInvalidDPoPProof) {
		t.Errorf("alg none proof error = %v, want ErrInvalidDPoPProof", err)
	}
	// A proof for an expected URI with a default port or upper-case host still matches.
	proof := key.proof(t, http.MethodPost, "HTTPS://GATEWAY.EXAMPLE.TEST:443/oauth/token", now, "jti-normalized", nil)
	if _, err := VerifyDPoPProof(proof, http.MethodPost, "https://gateway.example.test/oauth/token", now); err != nil {
		t.Errorf("normalized URI error = %v", err)
	}
}

func TestVerifyAccessTokenDPoPRequiresATH(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	key := newTestDPoPKey(t, jose.ES256)
	audience := testAudience
	accessToken := "header.payload.signature"
	athBytes := sha256Bytes(accessToken)
	valid := key.proof(t, http.MethodPost, audience, now, "jti-ath", map[string]any{"ath": base64.RawURLEncoding.EncodeToString(athBytes)})
	if _, err := VerifyAccessTokenDPoP(valid, http.MethodPost, audience, accessToken, now); err != nil {
		t.Fatalf("VerifyAccessTokenDPoP() error = %v", err)
	}

	for name, proof := range map[string]string{
		"missing ath": key.proof(t, http.MethodPost, audience, now, "jti-no-ath", nil),
		"wrong ath":   key.proof(t, http.MethodPost, audience, now, "jti-wrong-ath", map[string]any{"ath": base64.RawURLEncoding.EncodeToString(sha256Bytes("other-token"))}),
	} {
		if _, err := VerifyAccessTokenDPoP(proof, http.MethodPost, audience, accessToken, now); !errors.Is(err, ErrInvalidDPoPProof) {
			t.Errorf("%s: error = %v, want ErrInvalidDPoPProof", name, err)
		}
	}
}

func sha256Bytes(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}

// tamperCompactSignature changes a significant base64url character in the
// signature segment so the decoded signature bytes differ.
func tamperCompactSignature(compact string) string {
	parts := strings.Split(compact, ".")
	signature := []byte(parts[2])
	index := len(signature) / 2
	if signature[index] == 'A' {
		signature[index] = 'B'
	} else {
		signature[index] = 'A'
	}
	return parts[0] + "." + parts[1] + "." + string(signature)
}

func TestAuthorizationCodeDPoPFlow(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	key := newTestDPoPKey(t, jose.ES256)
	now := env.now
	tokenURL := testIssuer + "/oauth/token"

	// Authorization request bound to the DPoP key.
	req := validAuthorizeRequest()
	req.DPoPJKT = key.jkt
	result := mustAuthorize(t, env, req)
	exchange := exchangeRequest(result.Code)
	exchange.DPoPProof = key.proof(t, http.MethodPost, tokenURL, now, "token-1", nil)
	response, err := env.svc.Token(context.Background(), exchange)
	if err != nil {
		t.Fatalf("Token() error = %v", err)
	}
	if response.TokenType != "DPoP" {
		t.Fatalf("TokenType = %q, want DPoP", response.TokenType)
	}
	claims, err := env.jwt.VerifyAccessToken(response.AccessToken, testAudience, now)
	if err != nil {
		t.Fatalf("VerifyAccessToken() error = %v", err)
	}
	if claims.Confirmation == nil || claims.Confirmation.JKT != key.jkt || claims.Confirmation.X5TS256 != "" {
		t.Fatalf("Confirmation = %+v, want jkt %q", claims.Confirmation, key.jkt)
	}
	refreshRecord, err := env.store.GetRefreshToken(context.Background(), hashOpaqueToken(response.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	if refreshRecord.DPoPJKT != key.jkt || refreshRecord.CertThumbprint != "" {
		t.Fatalf("refresh bindings = %q/%q, want %q/empty", refreshRecord.DPoPJKT, refreshRecord.CertThumbprint, key.jkt)
	}

	// Refresh without a proof is rejected; wrong key is rejected; right key works.
	refresh := refreshRequest(response.RefreshToken)
	if _, err := env.svc.Token(context.Background(), refresh); err == nil {
		t.Fatal("refresh without DPoP proof error = nil")
	} else {
		requireOAuthError(t, err, "invalid_dpop_proof")
	}
	wrongKey := newTestDPoPKey(t, jose.ES256)
	refresh.DPoPProof = wrongKey.proof(t, http.MethodPost, tokenURL, now, "refresh-wrong", nil)
	_, err = env.svc.Token(context.Background(), refresh)
	requireOAuthError(t, err, "invalid_dpop_proof")

	refresh.DPoPProof = key.proof(t, http.MethodPost, tokenURL, now, "refresh-1", nil)
	rotated, err := env.svc.Token(context.Background(), refresh)
	if err != nil {
		t.Fatalf("refresh with matching DPoP key error = %v", err)
	}
	if rotated.TokenType != "DPoP" {
		t.Fatalf("rotated TokenType = %q, want DPoP", rotated.TokenType)
	}
	rotatedClaims, err := env.jwt.VerifyAccessToken(rotated.AccessToken, testAudience, now)
	if err != nil || rotatedClaims.Confirmation == nil || rotatedClaims.Confirmation.JKT != key.jkt {
		t.Fatalf("rotated claims = %+v, %v", rotatedClaims, err)
	}
	rotatedRecord, err := env.store.GetRefreshToken(context.Background(), hashOpaqueToken(rotated.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	if rotatedRecord.DPoPJKT != key.jkt {
		t.Fatalf("rotated refresh binding = %q, want %q", rotatedRecord.DPoPJKT, key.jkt)
	}

	// Reusing a proof jti is rejected.
	replayReq := validAuthorizeRequest()
	replayResult := mustAuthorize(t, env, replayReq)
	replayed := exchangeRequest(replayResult.Code)
	replayed.DPoPProof = exchange.DPoPProof
	_, err = env.svc.Token(context.Background(), replayed)
	requireOAuthError(t, err, "invalid_dpop_proof")

	// A code bound to a key cannot be exchanged without the matching proof.
	boundReq := validAuthorizeRequest()
	boundReq.DPoPJKT = key.jkt
	boundResult := mustAuthorize(t, env, boundReq)
	boundExchange := exchangeRequest(boundResult.Code)
	_, err = env.svc.Token(context.Background(), boundExchange)
	requireOAuthError(t, err, "invalid_dpop_proof")
	boundExchange.DPoPProof = wrongKey.proof(t, http.MethodPost, tokenURL, now, "bound-wrong", nil)
	_, err = env.svc.Token(context.Background(), boundExchange)
	requireOAuthError(t, err, "invalid_dpop_proof")
	boundExchange.DPoPProof = key.proof(t, http.MethodPost, tokenURL, now, "bound-right", nil)
	if _, err := env.svc.Token(context.Background(), boundExchange); err != nil {
		t.Fatalf("bound code with matching proof error = %v", err)
	}

	// Invalid dpop_jkt is rejected at authorization.
	invalidReq := validAuthorizeRequest()
	invalidReq.DPoPJKT = "short"
	_, err = env.svc.Authorize(context.Background(), invalidReq)
	requireOAuthError(t, err, "invalid_request")
}

func TestDPoPRequirementConfiguration(t *testing.T) {
	t.Parallel()
	key := newTestDPoPKey(t, jose.ES256)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	tokenURL := testIssuer + "/oauth/token"

	t.Run("client requirement", func(t *testing.T) {
		t.Parallel()
		client := defaultClient()
		client.RequireDPoP = true
		env := newTestEnvWithClient(t, client)
		result := mustAuthorize(t, env, validAuthorizeRequest())
		exchange := exchangeRequest(result.Code)
		_, err := env.svc.Token(context.Background(), exchange)
		requireOAuthError(t, err, "invalid_dpop_proof")
		exchange.DPoPProof = key.proof(t, http.MethodPost, tokenURL, now, "client-req", nil)
		response, err := env.svc.Token(context.Background(), exchange)
		if err != nil || response.TokenType != "DPoP" {
			t.Fatalf("Token() = %+v, %v", response, err)
		}
	})

	t.Run("resource requirement", func(t *testing.T) {
		t.Parallel()
		env := newTestEnv(t)
		resource := env.svc.resources[testAudience]
		resource.RequireDPoP = true
		env.svc.resources[testAudience] = resource
		result := mustAuthorize(t, env, validAuthorizeRequest())
		exchange := exchangeRequest(result.Code)
		_, err := env.svc.Token(context.Background(), exchange)
		requireOAuthError(t, err, "invalid_dpop_proof")
		exchange.DPoPProof = key.proof(t, http.MethodPost, tokenURL, now, "resource-req", nil)
		response, err := env.svc.Token(context.Background(), exchange)
		if err != nil || response.TokenType != "DPoP" {
			t.Fatalf("Token() = %+v, %v", response, err)
		}
	})

	t.Run("service requirement", func(t *testing.T) {
		t.Parallel()
		env := newTestEnv(t)
		env.svc.cfg.RequireDPoP = true
		result := mustAuthorize(t, env, validAuthorizeRequest())
		exchange := exchangeRequest(result.Code)
		_, err := env.svc.Token(context.Background(), exchange)
		requireOAuthError(t, err, "invalid_dpop_proof")
		exchange.DPoPProof = key.proof(t, http.MethodPost, tokenURL, now, "service-req", nil)
		response, err := env.svc.Token(context.Background(), exchange)
		if err != nil || response.TokenType != "DPoP" {
			t.Fatalf("Token() = %+v, %v", response, err)
		}
	})
}

func TestJWTManagerDPoPNonce(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	manager := newTestJWTManager(t)
	nonce := manager.DPoPNonce(now)
	if nonce == "" || !manager.ValidDPoPNonce(nonce, now) {
		t.Fatalf("DPoPNonce() = %q, not valid now", nonce)
	}
	if !manager.ValidDPoPNonce(nonce, now.Add(60*time.Second)) {
		t.Error("nonce must be valid in the next window")
	}
	if manager.ValidDPoPNonce(nonce, now.Add(3*time.Minute)) {
		t.Error("nonce accepted long after issuance")
	}
	if manager.ValidDPoPNonce("", now) || manager.ValidDPoPNonce("bad", now) {
		t.Error("malformed nonce accepted")
	}
	tampered := []byte(nonce)
	index := strings.IndexByte(nonce, '.') + 3
	if tampered[index] == 'A' {
		tampered[index] = 'B'
	} else {
		tampered[index] = 'A'
	}
	if manager.ValidDPoPNonce(string(tampered), now) {
		t.Error("tampered nonce accepted")
	}
	other := newTestJWTManagerWithSeed(t, bytes.Repeat([]byte{0x6b}, ed25519.SeedSize))
	if other.ValidDPoPNonce(nonce, now) {
		t.Error("nonce from another signing key accepted")
	}
	// A gateway that still accepts the previous signing key accepts its nonce too.
	rotated := newTestJWTManagerWithSeeds(t, bytes.Repeat([]byte{0x6b}, ed25519.SeedSize), bytes.Repeat([]byte{testSeedByte}, ed25519.SeedSize))
	if !rotated.ValidDPoPNonce(nonce, now) {
		t.Error("nonce from an accepted previous key rejected")
	}
}

func newTestJWTManagerWithSeed(t *testing.T, seed []byte) *JWTManager {
	t.Helper()
	return newTestJWTManagerWithSeeds(t, seed)
}

func newTestJWTManagerWithSeeds(t *testing.T, seed []byte, others ...[]byte) *JWTManager {
	t.Helper()
	manager, err := NewJWTManager(testIssuer, seed, others...)
	if err != nil {
		t.Fatal(err)
	}
	return manager
}

func TestDPoPNonceChallengeAtTokenEndpoint(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.svc.cfg.RequireDPoPNonce = true
	key := newTestDPoPKey(t, jose.ES256)
	now := env.now
	tokenURL := testIssuer + "/oauth/token"

	code := mustAuthorize(t, env, validAuthorizeRequest()).Code
	req := exchangeRequest(code)
	req.DPoPProof = key.proof(t, http.MethodPost, tokenURL, now, "nonce-1", nil)
	_, err := env.svc.Token(context.Background(), req)
	var nonceErr *DPoPNonceError
	if !errors.As(err, &nonceErr) || nonceErr.Nonce == "" {
		t.Fatalf("Token() without nonce error = %v, want DPoPNonceError", err)
	}
	req.DPoPProof = key.proof(t, http.MethodPost, tokenURL, now, "nonce-2", map[string]any{"nonce": "wrong"})
	_, err = env.svc.Token(context.Background(), req)
	if !errors.As(err, &nonceErr) {
		t.Fatalf("Token() with wrong nonce error = %v, want DPoPNonceError", err)
	}
	req.DPoPProof = key.proof(t, http.MethodPost, tokenURL, now, "nonce-3", map[string]any{"nonce": nonceErr.Nonce})
	response, err := env.svc.Token(context.Background(), req)
	if err != nil || response.TokenType != "DPoP" {
		t.Fatalf("Token() with nonce = %+v, %v", response, err)
	}

	// The HTTP handler exposes use_dpop_nonce and DPoP-Nonce.
	mux := newTestMux(t, env)
	code = mustAuthorize(t, env, validAuthorizeRequest()).Code
	values := tokenForm(exchangeRequest(code))
	httpReq := formRequest(http.MethodPost, "/oauth/token", values)
	httpReq.Header.Set(DPoPHeader, key.proof(t, http.MethodPost, tokenURL, now, "nonce-http-1", nil))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httpReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("nonce challenge status = %d, want 400; body = %q", rec.Code, rec.Body.String())
	}
	httpNonce := rec.Header().Get("DPoP-Nonce")
	if httpNonce == "" {
		t.Fatal("DPoP-Nonce header is missing")
	}
	payload := decodeProblem(t, rec)
	if payload["error"] != "use_dpop_nonce" {
		t.Fatalf("nonce challenge payload = %v", payload)
	}
	httpReq = formRequest(http.MethodPost, "/oauth/token", values)
	httpReq.Header.Set(DPoPHeader, key.proof(t, http.MethodPost, tokenURL, now, "nonce-http-2", map[string]any{"nonce": httpNonce}))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httpReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("token with nonce status = %d, body = %q", rec.Code, rec.Body.String())
	}
}

func TestClaimsConfirmationValidation(t *testing.T) {
	t.Parallel()
	manager := newTestJWTManager(t)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	validThumb := newTestDPoPKey(t, jose.ES256).jkt

	for name, confirmation := range map[string]*Confirmation{
		"empty":          {},
		"short jkt":      {JKT: "short"},
		"bad characters": {JKT: strings.Repeat("a", 42) + "="},
		"short x5t":      {X5TS256: "short"},
	} {
		claims := testClaims(now)
		claims.Confirmation = confirmation
		token, err := manager.SignAccessToken(claims)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := manager.VerifyAccessToken(token, testAudience, now); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: VerifyAccessToken() error = %v, want ErrInvalidToken", name, err)
		}
	}
	claims := testClaims(now)
	claims.Confirmation = &Confirmation{JKT: validThumb}
	token, err := manager.SignAccessToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := manager.VerifyAccessToken(token, testAudience, now)
	if err != nil || verified.TokenBinding().DPoPJKT != validThumb {
		t.Fatalf("VerifyAccessToken() = %+v, %v", verified, err)
	}
}
