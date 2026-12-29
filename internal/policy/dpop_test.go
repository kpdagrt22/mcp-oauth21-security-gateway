package policy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/oauth"
)

type policyDPoPKey struct {
	alg     jose.SignatureAlgorithm
	private any
	public  any
	jkt     string
}

func newPolicyDPoPKey(t *testing.T, alg jose.SignatureAlgorithm) policyDPoPKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.JSONWebKey{Key: &key.PublicKey}
	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return policyDPoPKey{alg: alg, private: key, public: &key.PublicKey, jkt: base64.RawURLEncoding.EncodeToString(thumbprint)}
}

func (k policyDPoPKey) proof(t *testing.T, method, htu, accessToken string, now time.Time, jti string, mutate func(map[string]any)) string {
	t.Helper()
	claims := map[string]any{"jti": jti, "htm": method, "htu": htu, "iat": now.Unix()}
	if accessToken != "" {
		hash := sha256.Sum256([]byte(accessToken))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(hash[:])
	}
	if mutate != nil {
		mutate(claims)
	}
	opts := (&jose.SignerOptions{}).WithType("dpop+jwt").WithHeader("jwk", jose.JSONWebKey{Key: k.public})
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: k.alg, Key: k.private}, opts)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	object, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := object.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

func tamperProofSignature(compact string) string {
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

func policyTestCertificate(t *testing.T, commonName string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestAuthenticatorDPoPBoundToken(t *testing.T) {
	t.Parallel()
	auth, jwtManager, _, now := newTestAuthenticator(t)
	key := newPolicyDPoPKey(t, jose.ES256)
	claims := validClaims(now)
	claims.Confirmation = &oauth.Confirmation{JKT: key.jkt}
	token, err := jwtManager.SignAccessToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	proof := key.proof(t, http.MethodPost, testAudience, token, now, "jti-valid", nil)

	var captured Principal
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured, _ = PrincipalFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "DPoP "+token)
	req.Header.Set("DPoP", proof)
	rec := httptest.NewRecorder()
	auth.Require(next).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body = %q", rec.Code, rec.Body.String())
	}
	if captured.Claims.Confirmation == nil || captured.Claims.Confirmation.JKT != key.jkt {
		t.Fatalf("principal claims = %+v", captured.Claims)
	}

	// Replaying the same proof is rejected.
	rec = httptest.NewRecorder()
	auth.Require(next).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed proof status = %d, want 401", rec.Code)
	}
	www := rec.Header().Get("WWW-Authenticate")
	if !strings.HasPrefix(www, "DPoP ") || !strings.Contains(www, `error="invalid_dpop_proof"`) {
		t.Errorf("WWW-Authenticate = %q, want DPoP invalid_dpop_proof challenge", www)
	}
	if strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), proof) {
		t.Error("response leaked token or proof")
	}
}

func TestAuthenticatorDPoPRejectsDowngradeAndInvalidProof(t *testing.T) {
	t.Parallel()
	auth, jwtManager, _, now := newTestAuthenticator(t)
	key := newPolicyDPoPKey(t, jose.ES256)
	otherKey := newPolicyDPoPKey(t, jose.ES256)
	claims := validClaims(now)
	claims.Confirmation = &oauth.Confirmation{JKT: key.jkt}
	boundToken, err := jwtManager.SignAccessToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	unboundToken, err := jwtManager.SignAccessToken(validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	goodProof := key.proof(t, http.MethodPost, testAudience, boundToken, now, "jti-good", nil)

	makeRequest := func(scheme, token, proof string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		if scheme != "" {
			req.Header.Set("Authorization", scheme+" "+token)
		}
		if proof != "" {
			req.Header.Set("DPoP", proof)
		}
		return req
	}
	tests := []struct {
		name     string
		request  *http.Request
		dpopCode bool
	}{
		{name: "bearer downgrade of bound token", request: makeRequest("Bearer", boundToken, goodProof), dpopCode: true},
		{name: "DPoP scheme with unbound token", request: makeRequest("DPoP", unboundToken, goodProof), dpopCode: true},
		{name: "missing proof", request: makeRequest("DPoP", boundToken, ""), dpopCode: true},
		{name: "multiple proofs", request: func() *http.Request {
			req := makeRequest("DPoP", boundToken, goodProof)
			req.Header.Add("DPoP", goodProof)
			return req
		}(), dpopCode: true},
		{name: "proof from another key", request: makeRequest("DPoP", boundToken, otherKey.proof(t, http.MethodPost, testAudience, boundToken, now, "jti-other", nil)), dpopCode: true},
		{name: "wrong method", request: makeRequest("DPoP", boundToken, key.proof(t, http.MethodGet, testAudience, boundToken, now, "jti-method", nil)), dpopCode: true},
		{name: "wrong uri", request: makeRequest("DPoP", boundToken, key.proof(t, http.MethodPost, "https://other.example.test/mcp", boundToken, now, "jti-uri", nil)), dpopCode: true},
		{name: "missing ath", request: makeRequest("DPoP", boundToken, key.proof(t, http.MethodPost, testAudience, "", now, "jti-ath-missing", nil)), dpopCode: true},
		{name: "wrong ath", request: makeRequest("DPoP", boundToken, key.proof(t, http.MethodPost, testAudience, "another-token", now, "jti-ath-wrong", nil)), dpopCode: true},
		{name: "old iat", request: makeRequest("DPoP", boundToken, key.proof(t, http.MethodPost, testAudience, boundToken, now.Add(-2*time.Minute), "jti-old", nil)), dpopCode: true},
		{name: "tampered signature", request: makeRequest("DPoP", boundToken, tamperProofSignature(goodProof)), dpopCode: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			called := false
			rec := httptest.NewRecorder()
			auth.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })).ServeHTTP(rec, test.request)
			if rec.Code != http.StatusUnauthorized || called {
				t.Fatalf("status = %d, called = %v, want 401 and not called; body = %q", rec.Code, called, rec.Body.String())
			}
			www := rec.Header().Get("WWW-Authenticate")
			wantPrefix := "Bearer "
			if test.dpopCode {
				wantPrefix = "DPoP "
			}
			if !strings.HasPrefix(www, wantPrefix) || !strings.Contains(www, `error="invalid_dpop_proof"`) {
				t.Errorf("WWW-Authenticate = %q, want %s invalid_dpop_proof challenge", www, wantPrefix)
			}
			if strings.Contains(rec.Body.String(), boundToken) || strings.Contains(rec.Body.String(), goodProof) {
				t.Error("response leaked token or proof")
			}
		})
	}

	// Expired access tokens fail before proof validation with a Bearer challenge.
	expiredClaims := validClaims(now)
	expiredClaims.IssuedAt = now.Add(-10 * time.Minute).Unix()
	expiredClaims.ExpiresAt = now.Add(-time.Minute).Unix()
	expiredClaims.Confirmation = &oauth.Confirmation{JKT: key.jkt}
	expiredToken, err := jwtManager.SignAccessToken(expiredClaims)
	if err != nil {
		t.Fatal(err)
	}
	expiredProof := key.proof(t, http.MethodPost, testAudience, expiredToken, now, "jti-expired", nil)
	rec := httptest.NewRecorder()
	auth.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler called for expired token")
	})).ServeHTTP(rec, makeRequest("DPoP", expiredToken, expiredProof))
	if rec.Code != http.StatusUnauthorized || !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer ") {
		t.Fatalf("expired token response = %d, challenge = %q", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}
}

func TestAuthenticatorRequiresBinding(t *testing.T) {
	t.Parallel()
	auth, jwtManager, _, now := newTestAuthenticator(t)
	unboundToken, err := jwtManager.SignAccessToken(validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+unboundToken)
	auth.WithRequiredBinding(true, false)
	rec := httptest.NewRecorder()
	auth.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler called for token without required binding")
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if www := rec.Header().Get("WWW-Authenticate"); !strings.HasPrefix(www, "DPoP ") {
		t.Errorf("WWW-Authenticate = %q, want DPoP challenge", www)
	}

	key := newPolicyDPoPKey(t, jose.ES256)
	claims := validClaims(now)
	claims.Confirmation = &oauth.Confirmation{JKT: key.jkt}
	boundToken, err := jwtManager.SignAccessToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	proof := key.proof(t, http.MethodPost, testAudience, boundToken, now, "jti-required", nil)
	req = httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "DPoP "+boundToken)
	req.Header.Set("DPoP", proof)
	rec = httptest.NewRecorder()
	auth.Require(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body = %q", rec.Code, rec.Body.String())
	}
}

func TestAuthenticatorDPoPNonceChallenge(t *testing.T) {
	t.Parallel()
	auth, jwtManager, _, now := newTestAuthenticator(t)
	auth.WithRequiredNonce(true)
	key := newPolicyDPoPKey(t, jose.ES256)
	claims := validClaims(now)
	claims.Confirmation = &oauth.Confirmation{JKT: key.jkt}
	token, err := jwtManager.SignAccessToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	requestWith := func(proof string) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", proof)
		return req
	}
	call := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		auth.Require(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(rec, req)
		return rec
	}

	proof := key.proof(t, http.MethodPost, testAudience, token, now, "nonce-missing", nil)
	rec := call(requestWith(proof))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing nonce status = %d, want 401", rec.Code)
	}
	if www := rec.Header().Get("WWW-Authenticate"); !strings.HasPrefix(www, "DPoP ") || !strings.Contains(www, `error="use_dpop_nonce"`) {
		t.Errorf("WWW-Authenticate = %q, want DPoP use_dpop_nonce challenge", www)
	}
	nonce := rec.Header().Get("DPoP-Nonce")
	if nonce == "" {
		t.Fatal("DPoP-Nonce header is missing")
	}

	proof = key.proof(t, http.MethodPost, testAudience, token, now, "nonce-wrong", func(claims map[string]any) { claims["nonce"] = "wrong" })
	rec = call(requestWith(proof))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("DPoP-Nonce") == "" {
		t.Fatalf("wrong nonce response = %d, nonce = %q", rec.Code, rec.Header().Get("DPoP-Nonce"))
	}

	proof = key.proof(t, http.MethodPost, testAudience, token, now, "nonce-ok", func(claims map[string]any) { claims["nonce"] = nonce })
	rec = call(requestWith(proof))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("valid nonce status = %d, want 204; body = %q", rec.Code, rec.Body.String())
	}
}

func TestAuthenticatorCertificateBoundToken(t *testing.T) {
	t.Parallel()
	auth, jwtManager, _, now := newTestAuthenticator(t)
	cert := policyTestCertificate(t, "support-triage-client")
	otherCert := policyTestCertificate(t, "someone-else")
	thumbprint := oauth.CertificateThumbprint(cert)
	claims := validClaims(now)
	claims.Confirmation = &oauth.Confirmation{X5TS256: thumbprint}
	boundToken, err := jwtManager.SignAccessToken(claims)
	if err != nil {
		t.Fatal(err)
	}
	unboundToken, err := jwtManager.SignAccessToken(validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	requestWith := func(token string, certs ...*x509.Certificate) *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		if len(certs) > 0 {
			req.TLS = &tls.ConnectionState{
				PeerCertificates: certs,
				VerifiedChains:   [][]*x509.Certificate{certs},
			}
		}
		return req
	}
	call := func(req *http.Request) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		auth.Require(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(rec, req)
		return rec
	}

	if rec := call(requestWith(boundToken, cert)); rec.Code != http.StatusNoContent {
		t.Fatalf("matching certificate status = %d, want 204; body = %q", rec.Code, rec.Body.String())
	}
	for name, req := range map[string]*http.Request{
		"missing certificate": requestWith(boundToken),
		"wrong certificate":   requestWith(boundToken, otherCert),
	} {
		rec := call(req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status = %d, want 401", name, rec.Code)
		}
		if strings.Contains(rec.Body.String(), boundToken) {
			t.Errorf("%s: response leaked token", name)
		}
	}

	// Requiring mTLS-bound tokens rejects unbound bearer tokens.
	auth.WithRequiredBinding(false, true)
	if rec := call(requestWith(unboundToken, cert)); rec.Code != http.StatusUnauthorized {
		t.Errorf("required mTLS with unbound token status = %d, want 401", rec.Code)
	}
	if rec := call(requestWith(boundToken, cert)); rec.Code != http.StatusNoContent {
		t.Errorf("required mTLS with bound token and certificate status = %d, want 204; body = %q", rec.Code, rec.Body.String())
	}
}
