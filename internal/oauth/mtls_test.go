package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func newTestClientCertificate(t *testing.T, commonName string, uris ...string) (*x509.Certificate, *ClientCertificate) {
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
	for _, raw := range uris {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		template.URIs = append(template.URIs, parsed)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, clientCertificateFromX509(cert)
}

func TestParseMTLSClientAuth(t *testing.T) {
	t.Parallel()
	if parsed, err := ParseMTLSClientAuth("  "); parsed != nil || err != nil {
		t.Fatalf("ParseMTLSClientAuth(empty) = %+v, %v", parsed, err)
	}
	parsed, err := ParseMTLSClientAuth(`[{"client_id":"client-1","subject":"CN=client-1","dns_names":["client.example.test"],"uri_sans":["spiffe://example.test/client"]}]`)
	if err != nil || parsed == nil {
		t.Fatalf("ParseMTLSClientAuth(valid) = %+v, %v", parsed, err)
	}
	identity, ok := parsed.expected("client-1")
	if !ok || identity.Subject != "CN=client-1" || len(identity.DNSNames) != 1 || len(identity.URISANs) != 1 {
		t.Fatalf("expected() = %+v, %v", identity, ok)
	}
	if _, ok := parsed.expected("other"); ok {
		t.Fatal("expected(other) = true")
	}

	for name, raw := range map[string]string{
		"not an array":         `{}`,
		"trailing object":      `[]{}`,
		"unknown field":        `[{"client_id":"c","subject":"CN=c","extra":true}]`,
		"missing client_id":    `[{"subject":"CN=c"}]`,
		"no identity selector": `[{"client_id":"c"}]`,
		"duplicate client":     `[{"client_id":"c","subject":"CN=c"},{"client_id":"c","subject":"CN=d"}]`,
	} {
		if _, err := ParseMTLSClientAuth(raw); err == nil {
			t.Errorf("%s: ParseMTLSClientAuth() error = nil", name)
		}
	}
}

func TestMTLSClientAuthenticationAndBinding(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	parsed, err := ParseMTLSClientAuth(`[{"client_id":"` + testClientID + `","subject":"CN=support-triage-client"}]`)
	if err != nil {
		t.Fatal(err)
	}
	env.svc.mtls = parsed

	metadata := env.svc.Metadata()
	if !containsString(metadata.TokenEndpointAuthMethodsSupported, "tls_client_auth") {
		t.Errorf("token_endpoint_auth_methods_supported = %v, want tls_client_auth", metadata.TokenEndpointAuthMethodsSupported)
	}
	if len(metadata.DPoPSigningAlgValuesSupported) == 0 {
		t.Error("dpop_signing_alg_values_supported is empty")
	}

	cert, certInfo := newTestClientCertificate(t, "support-triage-client")
	_, otherCertInfo := newTestClientCertificate(t, "someone-else")

	// Missing client certificate is rejected at client authentication.
	code := mustAuthorize(t, env, validAuthorizeRequest()).Code
	req := exchangeRequest(code)
	_, err = env.svc.Token(context.Background(), req)
	requireOAuthError(t, err, "invalid_client")

	// Wrong certificate is rejected.
	req = exchangeRequest(code)
	req.Client.Certificate = otherCertInfo
	_, err = env.svc.Token(context.Background(), req)
	requireOAuthError(t, err, "invalid_client")

	// A certificate plus a secret is ambiguous and rejected.
	req = exchangeRequest(code)
	req.Client.Certificate = certInfo
	req.Client.Secret = "also-a-secret"
	_, err = env.svc.Token(context.Background(), req)
	requireOAuthError(t, err, "invalid_request")

	// Correct certificate authenticates the client and binds the tokens.
	req = exchangeRequest(code)
	req.Client.Certificate = certInfo
	response, err := env.svc.Token(context.Background(), req)
	if err != nil {
		t.Fatalf("Token() with mTLS certificate error = %v", err)
	}
	if response.TokenType != "Bearer" {
		t.Fatalf("TokenType = %q, want Bearer for certificate-bound token", response.TokenType)
	}
	claims, err := env.jwt.VerifyAccessToken(response.AccessToken, testAudience, env.now)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Confirmation == nil || claims.Confirmation.X5TS256 != certInfo.Thumbprint || claims.Confirmation.JKT != "" {
		t.Fatalf("Confirmation = %+v, want x5t#S256 %q", claims.Confirmation, certInfo.Thumbprint)
	}
	if certInfo.Thumbprint != CertificateThumbprint(cert) || certInfo.Subject != "CN=support-triage-client" {
		t.Fatalf("certificate info = %+v", certInfo)
	}
	refreshRecord, err := env.store.GetRefreshToken(context.Background(), hashOpaqueToken(response.RefreshToken))
	if err != nil {
		t.Fatal(err)
	}
	if refreshRecord.CertThumbprint != certInfo.Thumbprint {
		t.Fatalf("refresh CertThumbprint = %q, want %q", refreshRecord.CertThumbprint, certInfo.Thumbprint)
	}

	// Refresh requires the same certificate. Because this client authenticates
	// with tls_client_auth, a missing or wrong certificate fails at client auth.
	refresh := refreshRequest(response.RefreshToken)
	_, err = env.svc.Token(context.Background(), refresh)
	requireOAuthError(t, err, "invalid_client")
	refresh.Client.Certificate = otherCertInfo
	_, err = env.svc.Token(context.Background(), refresh)
	requireOAuthError(t, err, "invalid_client")
	refresh.Client.Certificate = certInfo
	rotated, err := env.svc.Token(context.Background(), refresh)
	if err != nil {
		t.Fatalf("refresh with matching certificate error = %v", err)
	}
	rotatedClaims, err := env.jwt.VerifyAccessToken(rotated.AccessToken, testAudience, env.now)
	if err != nil || rotatedClaims.Confirmation == nil || rotatedClaims.Confirmation.X5TS256 != certInfo.Thumbprint {
		t.Fatalf("rotated claims = %+v, %v", rotatedClaims, err)
	}

	// Handler reads the verified client certificate from the TLS state.
	mux := newTestMux(t, env)
	code = mustAuthorize(t, env, validAuthorizeRequest()).Code
	values := tokenForm(exchangeRequest(code))
	httpReq := formRequest(http.MethodPost, "/oauth/token", values)
	httpReq.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
		VerifiedChains:   [][]*x509.Certificate{{cert}},
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httpReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("token endpoint with mTLS status = %d, body = %q", rec.Code, rec.Body.String())
	}
	var tokenBody TokenResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &tokenBody); err != nil {
		t.Fatal(err)
	}
	httpClaims, err := env.jwt.VerifyAccessToken(tokenBody.AccessToken, testAudience, env.now)
	if err != nil || httpClaims.Confirmation == nil || httpClaims.Confirmation.X5TS256 != certInfo.Thumbprint {
		t.Fatalf("HTTP token claims = %+v, %v", httpClaims, err)
	}

	// A peer certificate without a verified chain is ignored.
	code = mustAuthorize(t, env, validAuthorizeRequest()).Code
	httpReq = formRequest(http.MethodPost, "/oauth/token", tokenForm(exchangeRequest(code)))
	httpReq.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httpReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unverified certificate status = %d, want 401; body = %q", rec.Code, rec.Body.String())
	}
}

func TestMTLSAndDPoPCombinedAndRequirements(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	_, certInfo := newTestClientCertificate(t, "support-triage-client")
	_, otherCertInfo := newTestClientCertificate(t, "other")
	key := newTestDPoPKey(t, jose.ES256)
	tokenURL := testIssuer + "/oauth/token"

	// Both bindings can be present on one token.
	code := mustAuthorize(t, env, validAuthorizeRequest()).Code
	req := exchangeRequest(code)
	req.Client.Certificate = certInfo
	req.DPoPProof = key.proof(t, http.MethodPost, tokenURL, env.now, "both-1", nil)
	response, err := env.svc.Token(context.Background(), req)
	if err != nil {
		t.Fatalf("Token() with DPoP and mTLS error = %v", err)
	}
	if response.TokenType != "DPoP" {
		t.Fatalf("TokenType = %q, want DPoP", response.TokenType)
	}
	claims, err := env.jwt.VerifyAccessToken(response.AccessToken, testAudience, env.now)
	if err != nil || claims.Confirmation == nil || claims.Confirmation.JKT != key.jkt || claims.Confirmation.X5TS256 != certInfo.Thumbprint {
		t.Fatalf("claims = %+v, %v", claims, err)
	}

	// Refresh must preserve both bindings.
	refresh := refreshRequest(response.RefreshToken)
	refresh.Client.Certificate = certInfo
	_, err = env.svc.Token(context.Background(), refresh)
	requireOAuthError(t, err, "invalid_dpop_proof")
	refresh.Client.Certificate = nil
	refresh.DPoPProof = key.proof(t, http.MethodPost, tokenURL, env.now, "both-refresh-nocert", nil)
	_, err = env.svc.Token(context.Background(), refresh)
	requireOAuthError(t, err, "invalid_grant")
	refresh.Client.Certificate = otherCertInfo
	refresh.DPoPProof = key.proof(t, http.MethodPost, tokenURL, env.now, "both-refresh-wrongcert", nil)
	_, err = env.svc.Token(context.Background(), refresh)
	requireOAuthError(t, err, "invalid_grant")
	refresh.Client.Certificate = certInfo
	refresh.DPoPProof = key.proof(t, http.MethodPost, tokenURL, env.now, "both-refresh-ok", nil)
	if _, err := env.svc.Token(context.Background(), refresh); err != nil {
		t.Fatalf("refresh with both bindings error = %v", err)
	}

	// A resource that requires mTLS rejects unbound tokens even without mTLS client auth.
	env2 := newTestEnv(t)
	resource := env2.svc.resources[testAudience]
	resource.RequireMTLS = true
	env2.svc.resources[testAudience] = resource
	code = mustAuthorize(t, env2, validAuthorizeRequest()).Code
	req = exchangeRequest(code)
	_, err = env2.svc.Token(context.Background(), req)
	requireOAuthError(t, err, "invalid_request")
	req.Client.Certificate = certInfo
	bound, err := env2.svc.Token(context.Background(), req)
	if err != nil {
		t.Fatalf("Token() with certificate for mTLS resource error = %v", err)
	}
	claims, err = env2.jwt.VerifyAccessToken(bound.AccessToken, testAudience, env2.now)
	if err != nil || claims.Confirmation == nil || claims.Confirmation.X5TS256 != certInfo.Thumbprint {
		t.Fatalf("bound claims = %+v, %v", claims, err)
	}

	// Global service requirement also applies.
	env3 := newTestEnv(t)
	env3.svc.cfg.RequireMTLS = true
	code = mustAuthorize(t, env3, validAuthorizeRequest()).Code
	req = exchangeRequest(code)
	_, err = env3.svc.Token(context.Background(), req)
	requireOAuthError(t, err, "invalid_request")
}

func TestVerifiedClientCertificate(t *testing.T) {
	t.Parallel()
	if VerifiedClientCertificate(nil) != nil {
		t.Error("VerifiedClientCertificate(nil) != nil")
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	if VerifiedClientCertificate(request) != nil {
		t.Error("VerifiedClientCertificate without TLS != nil")
	}
	request.TLS = &tls.ConnectionState{}
	if VerifiedClientCertificate(request) != nil {
		t.Error("VerifiedClientCertificate without verified chain != nil")
	}
	cert, info := newTestClientCertificate(t, "client", "spiffe://example.test/client")
	request.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{cert},
		VerifiedChains:   [][]*x509.Certificate{{cert}},
	}
	got := VerifiedClientCertificate(request)
	if got == nil || got.Thumbprint != info.Thumbprint || got.Subject != "CN=client" || len(got.URISANs) != 1 || got.URISANs[0] != "spiffe://example.test/client" {
		t.Fatalf("VerifiedClientCertificate() = %+v", got)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(value, want) {
			return true
		}
	}
	return false
}
