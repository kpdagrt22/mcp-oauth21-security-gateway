package policy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/attestation"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/oauth"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
)

type recordedAgentAudit struct {
	eventType string
	agentID   string
	trace     map[string]any
}

type recordingAgentAuditor struct {
	mu     sync.Mutex
	events []recordedAgentAudit
}

func (r *recordingAgentAuditor) Record(_ context.Context, eventType, agentID string, trace any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	record, _ := trace.(map[string]any)
	r.events = append(r.events, recordedAgentAudit{eventType: eventType, agentID: agentID, trace: record})
	return nil
}

func (r *recordingAgentAuditor) list() []recordedAgentAudit {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedAgentAudit(nil), r.events...)
}

func policyAgentRegistration() store.AgentRegistration {
	return store.AgentRegistration{
		AgentID:     "support-triage",
		Owner:       "support-platform",
		Environment: "test",
		Version:     "2.0.0",
		ImageDigest: "sha256:" + strings.Repeat("a", 64),
		ClientID:    "client-1",
		Status:      store.AgentActive,
	}
}

func putPolicyAgent(t *testing.T, st *memory.Store, mutate func(*store.AgentRegistration)) {
	t.Helper()
	registration := policyAgentRegistration()
	if mutate != nil {
		mutate(&registration)
	}
	if err := st.PutAgent(context.Background(), registration); err != nil {
		t.Fatalf("PutAgent() error = %v", err)
	}
}

func TestAuthenticatorAgentRegistryAttestsAndAudits(t *testing.T) {
	t.Parallel()
	auth, jwtManager, st, now := newTestAuthenticator(t)
	putPolicyAgent(t, st, nil)
	auditor := &recordingAgentAuditor{}
	auth.WithAgentRegistry(st, true, []string{attestation.EvidenceClientID}, auditor)

	token, err := jwtManager.SignAccessToken(validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	var captured Principal
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured, _ = PrincipalFromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	auth.Require(next).ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204; body = %q", rec.Code, rec.Body.String())
	}
	if captured.Registration == nil || captured.Registration.Version != "2.0.0" ||
		captured.Registration.ImageDigest != policyAgentRegistration().ImageDigest ||
		len(captured.Attestation) != 1 || captured.Attestation[0] != attestation.EvidenceClientID {
		t.Fatalf("principal registration = %+v, attestation = %v", captured.Registration, captured.Attestation)
	}
	if events := auditor.list(); len(events) != 0 {
		t.Fatalf("audit events on allowed request = %+v", events)
	}
}

func TestAuthenticatorAgentRegistryDenials(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name       string
		mutate     func(*store.AgentRegistration)
		register   bool
		clientID   string
		scope      string
		wantReason string
	}{
		{name: "unregistered", register: false, wantReason: "not_registered"},
		{name: "suspended", register: true, mutate: func(r *store.AgentRegistration) { r.Status = store.AgentSuspended }, wantReason: "not_active"},
		{name: "retired", register: true, mutate: func(r *store.AgentRegistration) { r.Status = store.AgentRetired }, wantReason: "not_active"},
		{name: "review expired", register: true, mutate: func(r *store.AgentRegistration) { r.ReviewExpiresAt = now }, wantReason: "review_expired"},
		{name: "wrong client", register: true, mutate: func(r *store.AgentRegistration) { r.ClientID = "other" }, wantReason: "evidence_mismatch"},
		{name: "scope outside ceiling", register: true, mutate: func(r *store.AgentRegistration) { r.AllowedScopes = []string{"mcp:tools:call"} }, wantReason: "scope_not_allowed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			auth, jwtManager, st, fixedNow := newTestAuthenticator(t)
			if test.register {
				putPolicyAgent(t, st, test.mutate)
			}
			auditor := &recordingAgentAuditor{}
			auth.WithAgentRegistry(st, true, []string{attestation.EvidenceClientID}, auditor)
			claims := validClaims(fixedNow)
			if test.clientID != "" {
				claims.ClientID = test.clientID
			}
			if test.scope != "" {
				claims.Scope = test.scope
			}
			token, err := jwtManager.SignAccessToken(claims)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			rec := httptest.NewRecorder()
			auth.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("next handler called for registry-denied agent")
			})).ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401; body = %q", rec.Code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), token) {
				t.Error("response leaked token")
			}
			events := auditor.list()
			if len(events) != 1 || events[0].eventType != "mcp.agent.denied" || events[0].agentID != "support-triage" {
				t.Fatalf("audit events = %+v", events)
			}
			if events[0].trace["reason"] != test.wantReason {
				t.Errorf("audit reason = %v, want %s", events[0].trace["reason"], test.wantReason)
			}
			if test.register {
				if events[0].trace["agent_version"] != "2.0.0" || events[0].trace["agent_image_digest"] != policyAgentRegistration().ImageDigest {
					t.Errorf("audit trace version/digest = %v/%v", events[0].trace["agent_version"], events[0].trace["agent_image_digest"])
				}
			}
		})
	}
}

func TestAuthenticatorAgentRegistryWorkloadIdentity(t *testing.T) {
	t.Parallel()
	auth, jwtManager, st, now := newTestAuthenticator(t)
	identity := "spiffe://example.test/ns/support/sa/support-triage"
	putPolicyAgent(t, st, func(r *store.AgentRegistration) { r.WorkloadIdentity = identity })
	auth.WithAgentRegistry(st, true, []string{attestation.EvidenceClientID, attestation.EvidenceWorkloadIdentity}, nil)
	token, err := jwtManager.SignAccessToken(validClaims(now))
	if err != nil {
		t.Fatal(err)
	}
	call := func(cert *x509.Certificate) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		if cert != nil {
			req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
		}
		rec := httptest.NewRecorder()
		auth.Require(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(rec, req)
		return rec
	}
	if rec := call(nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing workload cert status = %d, want 401", rec.Code)
	}
	if rec := call(policyWorkloadCertificate(t, "other", "spiffe://example.test/ns/other/sa/other")); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong workload identity status = %d, want 401", rec.Code)
	}
	if rec := call(policyWorkloadCertificate(t, "support-triage", identity)); rec.Code != http.StatusNoContent {
		t.Fatalf("matching workload identity status = %d, want 204; body = %q", rec.Code, rec.Body.String())
	}
}

func TestAuthenticatorAgentRegistryDPoPKey(t *testing.T) {
	t.Parallel()
	auth, jwtManager, st, now := newTestAuthenticator(t)
	key := newPolicyDPoPKey(t, jose.ES256)
	otherKey := newPolicyDPoPKey(t, jose.ES256)
	putPolicyAgent(t, st, func(r *store.AgentRegistration) { r.PublicKeyThumbprint = key.jkt })
	auth.WithAgentRegistry(st, true, []string{attestation.EvidenceClientID, attestation.EvidenceDPoPKey}, nil)

	requestFor := func(boundKey *policyDPoPKey, jti string) *http.Request {
		claims := validClaims(now)
		claims.Confirmation = &oauth.Confirmation{JKT: boundKey.jkt}
		token, err := jwtManager.SignAccessToken(claims)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", boundKey.proof(t, http.MethodPost, testAudience, token, now, jti, nil))
		return req
	}
	// Wrong registered key: proof and token valid for otherKey, but registry expects key.
	rec := httptest.NewRecorder()
	auth.Require(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, requestFor(&otherKey, "wrong-registry-key"))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("mismatched registered key status = %d, want 401", rec.Code)
	}
	// Matching key succeeds.
	rec = httptest.NewRecorder()
	auth.Require(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(rec, requestFor(&key, "matching-registry-key"))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("matching registered key status = %d, want 204; body = %q", rec.Code, rec.Body.String())
	}
}

func policyWorkloadCertificate(t *testing.T, commonName, identity string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse(identity)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		URIs:         []*url.URL{uri},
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
