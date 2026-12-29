package oauth

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Confirmation is the RFC 7800 "cnf" claim of a sender-constrained access
// token. JKT is the RFC 7638 thumbprint of a DPoP key; X5TS256 is the
// RFC 8705 thumbprint of a TLS client certificate.
type Confirmation struct {
	JKT     string `json:"jkt,omitempty"`
	X5TS256 string `json:"x5t#S256,omitempty"`
}

// TokenBinding describes how issued access tokens are constrained.
type TokenBinding struct {
	DPoPJKT        string
	CertThumbprint string
}

func (b TokenBinding) confirmation() *Confirmation {
	if b.DPoPJKT == "" && b.CertThumbprint == "" {
		return nil
	}
	return &Confirmation{JKT: b.DPoPJKT, X5TS256: b.CertThumbprint}
}

func (b TokenBinding) tokenType() string {
	if b.DPoPJKT != "" {
		return "DPoP"
	}
	return "Bearer"
}

// TokenBinding returns the sender-constraint binding in the token claims.
func (c Claims) TokenBinding() TokenBinding {
	if c.Confirmation == nil {
		return TokenBinding{}
	}
	return TokenBinding{DPoPJKT: c.Confirmation.JKT, CertThumbprint: c.Confirmation.X5TS256}
}

func validThumbprint(value string) bool {
	if len(value) != 43 || strings.ContainsAny(value, "=+/") {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

// ClientCertificate is the verified TLS client certificate of a request.
// It is empty when no verified client certificate was presented.
type ClientCertificate struct {
	Thumbprint string
	Subject    string
	DNSNames   []string
	URISANs    []string
}

// CertificateThumbprint returns the RFC 8705 base64url SHA-256 thumbprint of
// the DER-encoded certificate.
func CertificateThumbprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// VerifiedClientCertificate extracts the leaf certificate only if the TLS
// stack verified its chain. A peer certificate without a verified chain is
// ignored, so an untrusted certificate cannot bind or authenticate a client.
func VerifiedClientCertificate(r *http.Request) *ClientCertificate {
	if r == nil || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return nil
	}
	return clientCertificateFromX509(r.TLS.VerifiedChains[0][0])
}

func clientCertificateFromX509(cert *x509.Certificate) *ClientCertificate {
	if cert == nil {
		return nil
	}
	uris := make([]string, 0, len(cert.URIs))
	for _, uri := range cert.URIs {
		uris = append(uris, uri.String())
	}
	return &ClientCertificate{
		Thumbprint: CertificateThumbprint(cert),
		Subject:    cert.Subject.String(),
		DNSNames:   append([]string(nil), cert.DNSNames...),
		URISANs:    uris,
	}
}

// VerifiedClientCertificateFromTLS is used by tests and embedding code that
// already has a tls.ConnectionState.
func VerifiedClientCertificateFromTLS(state *tls.ConnectionState) *ClientCertificate {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return nil
	}
	return clientCertificateFromX509(state.VerifiedChains[0][0])
}

// MTLSClientAuth maps client IDs to the certificate subject/SAN values that
// authenticate them at the token endpoint (RFC 8705 tls_client_auth).
type MTLSClientAuth struct {
	byClient map[string]mtlsIdentity
}

type mtlsIdentity struct {
	ClientID string   `json:"client_id"`
	Subject  string   `json:"subject"`
	DNSNames []string `json:"dns_names"`
	URISANs  []string `json:"uri_sans"`
}

// ParseMTLSClientAuth reads GATEWAY_MTLS_CLIENTS: a JSON array of objects with
// client_id and at least one of subject, dns_names or uri_sans. An empty
// string yields nil (mTLS client authentication is not configured).
func ParseMTLSClientAuth(raw string) (*MTLSClientAuth, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var entries []mtlsIdentity
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&entries); err != nil {
		return nil, fmt.Errorf("oauth: mTLS clients must be a JSON array of objects with client_id and certificate identity: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("oauth: mTLS clients must be a single JSON array")
	}
	auth := &MTLSClientAuth{byClient: make(map[string]mtlsIdentity, len(entries))}
	for i, entry := range entries {
		entry.ClientID = strings.TrimSpace(entry.ClientID)
		if entry.ClientID == "" {
			return nil, fmt.Errorf("oauth: mTLS client %d: client_id is required", i)
		}
		if _, twice := auth.byClient[entry.ClientID]; twice {
			return nil, fmt.Errorf("oauth: mTLS client %q is listed twice", entry.ClientID)
		}
		if entry.Subject == "" && len(entry.DNSNames) == 0 && len(entry.URISANs) == 0 {
			return nil, fmt.Errorf("oauth: mTLS client %d: set subject, dns_names or uri_sans", i)
		}
		auth.byClient[entry.ClientID] = entry
	}
	return auth, nil
}

func (a *MTLSClientAuth) expected(clientID string) (mtlsIdentity, bool) {
	if a == nil {
		return mtlsIdentity{}, false
	}
	identity, ok := a.byClient[clientID]
	return identity, ok
}

func (i mtlsIdentity) matches(cert *ClientCertificate) bool {
	if cert == nil {
		return false
	}
	if i.Subject != "" && cert.Subject != i.Subject {
		return false
	}
	if len(i.DNSNames) > 0 && !intersects(i.DNSNames, cert.DNSNames) {
		return false
	}
	if len(i.URISANs) > 0 && !intersects(i.URISANs, cert.URISANs) {
		return false
	}
	return true
}

func intersects(want, got []string) bool {
	for _, value := range want {
		for _, candidate := range got {
			if value == candidate {
				return true
			}
		}
	}
	return false
}
