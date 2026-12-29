package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestCertificate(t *testing.T, directory, name string, template, parent *x509.Certificate, publicKey any, signer *ecdsa.PrivateKey, leafKey *ecdsa.PrivateKey) (*x509.Certificate, []byte) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(directory, name+".crt"), certPEM, 0o600); err != nil { //nolint:gosec // Test writes into its temporary directory.
		t.Fatal(err)
	}
	if leafKey != nil {
		keyDER, marshalErr := x509.MarshalECPrivateKey(leafKey)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		if err := os.WriteFile(filepath.Join(directory, name+".key"), keyPEM, 0o600); err != nil { //nolint:gosec // Test writes into its temporary directory.
			t.Fatal(err)
		}
	}
	return cert, certPEM
}

func TestTLSListenerVerifiesClientCertificate(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caCert, caPEM := writeTestCertificate(t, directory, "ca", caTemplate, caTemplate, &caKey.PublicKey, caKey, nil)

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	_, _ = writeTestCertificate(t, directory, "server", serverTemplate, caCert, &serverKey.PublicKey, caKey, serverKey)

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	_, _ = writeTestCertificate(t, directory, "client", clientTemplate, caCert, &clientKey.PublicKey, caKey, clientKey)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{
		tlsCertFile:     filepath.Join(directory, "server.crt"),
		tlsKeyFile:      filepath.Join(directory, "server.key"),
		tlsClientCAFile: filepath.Join(directory, "ca.crt"),
	}
	tlsListener, err := srv.tlsListener(listener)
	if err != nil {
		t.Fatalf("tlsListener() error = %v", err)
	}
	httpServer := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
				_, _ = io.WriteString(w, "no-client-cert")
				return
			}
			_, _ = io.WriteString(w, "verified-client")
		}),
		ReadHeaderTimeout: time.Second,
	}
	go func() { _ = httpServer.Serve(tlsListener) }()
	t.Cleanup(func() { _ = httpServer.Close() })

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to add CA")
	}
	clientCert, err := tls.LoadX509KeyPair(filepath.Join(directory, "client.crt"), filepath.Join(directory, "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	url := "https://" + tlsListener.Addr().String() + "/"
	get := func(certificates []tls.Certificate) string {
		t.Helper()
		client := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{
				MinVersion:   tls.VersionTLS12,
				RootCAs:      roots,
				Certificates: certificates,
			}},
		}
		resp, err := client.Get(url)
		if err != nil {
			t.Fatalf("GET %s error = %v", url, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	if got := get([]tls.Certificate{clientCert}); got != "verified-client" {
		t.Errorf("with client certificate body = %q, want verified-client", got)
	}
	if got := get(nil); got != "no-client-cert" {
		t.Errorf("without client certificate body = %q, want no-client-cert", got)
	}

	bad := &Server{tlsCertFile: filepath.Join(directory, "missing.crt"), tlsKeyFile: filepath.Join(directory, "missing.key")}
	badListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = badListener.Close() }()
	if _, err := bad.tlsListener(badListener); err == nil {
		t.Error("tlsListener(missing cert) error = nil, want error")
	}
}
