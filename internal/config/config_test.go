package config

import (
	"bytes"
	"encoding/base64"
	"maps"
	"reflect"
	"strings"
	"testing"
	"time"
)

func mapLookup(values map[string]string) lookupFunc {
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

const testKMSKey = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"

func testKey() string {
	return base64.RawURLEncoding.EncodeToString(make([]byte, 32))
}

func filledKey(value byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}

func productionEnv() map[string]string {
	return map[string]string{
		envEnvironment:    "production",
		envDatabaseURL:    "postgres://127.0.0.1:5432/gateway",
		envOAuthIssuer:    "https://gateway.example.test",
		envAudience:       "https://gateway.example.test/mcp",
		envJWTPrivateKey:  testKey(),
		envTraceKEK:       testKey(),
		envApprovers:      "[]",
		envUpstreamMCPURL: "https://mcp.example.test/rpc",
	}
}

func TestLoadDefaults(t *testing.T) {
	t.Parallel()

	got, err := load(mapLookup(nil))
	if err != nil {
		t.Fatalf("load() error = %v", err)
	}

	want := Defaults()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("load() = %+v, want %+v", got, want)
	}
	// The docs promise it.
	if got.AccessTokenTTL != 15*time.Minute {
		t.Errorf("access tokens are valid for %s, want 15 minutes", got.AccessTokenTTL)
	}
}

func TestLoadOverrides(t *testing.T) {
	t.Parallel()

	env := productionEnv()
	env[envHTTPAddr] = " 127.0.0.1:9090 "
	env[envMetricsAddr] = " 127.0.0.1:9100 "
	env[envOTELEndpoint] = " https://collector.example.test:4318 "
	env[envOTELServiceName] = " gateway-test "
	env[envShutdownTimeout] = "25s"
	env[envHTTPReadHeader] = "2s"
	env[envHTTPReadTimeout] = "12s"
	env[envWriteTimeout] = "20s"
	env[envHTTPIdleTimeout] = "90s"
	env[envPolicyPath] = " configs/test-policy.json "
	env[envToolsPath] = " configs/test-tools.json "
	env[envTrialMode] = " true "
	env[envTraceKeyID] = "kms-key-1"
	env[envUpstreamTimeout] = "7s"
	env[envMaxRequestBytes] = "2048"
	env[envAuthCodeTTL] = "2m"
	env[envAccessTokenTTL] = "10m"
	env[envRefreshTokenTTL] = "24h"
	env[envTLSCertFile] = " /etc/gateway/tls.crt "
	env[envTLSKeyFile] = " /etc/gateway/tls.key "
	env[envTLSClientCAFile] = " /etc/gateway/client-ca.crt "
	env[envMTLSClientAuth] = ` [{"client_id":"client-1","subject":"CN=client-1"}] `
	env[envRequireDPoP] = "true"
	env[envRequireMTLS] = "true"
	env[envRequireDPoPNonce] = "true"
	env[envAgentRegistry] = "true"
	env[envAgentAttestation] = "client_id,workload_identity"

	got, err := load(mapLookup(env))
	if err != nil {
		t.Fatalf("load() error = %v", err)
	}

	if got.HTTPAddr != "127.0.0.1:9090" {
		t.Errorf("HTTPAddr = %q, want 127.0.0.1:9090", got.HTTPAddr)
	}
	if got.MetricsAddr != "127.0.0.1:9100" || got.OTELEndpoint != "https://collector.example.test:4318" || got.OTELServiceName != "gateway-test" {
		t.Errorf("observability config = %+v", got)
	}
	if got.Environment != "production" {
		t.Errorf("Environment = %q, want production", got.Environment)
	}
	if got.ShutdownTimeout != 25*time.Second {
		t.Errorf("ShutdownTimeout = %s, want 25s", got.ShutdownTimeout)
	}
	if got.HTTP.ReadHeaderTimeout != 2*time.Second || got.HTTP.ReadTimeout != 12*time.Second ||
		got.HTTP.WriteTimeout != 20*time.Second || got.HTTP.IdleTimeout != 90*time.Second {
		t.Errorf("HTTP timeouts = %+v, want 2s/12s/20s/90s", got.HTTP)
	}
	if got.DatabaseURL != env[envDatabaseURL] || got.PolicyPath != "configs/test-policy.json" || got.ToolsPath != "configs/test-tools.json" {
		t.Errorf("store/policy config = %+v", got)
	}
	if !got.TrialMode {
		t.Error("TrialMode = false, want true")
	}
	if got.OAuthIssuer != env[envOAuthIssuer] || got.Audience != env[envAudience] {
		t.Errorf("issuer/audience = %q/%q", got.OAuthIssuer, got.Audience)
	}
	if got.TraceKeyID != "kms-key-1" || got.UpstreamTimeout != 7*time.Second || got.MaxRequestBytes != 2048 {
		t.Errorf("trace/upstream config = %+v", got)
	}
	if got.AuthCodeTTL != 2*time.Minute || got.AccessTokenTTL != 10*time.Minute || got.RefreshTokenTTL != 24*time.Hour {
		t.Errorf("token TTLs = %s/%s/%s", got.AuthCodeTTL, got.AccessTokenTTL, got.RefreshTokenTTL)
	}
	if got.TLSCertFile != "/etc/gateway/tls.crt" || got.TLSKeyFile != "/etc/gateway/tls.key" ||
		got.TLSClientCAFile != "/etc/gateway/client-ca.crt" ||
		got.MTLSClientAuth != `[{"client_id":"client-1","subject":"CN=client-1"}]` {
		t.Errorf("TLS/mTLS config = %+v", got)
	}
	if !got.RequireDPoP || !got.RequireMTLS || !got.RequireDPoPNonce {
		t.Errorf("sender-constraint requirements = DPoP:%v mTLS:%v nonce:%v, want all true", got.RequireDPoP, got.RequireMTLS, got.RequireDPoPNonce)
	}
	if !got.AgentRegistryRequired || strings.Join(got.AgentAttestation, ",") != "client_id,workload_identity" {
		t.Errorf("agent registry config = required:%v attestation:%v", got.AgentRegistryRequired, got.AgentAttestation)
	}
}

func TestLoadInvalidValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		env     map[string]string
		wantErr string
	}{
		{name: "empty HTTP address", env: map[string]string{envHTTPAddr: "   "}, wantErr: "HTTPAddr"},
		{name: "HTTP address without port", env: map[string]string{envHTTPAddr: "localhost"}, wantErr: "HTTPAddr"},
		{name: "HTTP port out of range", env: map[string]string{envHTTPAddr: ":70000"}, wantErr: "HTTPAddr"},
		{name: "HTTP port not numeric", env: map[string]string{envHTTPAddr: ":http"}, wantErr: "HTTPAddr"},
		{name: "unsupported environment", env: map[string]string{envEnvironment: "qa"}, wantErr: "environment"},
		{name: "zero shutdown timeout", env: map[string]string{envShutdownTimeout: "0s"}, wantErr: envShutdownTimeout},
		{name: "negative read header timeout", env: map[string]string{envHTTPReadHeader: "-1s"}, wantErr: envHTTPReadHeader},
		{name: "malformed read timeout", env: map[string]string{envHTTPReadTimeout: "15"}, wantErr: envHTTPReadTimeout},
		{name: "empty write timeout", env: map[string]string{envWriteTimeout: ""}, wantErr: envWriteTimeout},
		{name: "zero idle timeout", env: map[string]string{envHTTPIdleTimeout: "0s"}, wantErr: envHTTPIdleTimeout},
		{name: "metrics address invalid", env: map[string]string{envMetricsAddr: "invalid"}, wantErr: envMetricsAddr},
		{name: "metrics address equals HTTP address", env: map[string]string{envHTTPAddr: ":8080", envMetricsAddr: ":8080"}, wantErr: envMetricsAddr},
		{name: "OTLP endpoint invalid", env: map[string]string{envOTELEndpoint: "collector:4318"}, wantErr: envOTELEndpoint},
		{name: "OTLP endpoint unsupported scheme", env: map[string]string{envOTELEndpoint: "grpc://collector:4317"}, wantErr: envOTELEndpoint},
		{name: "OTel service name empty", env: map[string]string{envOTELServiceName: " "}, wantErr: envOTELServiceName},
		{name: "empty policy path", env: map[string]string{envPolicyPath: " "}, wantErr: envPolicyPath},
		{name: "issuer not absolute", env: map[string]string{envOAuthIssuer: "/oauth"}, wantErr: envOAuthIssuer},
		{name: "issuer unsupported scheme", env: map[string]string{envOAuthIssuer: "ftp://gateway.test"}, wantErr: envOAuthIssuer},
		{name: "audience with fragment", env: map[string]string{envAudience: "https://gateway.test/mcp#frag"}, wantErr: envAudience},
		{name: "upstream not http", env: map[string]string{envUpstreamMCPURL: "file:///tmp/mcp"}, wantErr: envUpstreamMCPURL},
		{name: "upstream timeout malformed", env: map[string]string{envUpstreamTimeout: "soon"}, wantErr: envUpstreamTimeout},
		{name: "upstream timeout zero", env: map[string]string{envUpstreamTimeout: "0s"}, wantErr: envUpstreamTimeout},
		{name: "trial mode misspelled", env: map[string]string{envTrialMode: "yes"}, wantErr: envTrialMode},
		{name: "trial mode empty", env: map[string]string{envTrialMode: ""}, wantErr: envTrialMode},
		{name: "max request bytes malformed", env: map[string]string{envMaxRequestBytes: "many"}, wantErr: envMaxRequestBytes},
		{name: "max request bytes zero", env: map[string]string{envMaxRequestBytes: "0"}, wantErr: envMaxRequestBytes},
		{name: "auth code TTL too short", env: map[string]string{envAuthCodeTTL: "500ms"}, wantErr: envAuthCodeTTL},
		{name: "access token TTL too short", env: map[string]string{envAccessTokenTTL: "500ms"}, wantErr: envAccessTokenTTL},
		{name: "refresh token TTL too short", env: map[string]string{envRefreshTokenTTL: "500ms"}, wantErr: envRefreshTokenTTL},
		{name: "TLS cert without key", env: map[string]string{envTLSCertFile: "cert.pem"}, wantErr: envTLSCertFile},
		{name: "TLS key without cert", env: map[string]string{envTLSKeyFile: "key.pem"}, wantErr: envTLSCertFile},
		{name: "TLS client CA without TLS", env: map[string]string{envTLSClientCAFile: "ca.pem"}, wantErr: envTLSClientCAFile},
		{name: "mTLS clients without TLS", env: map[string]string{envMTLSClientAuth: `[{"client_id":"c","subject":"CN=c"}]`}, wantErr: envMTLSClientAuth},
		{name: "require DPoP misspelled", env: map[string]string{envRequireDPoP: "yes"}, wantErr: envRequireDPoP},
		{name: "require mTLS misspelled", env: map[string]string{envRequireMTLS: "1"}, wantErr: envRequireMTLS},
		{name: "require DPoP nonce misspelled", env: map[string]string{envRequireDPoPNonce: "on"}, wantErr: envRequireDPoPNonce},
		{name: "agent registry misspelled", env: map[string]string{envAgentRegistry: "yes"}, wantErr: envAgentRegistry},
		{name: "agent attestation empty", env: map[string]string{envAgentAttestation: ""}, wantErr: envAgentAttestation},
		{name: "agent attestation unknown", env: map[string]string{envAgentAttestation: "client_id,dna"}, wantErr: envAgentAttestation},
		{name: "agent attestation none combined", env: map[string]string{envAgentAttestation: "none,client_id"}, wantErr: envAgentAttestation},
		{name: "trace key ID empty", env: map[string]string{envTraceKeyID: ""}, wantErr: envTraceKeyID},
		{name: "JWT key wrong base64", env: map[string]string{envJWTPrivateKey: "!!!"}, wantErr: envJWTPrivateKey},
		{name: "JWT key wrong length", env: map[string]string{envJWTPrivateKey: base64.RawURLEncoding.EncodeToString([]byte("short"))}, wantErr: envJWTPrivateKey},
		{name: "trace KEK wrong base64", env: map[string]string{envTraceKEK: "!!!"}, wantErr: envTraceKEK},
		{name: "trace KEK wrong length", env: map[string]string{envTraceKEK: base64.RawURLEncoding.EncodeToString([]byte("short"))}, wantErr: envTraceKEK},
		{name: "other JWT key wrong length", env: map[string]string{envJWTOtherKeys: testKey() + ",c2hvcnQ"}, wantErr: envJWTOtherKeys + ": key 2 must decode to exactly 32 bytes"},
		{name: "other trace key without ID", env: map[string]string{envTraceOtherKeys: testKey()}, wantErr: envTraceOtherKeys + ": entry 1 must look like ID=key"},
		{name: "other trace key with padding", env: map[string]string{envTraceOtherKeys: "2025=" + testKey() + "="}, wantErr: envTraceOtherKeys + ": the key of entry 1 must decode"},
		{name: "trace KEK and KMS key", env: map[string]string{envTraceKEK: testKey(), envTraceKMSKey: testKMSKey}, wantErr: "move the old key to " + envTraceOtherKeys},
		{name: "KMS key twice", env: map[string]string{envTraceKMSKey: testKMSKey, envTraceOtherKeys: testKMSKey}, wantErr: envTraceOtherKeys + ": entry 1 is there twice"},
		{name: "two other trace keys with one ID", env: map[string]string{envTraceOtherKeys: "2025=" + testKey() + ",2025=" + testKey()}, wantErr: envTraceOtherKeys + ": entry 2 has the same ID"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			_, err := load(mapLookup(test.env))
			if err == nil {
				t.Fatalf("load() error = nil, want error containing %q", test.wantErr)
			}
			if !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("load() error = %q, want it to contain %q", err, test.wantErr)
			}
		})
	}
}

func TestLoadOtherKeys(t *testing.T) {
	t.Parallel()
	env := productionEnv()
	env[envJWTOtherKeys] = " " + testKey() + " , " + testKey() + ","
	env[envTraceOtherKeys] = "2025=" + filledKey(1) + ", team=a = " + filledKey(2)
	got, err := load(mapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{testKey(), testKey()}; !reflect.DeepEqual(got.JWTOtherKeys, want) {
		t.Errorf("JWTOtherKeys = %q, want %q", got.JWTOtherKeys, want)
	}
	if want := []TraceKey{{ID: "2025", KEK: filledKey(1)}, {ID: "team=a", KEK: filledKey(2)}}; !reflect.DeepEqual(got.TraceOtherKeys, want) {
		t.Errorf("TraceOtherKeys = %+v, want %+v", got.TraceOtherKeys, want)
	}

	// Somebody pastes a key into the wrong place. The error must not contain it.
	secret := base64.RawURLEncoding.EncodeToString([]byte("a secret that is too long for a key"))
	_, err = load(mapLookup(map[string]string{envJWTOtherKeys: secret, envTraceOtherKeys: secret + ",2025=" + secret}))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Errorf("load() error = %v, want one without the key", err)
	}
}

// TestCompanyAccessNeedsNoApprovers is for companies where nobody approves anything.
func TestCompanyAccessNeedsNoApprovers(t *testing.T) {
	t.Parallel()
	env := productionEnv()
	delete(env, envApprovers)
	env[envCompanyAccess] = " {} "
	got, err := load(mapLookup(env))
	if err != nil || got.CompanyAccess != "{}" {
		t.Errorf("load() = %q, %v", got.CompanyAccess, err)
	}
}

func TestLoadKMSKey(t *testing.T) {
	t.Parallel()
	env := productionEnv()
	delete(env, envTraceKEK)
	env[envTraceKMSKey] = testKMSKey
	// The default ID does not count, because the ARN is the ID.
	env[envTraceOtherKeys] = defaultTraceKeyID + "=" + testKey() + "," + testKMSKey + "-old"
	got, err := load(mapLookup(env))
	if err != nil {
		t.Fatal(err)
	}
	want := []TraceKey{{ID: defaultTraceKeyID, KEK: testKey()}, {ID: testKMSKey + "-old"}}
	if got.TraceKMSKey != testKMSKey || !reflect.DeepEqual(got.TraceOtherKeys, want) {
		t.Errorf("load() = %q, %+v, want %q, %+v", got.TraceKMSKey, got.TraceOtherKeys, testKMSKey, want)
	}
}

// TestHalfReplacedTraceKey changes the key, its ID and the list of other keys one by
// one, as it happens if they are not in the same Secret. Records would get the wrong ID.
func TestHalfReplacedTraceKey(t *testing.T) {
	t.Parallel()
	before := []string{filledKey(1), "2025", "2026=" + filledKey(2)}
	after := []string{filledKey(2), "2026", "2025=" + filledKey(1)}
	for changed := range 8 {
		env := productionEnv()
		for i, name := range []string{envTraceKEK, envTraceKeyID, envTraceOtherKeys} {
			env[name] = before[i]
			if changed&(1<<i) != 0 {
				env[name] = after[i]
			}
		}
		_, err := load(mapLookup(env))
		if complete := changed == 0 || changed == 7; (err == nil) != complete {
			t.Errorf("key %.4s, ID %s, others %.9s: %v", env[envTraceKEK], env[envTraceKeyID], env[envTraceOtherKeys], err)
		}
		if err != nil && !strings.Contains(err.Error(), envTraceKeyID) {
			t.Errorf("error = %v, want one that names %s", err, envTraceKeyID)
		}
	}
}

func TestLoadProductionRequirements(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		mutate  func(map[string]string)
		wantErr string
	}{
		{name: "database URL required", mutate: func(env map[string]string) { delete(env, envDatabaseURL) }, wantErr: envDatabaseURL},
		{name: "JWT key required", mutate: func(env map[string]string) { delete(env, envJWTPrivateKey) }, wantErr: envJWTPrivateKey},
		{name: "approvers required", mutate: func(env map[string]string) { delete(env, envApprovers) }, wantErr: envApprovers},
		{name: "trace KEK required", mutate: func(env map[string]string) { delete(env, envTraceKEK) }, wantErr: envTraceKEK},
		{name: "upstream required", mutate: func(env map[string]string) { delete(env, envUpstreamMCPURL) }, wantErr: envUpstreamMCPURL},
		{name: "issuer explicitly configured", mutate: func(env map[string]string) { env[envOAuthIssuer] = defaultOAuthIssuer }, wantErr: envOAuthIssuer},
		{name: "audience explicitly configured", mutate: func(env map[string]string) { env[envAudience] = defaultAudience }, wantErr: envAudience},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			env := productionEnv()
			test.mutate(env)
			_, err := load(mapLookup(env))
			if err == nil {
				t.Fatalf("load() error = nil, want production requirement error for %s", test.wantErr)
			}
			if !strings.Contains(err.Error(), test.wantErr) {
				t.Fatalf("load() error = %q, want it to contain %q", err, test.wantErr)
			}
		})
	}
}

func TestLoadJoinsMultipleErrors(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		envHTTPAddr:        "invalid",
		envShutdownTimeout: "-5s",
		envHTTPReadTimeout: "not-a-duration",
	}

	_, err := load(mapLookup(env))
	if err == nil {
		t.Fatal("load() error = nil, want joined validation errors")
	}
	for _, want := range []string{"HTTPAddr", envShutdownTimeout, envHTTPReadTimeout} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("load() error = %q, want it to contain %q", err, want)
		}
	}
}

func TestLoadReadsProcessEnvironment(t *testing.T) {
	t.Setenv(envHTTPAddr, "127.0.0.1:9091")
	t.Setenv(envMetricsAddr, "127.0.0.1:9092")
	t.Setenv(envOTELEndpoint, "http://collector.example.test:4318")
	t.Setenv(envOTELServiceName, "gateway-env-test")
	t.Setenv(envEnvironment, "test")
	t.Setenv(envShutdownTimeout, "30s")
	t.Setenv(envHTTPReadHeader, "3s")
	t.Setenv(envHTTPReadTimeout, "10s")
	t.Setenv(envWriteTimeout, "30s")
	t.Setenv(envHTTPIdleTimeout, "45s")
	t.Setenv(envPolicyPath, "configs/policy.example.json")
	t.Setenv(envOAuthIssuer, "http://localhost:9091")
	t.Setenv(envAudience, "http://localhost:9091/mcp")
	t.Setenv(envUpstreamTimeout, "8s")
	t.Setenv(envMaxRequestBytes, "4096")
	t.Setenv(envAuthCodeTTL, "3m")
	t.Setenv(envAccessTokenTTL, "20m")
	t.Setenv(envRefreshTokenTTL, "48h")
	t.Setenv(envTraceKeyID, "test-key")

	got, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if got.HTTPAddr != "127.0.0.1:9091" || got.Environment != "test" || got.MetricsAddr != "127.0.0.1:9092" {
		t.Fatalf("Load() = %+v, want test values from environment", got)
	}
	if got.OTELEndpoint != "http://collector.example.test:4318" || got.OTELServiceName != "gateway-env-test" {
		t.Fatalf("Load() observability = %+v, want OTEL values from environment", got)
	}
	if got.ShutdownTimeout != 30*time.Second || got.HTTP.IdleTimeout != 45*time.Second {
		t.Fatalf("Load() durations = %+v, want parsed environment durations", got)
	}
	if got.MaxRequestBytes != 4096 || got.UpstreamTimeout != 8*time.Second {
		t.Fatalf("Load() limits = %+v, want parsed limits", got)
	}
}

func TestValidateReportsAllUnsafeSettings(t *testing.T) {
	t.Parallel()

	cfg := Config{}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() error = nil, want errors for zero-value configuration")
	}

	for _, want := range []string{
		"HTTPAddr",
		"environment",
		"ShutdownTimeout",
		"HTTP.ReadHeaderTimeout",
		"HTTP.ReadTimeout",
		"HTTP.WriteTimeout",
		"HTTP.IdleTimeout",
		envMetricsAddr,
		envOTELServiceName,
		envPolicyPath,
		envOAuthIssuer,
		envAudience,
		envUpstreamTimeout,
		envMaxRequestBytes,
		envAuthCodeTTL,
		envAccessTokenTTL,
		envRefreshTokenTTL,
		envTraceKeyID,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Validate() error = %q, want it to contain %q", err, want)
		}
	}
}

func TestCompanyLoginSettings(t *testing.T) {
	t.Parallel()

	valid := map[string]string{
		envOIDCIssuer:       "https://login.example.test/realms/company",
		envOIDCClientID:     "mcp-gateway",
		envOIDCClientSecret: "secret\n",
	}
	cfg, err := load(mapLookup(valid))
	if err != nil {
		t.Fatal(err)
	}
	want := OIDCConfig{
		Issuer: "https://login.example.test/realms/company", ClientID: "mcp-gateway", ClientSecret: "secret",
		Scopes: "openid email profile", GroupsClaim: "groups",
	}
	if cfg.OIDC != want {
		t.Errorf("OIDC = %+v, want %+v", cfg.OIDC, want)
	}

	for name, test := range map[string]struct{ key, value, want string }{
		"no secret":            {envOIDCClientSecret, "", envOIDCClientSecret},
		"no issuer":            {envOIDCIssuer, "", envOIDCIssuer + " is required"},
		"issuer is not a URL":  {envOIDCIssuer, "login.example.test", envOIDCIssuer},
		"scopes without login": {envOIDCScopes, "email", envOIDCScopes},
		"empty groups claim":   {envOIDCGroupsClaim, "", envOIDCGroupsClaim},
	} {
		env := maps.Clone(valid)
		env[test.key] = test.value
		if _, err := load(mapLookup(env)); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error = %v, want %q", name, err, test.want)
		}
	}

	env := maps.Clone(valid)
	env[envEnvironment] = "production"
	env[envOIDCIssuer] = "http://login.example.test"
	env[envOAuthIssuer] = "http://mcp.example.test"
	_, err = load(mapLookup(env))
	for _, name := range []string{envOIDCIssuer, envOAuthIssuer} {
		if err == nil || !strings.Contains(err.Error(), name+" must use https") {
			t.Errorf("production without https: error = %v, want %s", err, name)
		}
	}
}

func TestWriteTimeoutMustExceedUpstreamTimeout(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		env            map[string]string
		wantErr        bool
		wantErrContain []string
		wantErrExclude []string
	}{
		{
			name:    "defaults are valid",
			env:     nil,
			wantErr: false,
		},
		{
			name: "write timeout longer than upstream timeout",
			env: map[string]string{
				envUpstreamTimeout: "60s",
				envWriteTimeout:    "65s",
			},
			wantErr: false,
		},
		{
			name: "write timeout equal to upstream timeout",
			env: map[string]string{
				envUpstreamTimeout: "15s",
				envWriteTimeout:    "15s",
			},
			wantErr:        true,
			wantErrContain: []string{envWriteTimeout, envUpstreamTimeout},
		},
		{
			name: "write timeout shorter than explicit upstream timeout",
			env: map[string]string{
				envUpstreamTimeout: "60s",
			},
			wantErr:        true,
			wantErrContain: []string{envWriteTimeout, envUpstreamTimeout},
		},
		{
			name: "explicit write timeout shorter than default upstream timeout",
			env: map[string]string{
				envWriteTimeout: "5s",
			},
			wantErr:        true,
			wantErrContain: []string{envWriteTimeout, envUpstreamTimeout},
		},
		{
			name: "non-positive write timeout reports only positive requirement",
			env: map[string]string{
				envWriteTimeout: "0s",
			},
			wantErr:        true,
			wantErrContain: []string{envWriteTimeout},
			wantErrExclude: []string{envUpstreamTimeout},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := load(mapLookup(test.env))
			if test.wantErr {
				if err == nil {
					t.Fatalf("load() error = nil, want error containing %v", test.wantErrContain)
				}
				for _, want := range test.wantErrContain {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("load() error = %q, want it to contain %q", err, want)
					}
				}
				for _, unwanted := range test.wantErrExclude {
					if strings.Contains(err.Error(), unwanted) {
						t.Errorf("load() error = %q, want it not to contain %q", err, unwanted)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("load() error = %v, want nil", err)
			}
			if got.HTTP.WriteTimeout <= got.UpstreamTimeout {
				t.Fatalf("HTTP.WriteTimeout (%s) <= UpstreamTimeout (%s)", got.HTTP.WriteTimeout, got.UpstreamTimeout)
			}
		})
	}
}
