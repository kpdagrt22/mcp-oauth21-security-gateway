// Package config loads and validates runtime configuration for the security gateway.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/attestation"
)

const (
	envHTTPAddr             = "GATEWAY_HTTP_ADDR"
	envEnvironment          = "GATEWAY_ENV"
	envTLSCertFile          = "GATEWAY_TLS_CERT_FILE"
	envTLSKeyFile           = "GATEWAY_TLS_KEY_FILE"
	envTLSClientCAFile      = "GATEWAY_TLS_CLIENT_CA_FILE"
	envMTLSClientAuth       = "GATEWAY_MTLS_CLIENTS"
	envRequireDPoP          = "GATEWAY_REQUIRE_DPOP"
	envRequireMTLS          = "GATEWAY_REQUIRE_MTLS"
	envRequireDPoPNonce     = "GATEWAY_DPOP_REQUIRE_NONCE"
	envAgentRegistry        = "GATEWAY_AGENT_REGISTRY_REQUIRED"
	envAgentAttestation     = "GATEWAY_AGENT_ATTESTATION"
	envShutdownTimeout      = "GATEWAY_SHUTDOWN_TIMEOUT"
	envHTTPReadHeader       = "GATEWAY_HTTP_READ_HEADER_TIMEOUT"
	envHTTPReadTimeout      = "GATEWAY_HTTP_READ_TIMEOUT"
	envWriteTimeout         = "GATEWAY_HTTP_WRITE_TIMEOUT"
	envHTTPIdleTimeout      = "GATEWAY_HTTP_IDLE_TIMEOUT"
	envMetricsAddr          = "GATEWAY_METRICS_ADDR"
	envOTELEndpoint         = "OTEL_EXPORTER_OTLP_ENDPOINT"
	envOTELServiceName      = "OTEL_SERVICE_NAME"
	envDatabaseURL          = "GATEWAY_DATABASE_URL"
	envPolicyPath           = "GATEWAY_POLICY_PATH"
	envToolsPath            = "GATEWAY_TOOLS_PATH"
	envServersPath          = "GATEWAY_SERVERS_PATH"
	envTrialMode            = "GATEWAY_TRIAL_MODE"
	envOAuthIssuer          = "GATEWAY_OAUTH_ISSUER"
	envAudience             = "GATEWAY_AUDIENCE"
	envJWTPrivateKey        = "GATEWAY_JWT_PRIVATE_KEY"
	envJWTOtherKeys         = "GATEWAY_JWT_OTHER_KEYS"
	envTraceKEK             = "GATEWAY_TRACE_KEK"
	envTraceKMSKey          = "GATEWAY_TRACE_KMS_KEY"
	envTraceOtherKeys       = "GATEWAY_TRACE_OTHER_KEYS"
	envApprovers            = "GATEWAY_APPROVERS"
	envClients              = "GATEWAY_CLIENTS"
	envCompanyAccess        = "GATEWAY_COMPANY_ACCESS"
	envOIDCIssuer           = "GATEWAY_OIDC_ISSUER"
	envOIDCClientID         = "GATEWAY_OIDC_CLIENT_ID"
	envOIDCClientSecret     = "GATEWAY_OIDC_CLIENT_SECRET" //nolint:gosec // The name of a variable, not a secret.
	envOIDCScopes           = "GATEWAY_OIDC_SCOPES"
	envOIDCGroupsClaim      = "GATEWAY_OIDC_GROUPS_CLAIM"
	envTraceKeyID           = "GATEWAY_TRACE_KEY_ID"
	envUpstreamMCPURL       = "GATEWAY_UPSTREAM_MCP_URL"
	envUpstreamTimeout      = "GATEWAY_UPSTREAM_TIMEOUT"
	envMaxRequestBytes      = "GATEWAY_MAX_REQUEST_BYTES"
	envAuthCodeTTL          = "GATEWAY_AUTH_CODE_TTL"
	envAccessTokenTTL       = "GATEWAY_ACCESS_TOKEN_TTL"
	envRefreshTokenTTL      = "GATEWAY_REFRESH_TOKEN_TTL"
	defaultHTTPAddr         = ":8080"
	defaultEnvironment      = "development"
	defaultShutdownTimeout  = 10 * time.Second
	defaultReadHeaderBudget = 5 * time.Second
	defaultReadBudget       = 15 * time.Second
	defaultWriteBudget      = 15 * time.Second
	defaultIdleBudget       = 60 * time.Second
	defaultMetricsAddr      = ":9090"
	defaultOTELServiceName  = "mcp-oauth21-security-gateway"
	defaultPolicyPath       = "configs/policy.example.json"
	defaultOAuthIssuer      = "http://localhost:8080"
	defaultAudience         = "http://localhost:8080/mcp"
	defaultOIDCScopes       = "openid email profile"
	defaultOIDCGroupsClaim  = "groups"
	defaultTraceKeyID       = "local-dev-v1"
	kmsPrefix               = "arn:"
	defaultUpstreamTimeout  = 10 * time.Second
	defaultMaxRequestBytes  = 1 << 20
	defaultAuthCodeTTL      = 5 * time.Minute
	defaultAccessTokenTTL   = 15 * time.Minute
	defaultRefreshTokenTTL  = 30 * 24 * time.Hour
)

// Config holds the validated runtime settings for the gateway process.
type Config struct {
	HTTPAddr        string
	Environment     string
	ShutdownTimeout time.Duration
	HTTP            HTTPConfig
	// TLSCertFile and TLSKeyFile enable HTTPS on the public listener.
	TLSCertFile string
	TLSKeyFile  string
	// TLSClientCAFile enables verified TLS client certificates for mTLS.
	TLSClientCAFile string
	// MTLSClientAuth is the JSON list of mTLS clients and certificate identities.
	MTLSClientAuth string
	// RequireDPoP and RequireMTLS require sender-constrained tokens globally.
	RequireDPoP bool
	RequireMTLS bool
	// RequireDPoPNonce requires DPoP proofs to carry a server-issued nonce.
	RequireDPoPNonce bool
	// AgentRegistryRequired rejects agents that are not active, reviewed and
	// attested in the agent registry.
	AgentRegistryRequired bool
	// AgentAttestation lists the evidence kinds required for each request.
	AgentAttestation []string

	MetricsAddr     string
	OTELEndpoint    string
	OTELServiceName string

	DatabaseURL string
	PolicyPath  string
	ToolsPath   string
	// ServersPath is a file with several MCP servers, for LoadServers. It replaces
	// PolicyPath, ToolsPath and UpstreamMCPURL.
	ServersPath string
	// TrialMode lets calls through that the policy forbids, and records them.
	TrialMode     bool
	OAuthIssuer   string
	Audience      string
	JWTPrivateKey string
	// JWTOtherKeys sign nothing, but the gateway accepts what they signed.
	JWTOtherKeys []string
	TraceKEK     string
	// TraceKMSKey is the ARN of a key in AWS KMS, instead of a TraceKEK.
	TraceKMSKey string
	// TraceOtherKeys encrypt nothing, but the gateway can read what they encrypted.
	TraceOtherKeys  []TraceKey
	Approvers       string
	Clients         string
	CompanyAccess   string
	OIDC            OIDCConfig
	TraceKeyID      string
	UpstreamMCPURL  string
	UpstreamTimeout time.Duration
	MaxRequestBytes int64
	AuthCodeTTL     time.Duration
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration
}

// TraceKey is a key for audit records. Each record says which one it needs.
type TraceKey struct {
	ID  string
	KEK string // empty for a key in AWS KMS, because its ID is the ARN
}

// OIDCConfig connects the approval page to the company login. Without an Issuer,
// approvers sign in with a password.
type OIDCConfig struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	Scopes       string
	GroupsClaim  string
}

// HTTPConfig holds the HTTP server timeout settings.
type HTTPConfig struct {
	ReadHeaderTimeout time.Duration
	ReadTimeout       time.Duration
	WriteTimeout      time.Duration
	IdleTimeout       time.Duration
}

// Defaults returns the safe baseline configuration used when environment
// variables are not explicitly set.
func Defaults() Config {
	return Config{
		HTTPAddr:        defaultHTTPAddr,
		Environment:     defaultEnvironment,
		ShutdownTimeout: defaultShutdownTimeout,
		HTTP: HTTPConfig{
			ReadHeaderTimeout: defaultReadHeaderBudget,
			ReadTimeout:       defaultReadBudget,
			WriteTimeout:      defaultWriteBudget,
			IdleTimeout:       defaultIdleBudget,
		},
		MetricsAddr:      defaultMetricsAddr,
		OTELServiceName:  defaultOTELServiceName,
		PolicyPath:       defaultPolicyPath,
		OAuthIssuer:      defaultOAuthIssuer,
		Audience:         defaultAudience,
		OIDC:             OIDCConfig{Scopes: defaultOIDCScopes, GroupsClaim: defaultOIDCGroupsClaim},
		TraceKeyID:       defaultTraceKeyID,
		UpstreamTimeout:  defaultUpstreamTimeout,
		MaxRequestBytes:  defaultMaxRequestBytes,
		AuthCodeTTL:      defaultAuthCodeTTL,
		AccessTokenTTL:   defaultAccessTokenTTL,
		RefreshTokenTTL:  defaultRefreshTokenTTL,
		AgentAttestation: []string{attestation.EvidenceClientID},
	}
}

// Load reads configuration from the process environment and validates it.
func Load() (Config, error) {
	return load(os.LookupEnv)
}

type lookupFunc func(string) (string, bool)

func load(lookup lookupFunc) (Config, error) {
	cfg := Defaults()

	setString := func(name string, target *string) {
		if raw, ok := lookup(name); ok {
			*target = strings.TrimSpace(raw)
		}
	}
	setString(envHTTPAddr, &cfg.HTTPAddr)
	setString(envEnvironment, &cfg.Environment)
	setString(envTLSCertFile, &cfg.TLSCertFile)
	setString(envTLSKeyFile, &cfg.TLSKeyFile)
	setString(envTLSClientCAFile, &cfg.TLSClientCAFile)
	setString(envMTLSClientAuth, &cfg.MTLSClientAuth)
	setString(envMetricsAddr, &cfg.MetricsAddr)
	setString(envOTELEndpoint, &cfg.OTELEndpoint)
	setString(envOTELServiceName, &cfg.OTELServiceName)
	setString(envDatabaseURL, &cfg.DatabaseURL)
	setString(envPolicyPath, &cfg.PolicyPath)
	setString(envToolsPath, &cfg.ToolsPath)
	setString(envServersPath, &cfg.ServersPath)
	setString(envOAuthIssuer, &cfg.OAuthIssuer)
	setString(envAudience, &cfg.Audience)
	setString(envJWTPrivateKey, &cfg.JWTPrivateKey)
	setString(envTraceKEK, &cfg.TraceKEK)
	setString(envTraceKMSKey, &cfg.TraceKMSKey)
	setString(envApprovers, &cfg.Approvers)
	setString(envClients, &cfg.Clients)
	setString(envCompanyAccess, &cfg.CompanyAccess)
	setString(envOIDCIssuer, &cfg.OIDC.Issuer)
	setString(envOIDCClientID, &cfg.OIDC.ClientID)
	setString(envOIDCClientSecret, &cfg.OIDC.ClientSecret)
	setString(envOIDCScopes, &cfg.OIDC.Scopes)
	setString(envOIDCGroupsClaim, &cfg.OIDC.GroupsClaim)
	setString(envTraceKeyID, &cfg.TraceKeyID)
	setString(envUpstreamMCPURL, &cfg.UpstreamMCPURL)
	var jwtOtherKeys, traceOtherKeys string
	setString(envJWTOtherKeys, &jwtOtherKeys)
	setString(envTraceOtherKeys, &traceOtherKeys)

	var errs []error
	cfg.JWTOtherKeys = splitList(jwtOtherKeys)
	for _, entry := range splitList(traceOtherKeys) {
		if strings.HasPrefix(entry, kmsPrefix) && !strings.Contains(entry, "=") {
			cfg.TraceOtherKeys = append(cfg.TraceOtherKeys, TraceKey{ID: entry})
			continue
		}
		// A key contains no equals sign, an ID may.
		if end := strings.LastIndexByte(entry, '='); end >= 0 {
			cfg.TraceOtherKeys = append(cfg.TraceOtherKeys, TraceKey{ID: strings.TrimSpace(entry[:end]), KEK: strings.TrimSpace(entry[end+1:])})
		} else {
			cfg.TraceOtherKeys = append(cfg.TraceOtherKeys, TraceKey{KEK: entry})
		}
	}
	cfg.ShutdownTimeout = durationFromLookup(lookup, envShutdownTimeout, cfg.ShutdownTimeout, &errs)
	cfg.HTTP.ReadHeaderTimeout = durationFromLookup(lookup, envHTTPReadHeader, cfg.HTTP.ReadHeaderTimeout, &errs)
	cfg.HTTP.ReadTimeout = durationFromLookup(lookup, envHTTPReadTimeout, cfg.HTTP.ReadTimeout, &errs)
	cfg.HTTP.WriteTimeout = durationFromLookup(lookup, envWriteTimeout, cfg.HTTP.WriteTimeout, &errs)
	cfg.HTTP.IdleTimeout = durationFromLookup(lookup, envHTTPIdleTimeout, cfg.HTTP.IdleTimeout, &errs)
	cfg.UpstreamTimeout = durationFromLookup(lookup, envUpstreamTimeout, cfg.UpstreamTimeout, &errs)
	cfg.AuthCodeTTL = durationFromLookup(lookup, envAuthCodeTTL, cfg.AuthCodeTTL, &errs)
	cfg.AccessTokenTTL = durationFromLookup(lookup, envAccessTokenTTL, cfg.AccessTokenTTL, &errs)
	cfg.RefreshTokenTTL = durationFromLookup(lookup, envRefreshTokenTTL, cfg.RefreshTokenTTL, &errs)
	cfg.TrialMode = boolFromLookup(lookup, envTrialMode, &errs)
	cfg.RequireDPoP = boolFromLookup(lookup, envRequireDPoP, &errs)
	cfg.RequireMTLS = boolFromLookup(lookup, envRequireMTLS, &errs)
	cfg.RequireDPoPNonce = boolFromLookup(lookup, envRequireDPoPNonce, &errs)
	cfg.AgentRegistryRequired = boolFromLookup(lookup, envAgentRegistry, &errs)
	if raw, ok := lookup(envAgentAttestation); ok {
		requirements, err := attestation.ParseRequirements(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", envAgentAttestation, err))
		} else {
			cfg.AgentAttestation = requirements
		}
	}
	cfg.MaxRequestBytes = int64FromLookup(lookup, envMaxRequestBytes, cfg.MaxRequestBytes, &errs)

	if err := cfg.Validate(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
}

func durationFromLookup(lookup lookupFunc, name string, fallback time.Duration, errs *[]error) time.Duration {
	raw, ok := lookup(name)
	if !ok {
		return fallback
	}
	value := strings.TrimSpace(raw)
	if value == "" {
		*errs = append(*errs, fmt.Errorf("%s must not be empty", name))
		return fallback
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s must be a valid duration: %w", name, err))
		return fallback
	}
	return parsed
}

// boolFromLookup accepts only true and false, so that a typing mistake cannot
// switch off protection.
func boolFromLookup(lookup lookupFunc, name string, errs *[]error) bool {
	raw, ok := lookup(name)
	if !ok {
		return false
	}
	value := strings.TrimSpace(raw)
	if value != "true" && value != "false" {
		*errs = append(*errs, fmt.Errorf("%s must be true or false", name))
	}
	return value == "true"
}

func int64FromLookup(lookup lookupFunc, name string, fallback int64, errs *[]error) int64 {
	raw, ok := lookup(name)
	if !ok {
		return fallback
	}
	value := strings.TrimSpace(raw)
	if value == "" {
		*errs = append(*errs, fmt.Errorf("%s must not be empty", name))
		return fallback
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s must be an integer: %w", name, err))
		return fallback
	}
	return parsed
}

// Validate checks that all configuration values are present and safe to use.
func (c Config) Validate() error {
	var errs []error

	if err := validateHTTPAddr(c.HTTPAddr); err != nil {
		errs = append(errs, fmt.Errorf("HTTPAddr: %w", err))
	}
	if !isSupportedEnvironment(c.Environment) {
		errs = append(errs, fmt.Errorf(
			"environment %q must be one of development, test, staging, production",
			c.Environment,
		))
	}
	if c.ShutdownTimeout <= 0 {
		errs = append(errs, fmt.Errorf("%s (ShutdownTimeout) must be greater than zero", envShutdownTimeout))
	}
	if c.HTTP.ReadHeaderTimeout <= 0 {
		errs = append(errs, fmt.Errorf("%s (HTTP.ReadHeaderTimeout) must be greater than zero", envHTTPReadHeader))
	}
	if c.HTTP.ReadTimeout <= 0 {
		errs = append(errs, fmt.Errorf("%s (HTTP.ReadTimeout) must be greater than zero", envHTTPReadTimeout))
	}
	if c.HTTP.WriteTimeout <= 0 {
		errs = append(errs, fmt.Errorf("%s (HTTP.WriteTimeout) must be greater than zero", envWriteTimeout))
	}
	if c.HTTP.IdleTimeout <= 0 {
		errs = append(errs, fmt.Errorf("%s (HTTP.IdleTimeout) must be greater than zero", envHTTPIdleTimeout))
	}
	if err := validateHTTPAddr(c.MetricsAddr); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", envMetricsAddr, err))
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		errs = append(errs, fmt.Errorf("%s and %s must be set together", envTLSCertFile, envTLSKeyFile))
	}
	if c.TLSClientCAFile != "" && c.TLSCertFile == "" {
		errs = append(errs, fmt.Errorf("%s requires %s and %s", envTLSClientCAFile, envTLSCertFile, envTLSKeyFile))
	}
	if c.MTLSClientAuth != "" && (c.TLSCertFile == "" || c.TLSClientCAFile == "") {
		errs = append(errs, fmt.Errorf("%s requires %s, %s and %s", envMTLSClientAuth, envTLSCertFile, envTLSKeyFile, envTLSClientCAFile))
	}
	if c.MetricsAddr != "" && c.MetricsAddr == c.HTTPAddr {
		errs = append(errs, fmt.Errorf("%s must differ from %s so metrics stay on a dedicated listener", envMetricsAddr, envHTTPAddr))
	}
	if c.OTELEndpoint != "" {
		if err := validateAbsoluteHTTPURL(c.OTELEndpoint); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", envOTELEndpoint, err))
		}
	}
	if strings.TrimSpace(c.OTELServiceName) == "" {
		errs = append(errs, fmt.Errorf("%s must not be empty", envOTELServiceName))
	}

	if strings.TrimSpace(c.PolicyPath) == "" && c.ServersPath == "" {
		errs = append(errs, fmt.Errorf("%s must not be empty", envPolicyPath))
	}
	if err := validateAbsoluteHTTPURL(c.OAuthIssuer); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", envOAuthIssuer, err))
	}
	if err := validateAbsoluteHTTPURL(c.Audience); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", envAudience, err))
	}
	if c.UpstreamMCPURL != "" {
		if err := validateAbsoluteHTTPURL(c.UpstreamMCPURL); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", envUpstreamMCPURL, err))
		}
	}
	if c.ServersPath != "" && (c.UpstreamMCPURL != "" || c.ToolsPath != "" || c.PolicyPath != "" && c.PolicyPath != defaultPolicyPath) {
		// Somebody could think that this policy applies.
		errs = append(errs, fmt.Errorf("%s has the settings of each MCP server, so %s, %s and %s cannot be set too", envServersPath, envUpstreamMCPURL, envPolicyPath, envToolsPath))
	}
	errs = append(errs, c.validateOIDC()...)
	if c.UpstreamTimeout <= 0 {
		errs = append(errs, fmt.Errorf("%s must be greater than zero", envUpstreamTimeout))
	}
	if c.HTTP.WriteTimeout > 0 && c.UpstreamTimeout > 0 && c.HTTP.WriteTimeout <= c.UpstreamTimeout {
		errs = append(errs, fmt.Errorf("%s (%s) must be greater than %s (%s)", envWriteTimeout, c.HTTP.WriteTimeout, envUpstreamTimeout, c.UpstreamTimeout))
	}
	if c.MaxRequestBytes <= 0 {
		errs = append(errs, fmt.Errorf("%s must be greater than zero", envMaxRequestBytes))
	}
	if c.AuthCodeTTL < time.Second {
		errs = append(errs, fmt.Errorf("%s must be at least 1s", envAuthCodeTTL))
	}
	if c.AccessTokenTTL < time.Second {
		errs = append(errs, fmt.Errorf("%s must be at least 1s", envAccessTokenTTL))
	}
	if c.RefreshTokenTTL < time.Second {
		errs = append(errs, fmt.Errorf("%s must be at least 1s", envRefreshTokenTTL))
	}
	if strings.TrimSpace(c.TraceKeyID) == "" {
		errs = append(errs, fmt.Errorf("%s must not be empty", envTraceKeyID))
	}

	if c.JWTPrivateKey != "" {
		if err := validateBase64Key(c.JWTPrivateKey); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", envJWTPrivateKey, err))
		}
	}
	if c.TraceKEK != "" {
		if err := validateBase64Key(c.TraceKEK); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", envTraceKEK, err))
		}
	}

	// The errors do not repeat the entries, because these are secrets.
	for i, key := range c.JWTOtherKeys {
		if err := validateBase64Key(key); err != nil {
			errs = append(errs, fmt.Errorf("%s: key %d %w", envJWTOtherKeys, i+1, err))
		}
	}
	// Records would get the wrong ID if only the key or only its ID was replaced. Then
	// two of these are the same.
	traceKeyIDs, traceKeys := map[string]bool{c.TraceKeyID: true}, map[string]bool{c.TraceKEK: true}
	if c.TraceKMSKey != "" {
		if c.TraceKEK != "" {
			errs = append(errs, fmt.Errorf("%s and %s cannot both be set; move the old key to %s as ID=key", envTraceKEK, envTraceKMSKey, envTraceOtherKeys))
		}
		traceKeyIDs = map[string]bool{c.TraceKMSKey: true}
	}
	for i, key := range c.TraceOtherKeys {
		err := validateBase64Key(key.KEK)
		if key.KEK == "" && strings.HasPrefix(key.ID, kmsPrefix) {
			if traceKeyIDs[key.ID] {
				errs = append(errs, fmt.Errorf("%s: entry %d is there twice", envTraceOtherKeys, i+1))
			}
			traceKeyIDs[key.ID] = true
			continue
		}
		switch {
		case key.ID == "":
			errs = append(errs, fmt.Errorf("%s: entry %d must look like ID=key", envTraceOtherKeys, i+1))
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: the key of entry %d %w", envTraceOtherKeys, i+1, err))
		case traceKeyIDs[key.ID]:
			errs = append(errs, fmt.Errorf("%s: entry %d has the same ID as another key; a new key in %s needs a new ID in %s", envTraceOtherKeys, i+1, envTraceKEK, envTraceKeyID))
		case traceKeys[key.KEK]:
			errs = append(errs, fmt.Errorf("%s: entry %d is the same key as another one, with a different ID; %s and %s have to change together", envTraceOtherKeys, i+1, envTraceKEK, envTraceKeyID))
		}
		traceKeyIDs[key.ID], traceKeys[key.KEK] = true, true
	}

	if c.Environment == "staging" || c.Environment == "production" {
		if c.DatabaseURL == "" {
			errs = append(errs, fmt.Errorf("%s is required in %s", envDatabaseURL, c.Environment))
		}
		if c.JWTPrivateKey == "" {
			errs = append(errs, fmt.Errorf("%s is required in %s", envJWTPrivateKey, c.Environment))
		}
		if c.TraceKEK == "" && c.TraceKMSKey == "" {
			errs = append(errs, fmt.Errorf("%s or %s is required in %s", envTraceKEK, envTraceKMSKey, c.Environment))
		}
		if c.Approvers == "" && c.CompanyAccess == "" {
			errs = append(errs, fmt.Errorf("%s or %s is required in %s", envApprovers, envCompanyAccess, c.Environment))
		}
		if c.UpstreamMCPURL == "" && c.ServersPath == "" {
			errs = append(errs, fmt.Errorf("%s or %s is required in %s", envUpstreamMCPURL, envServersPath, c.Environment))
		}
		if c.OAuthIssuer == defaultOAuthIssuer {
			errs = append(errs, fmt.Errorf("%s must be explicitly configured in %s", envOAuthIssuer, c.Environment))
		}
		if c.Audience == defaultAudience {
			errs = append(errs, fmt.Errorf("%s must be explicitly configured in %s", envAudience, c.Environment))
		}
	}

	return errors.Join(errs...)
}

func (c Config) validateOIDC() []error {
	if c.OIDC.Issuer == "" {
		if c.OIDC.ClientID != "" || c.OIDC.ClientSecret != "" {
			return []error{fmt.Errorf("%s is required with %s and %s", envOIDCIssuer, envOIDCClientID, envOIDCClientSecret)}
		}
		return nil
	}
	var errs []error
	if err := validateAbsoluteHTTPURL(c.OIDC.Issuer); err != nil {
		errs = append(errs, fmt.Errorf("%s: %w", envOIDCIssuer, err))
	}
	if c.OIDC.ClientID == "" || c.OIDC.ClientSecret == "" {
		errs = append(errs, fmt.Errorf("%s and %s are required with %s", envOIDCClientID, envOIDCClientSecret, envOIDCIssuer))
	}
	if !slices.Contains(strings.Fields(c.OIDC.Scopes), "openid") {
		errs = append(errs, fmt.Errorf("%s must contain openid", envOIDCScopes))
	}
	if c.OIDC.GroupsClaim == "" {
		errs = append(errs, fmt.Errorf("%s must not be empty", envOIDCGroupsClaim))
	}
	if c.Environment == "staging" || c.Environment == "production" {
		// Whoever can change the traffic could sign in as anybody.
		for name, value := range map[string]string{envOIDCIssuer: c.OIDC.Issuer, envOAuthIssuer: c.OAuthIssuer} {
			if !strings.HasPrefix(value, "https://") {
				errs = append(errs, fmt.Errorf("%s must use https with the company login in %s", name, c.Environment))
			}
		}
	}
	return errs
}

func validateHTTPAddr(addr string) error {
	if addr == "" {
		return errors.New("must not be empty")
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("must be in host:port form: %w", err)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("port %q must be an integer between 1 and 65535", port)
	}
	return nil
}

func validateAbsoluteHTTPURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("must not be empty")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("must be a valid URL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("must use http or https scheme")
	}
	if parsed.Host == "" {
		return errors.New("must include a host")
	}
	if parsed.Fragment != "" {
		return errors.New("must not include a fragment")
	}
	return nil
}

// splitList splits at commas and leaves out empty entries.
func splitList(raw string) []string {
	var entries []string
	for entry := range strings.SplitSeq(raw, ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			entries = append(entries, entry)
		}
	}
	return entries
}

func validateBase64Key(raw string) error {
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return errors.New("must be unpadded base64url")
	}
	if len(decoded) != 32 {
		return errors.New("must decode to exactly 32 bytes")
	}
	return nil
}

func isSupportedEnvironment(environment string) bool {
	switch environment {
	case "development", "test", "staging", "production":
		return true
	default:
		return false
	}
}
