// Command gateway runs the MCP OAuth 2.1 security gateway HTTP server.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/audit"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/awskms"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/crypto/envelope"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/oauth"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/server"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/memory"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/store/postgres"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/tools"
)

// version is set at build time.
var version = "dev"

const startupTimeout = 30 * time.Second

func main() {
	if len(os.Args) > 1 {
		commands := map[string]func(args []string, stdout, stderr io.Writer) error{
			"agents":      agentsCommand,
			"archive":     archiveCommand,
			"audit":       auditCommand,
			"permissions": permissionsCommand,
			"sessions":    sessionsCommand,
			"tools":       toolsCommand,
		}
		if command, ok := commands[os.Args[1]]; ok {
			if err := command(os.Args[2:], os.Stdout, os.Stderr); err != nil {
				fmt.Fprintf(os.Stderr, "%s: %v\n", os.Args[1], err)
				os.Exit(1)
			}
			return
		}
	}
	showVersion := flag.Bool("version", false, "print the version and exit")
	hashPasswordFlag := flag.Bool("hash-password", false, "read a password from standard input, print its bcrypt hash and exit")
	newClientSecret := flag.Bool("new-client-secret", false, "print a new secret for a client with company access, and its hash for GATEWAY_COMPANY_ACCESS, and exit")
	var policyPath string
	var checkPolicy bool
	flag.Func("check-policy", "validate the specified policy file and exit", func(path string) error {
		policyPath = path
		checkPolicy = true
		return nil
	})
	checkServers := flag.String("check-servers", "", "validate the specified `file` with a list of MCP servers, their policies and approved tools, and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *hashPasswordFlag {
		password, err := readPassword(os.Stdin)
		if err == nil {
			var hash string
			if hash, err = hashPassword(password); err == nil {
				fmt.Println(hash)
				return
			}
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if *newClientSecret {
		// It is random, so a fast hash is enough. Passwords of people need bcrypt.
		secret := rand.Text() + rand.Text()
		fmt.Printf("secret for the client: %s\nsecrets_sha256:        %x\n", secret, sha256.Sum256([]byte(secret)))
		return
	}
	if checkPolicy {
		loaded, err := policy.LoadFile(policyPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, w := range loaded.Warnings() {
			fmt.Fprintln(os.Stderr, w)
		}
		return
	}

	if *checkServers != "" {
		if _, err := loadMCPServers(config.Config{ServersPath: *checkServers}, slog.New(slog.NewTextHandler(os.Stderr, nil))); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	logger := slog.New(observability.NewContextHandler(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, logger)
	stop()
	if err != nil {
		logger.Error("gateway exited with error", "error", err)
		os.Exit(1)
	}
}

// run serves until ctx is canceled.
func run(ctx context.Context, logger *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	tracingProvider, err := observability.SetupTracing(ctx, observability.TracingConfig{
		Endpoint:    cfg.OTELEndpoint,
		ServiceName: cfg.OTELServiceName,
		Environment: cfg.Environment,
	})
	if err != nil {
		return fmt.Errorf("initialize tracing: %w", err)
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if shutdownErr := tracingProvider.Shutdown(shutdownCtx); shutdownErr != nil {
			logger.Error("tracer provider shutdown failed", "error", shutdownErr)
		}
	}()

	logger.Info("starting gateway", "version", version)

	metrics := observability.NewMetrics()
	telemetry := observability.NewTelemetry(
		metrics,
		observability.NewTracer(tracingProvider, "github.com/kpdagrt22/mcp-oauth21-security-gateway"),
		logger,
	)

	mcpServers, err := loadMCPServers(cfg, logger)
	if err != nil {
		return err
	}

	startupCtx, cancelStartup := context.WithTimeout(ctx, startupTimeout)
	defer cancelStartup()

	persistence, err := openStore(startupCtx, cfg, logger)
	if err != nil {
		return err
	}
	defer persistence.Close()

	jwtSeeds, err := resolveJWTSeeds(cfg, logger)
	if err != nil {
		return err
	}
	jwtManager, err := oauth.NewJWTManager(cfg.OAuthIssuer, jwtSeeds[0], jwtSeeds[1:]...)
	if err != nil {
		return fmt.Errorf("initialize JWT manager: %w", err)
	}

	auditKey, auditSecret, err := resolveAuditKey(startupCtx, cfg, jwtSeeds[0], logger)
	if err != nil {
		return err
	}
	encryptor, err := newTraceEncryptor(startupCtx, cfg, auditKey, logger)
	if err != nil {
		return err
	}
	auditRecorder, err := audit.NewRecorder(persistence, encryptor, audit.WithTelemetry(telemetry), audit.WithLogger(logger))
	if err != nil {
		return fmt.Errorf("initialize audit recorder: %w", err)
	}

	redactor, err := guardrails.NewRedactor(deriveKeys("redaction-key", [][]byte{auditSecret})[0])
	if err != nil {
		return fmt.Errorf("initialize redactor: %w", err)
	}
	decoder, err := guardrails.NewJSONRPCDecoder(cfg.MaxRequestBytes)
	if err != nil {
		return fmt.Errorf("initialize JSON-RPC decoder: %w", err)
	}

	approvers, err := resolveApprovers(cfg, mcpServers, logger)
	if err != nil {
		return err
	}
	company, err := newCompanySignIn(ctx, cfg, jwtSeeds, logger)
	if err != nil {
		return err
	}
	access, err := resolveCompanyAccess(cfg, mcpServers)
	if err != nil {
		return err
	}
	clients, err := resolveClients(cfg, mcpServers, logger)
	if err != nil {
		return err
	}
	if err := clients.Include(access.SigningClients()); err != nil {
		return fmt.Errorf("load GATEWAY_COMPANY_ACCESS: %w", err)
	}
	go clients.Check(ctx)
	if access != nil {
		// An early warning. The gateway asks again when it needs the keys.
		go func() {
			if err := access.Check(ctx); err != nil && ctx.Err() == nil {
				logger.Warn("the keys for company access cannot be loaded; nobody gets access this way until they can", "issuer", access.Issuer(), "error", err)
			}
		}()
	}
	mtlsClients, err := oauth.ParseMTLSClientAuth(cfg.MTLSClientAuth)
	if err != nil {
		return fmt.Errorf("load %s: %w", "GATEWAY_MTLS_CLIENTS", err)
	}
	resources := make([]oauth.Resource, 0, len(mcpServers))
	for _, mcpServer := range mcpServers {
		resources = append(resources, oauth.Resource{
			Address: mcpServer.Address, Agents: mcpServer.Policy, TrialMode: mcpServer.TrialMode,
			RequireDPoP: mcpServer.RequireDPoP, RequireMTLS: mcpServer.RequireMTLS,
		})
	}
	oauthService, err := oauth.NewService(oauth.ServiceConfig{
		Issuer:                cfg.OAuthIssuer,
		AccessTokenTTL:        cfg.AccessTokenTTL,
		RefreshTokenTTL:       cfg.RefreshTokenTTL,
		AuthCodeTTL:           cfg.AuthCodeTTL,
		RequireDPoP:           cfg.RequireDPoP,
		RequireMTLS:           cfg.RequireMTLS,
		RequireDPoPNonce:      cfg.RequireDPoPNonce,
		AgentRegistryRequired: cfg.AgentRegistryRequired,
		AgentAttestation:      cfg.AgentAttestation,
	}, oauth.ServiceDependencies{
		Store:     persistence,
		Resources: resources,
		JWT:       jwtManager,
		Approvers: approvers,
		Company:   company,
		Clients:   clients,
		Access:    access,
		MTLS:      mtlsClients,
		Auditor:   auditRecorder,
		Logger:    logger,
		Telemetry: telemetry,
	})
	if err != nil {
		return fmt.Errorf("initialize OAuth service: %w", err)
	}
	oauthHandler, err := oauth.NewHandler(oauthService)
	if err != nil {
		return fmt.Errorf("initialize OAuth handler: %w", err)
	}

	upstreamClient := server.NewUpstreamHTTPClient(cfg.UpstreamTimeout)
	for i := range mcpServers {
		mcpServer := &mcpServers[i]
		serverTelemetry := telemetry.ForServer(mcpServer.Name)
		mcpServer.Policy.WithTelemetry(serverTelemetry)
		mcpServer.Auth, err = policy.NewAuthenticator(mcpServer.Policy, jwtManager, persistence, mcpServer.Address)
		if err != nil {
			return fmt.Errorf("initialize authenticator: %w", err)
		}
		mcpServer.Auth.WithTelemetry(serverTelemetry)
		mcpServer.Auth.WithRequiredBinding(mcpServer.RequireDPoP, mcpServer.RequireMTLS)
		mcpServer.Auth.WithRequiredNonce(cfg.RequireDPoPNonce)
		mcpServer.Auth.WithAgentRegistry(persistence, cfg.AgentRegistryRequired, cfg.AgentAttestation, auditRecorder)
		if mcpServer.URL != nil {
			mcpServer.ToolClient = &tools.Client{
				HTTP: upstreamClient, URL: mcpServer.URL.String(), Version: version, MaxBytes: cfg.MaxRequestBytes,
			}
		}
	}

	// Only PostgreSQL has one. The store in memory is for a single gateway.
	sharedCounter, _ := persistence.(guardrails.SharedCounter)
	deps := server.Dependencies{
		OAuth:          oauthHandler,
		MCPServers:     mcpServers,
		Decoder:        decoder,
		Limiter:        guardrails.NewLimiter(sharedCounter, logger),
		Redactor:       redactor,
		Audit:          auditRecorder,
		Store:          persistence,
		UpstreamClient: upstreamClient,
		Telemetry:      telemetry,
		SessionKeys:    deriveKeys("mcp-session-key", jwtSeeds),
	}
	srv := server.New(cfg, logger, deps)
	metricsSrv := server.NewMetricsServer(cfg, metrics.Handler(), logger)

	logger.Info(
		"starting MCP OAuth 2.1 security gateway",
		"environment", cfg.Environment,
		"address", cfg.HTTPAddr,
		"metrics_address", cfg.MetricsAddr,
		"otel_endpoint_configured", cfg.OTELEndpoint != "",
		"oauth_issuer", cfg.OAuthIssuer,
		"store", storeKind(cfg),
		"other_signing_keys", len(cfg.JWTOtherKeys),
		"other_audit_keys", len(cfg.TraceOtherKeys),
		"tls_enabled", cfg.TLSCertFile != "",
		"require_dpop", cfg.RequireDPoP,
		"require_mtls", cfg.RequireMTLS,
		"agent_registry_required", cfg.AgentRegistryRequired,
		"agent_attestation", cfg.AgentAttestation,
	)

	for _, mcpServer := range mcpServers {
		logger.Info("MCP server",
			"server", mcpServer.Name,
			"audience", mcpServer.Address,
			"upstream_configured", mcpServer.URL != nil,
			"tools_need_approval", mcpServer.ApprovedTools != nil,
			"trial_mode", mcpServer.TrialMode,
			"require_dpop", mcpServer.RequireDPoP,
			"require_mtls", mcpServer.RequireMTLS,
		)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	type serverResult struct {
		name string
		err  error
	}
	results := make(chan serverResult, 2)
	go func() {
		results <- serverResult{name: "gateway", err: srv.ListenAndServe(runCtx)}
	}()
	go func() {
		results <- serverResult{name: "metrics", err: metricsSrv.ListenAndServe(runCtx)}
	}()

	var runErr error
	for i := 0; i < 2; i++ {
		result := <-results
		if result.err != nil && runErr == nil {
			runErr = fmt.Errorf("%s server: %w", result.name, result.err)
			cancelRun()
		}
	}
	if runErr != nil {
		return runErr
	}

	logger.Info("gateway stopped cleanly")
	return nil
}

func openStore(ctx context.Context, cfg config.Config, logger *slog.Logger) (store.Store, error) {
	if cfg.DatabaseURL == "" {
		logger.Warn("using in-memory store; data is lost on restart")
		return memory.New(), nil
	}
	pgStore, err := postgres.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return nil, fmt.Errorf("open PostgreSQL store: %w", err)
	}
	if err := pgStore.MigrateUp(ctx); err != nil {
		pgStore.Close()
		return nil, fmt.Errorf("apply database migrations: %w", err)
	}
	return pgStore, nil
}

func storeKind(cfg config.Config) string {
	if cfg.DatabaseURL == "" {
		return "memory"
	}
	return "postgres"
}

// resolveJWTSeeds returns the seed that signs first, and then the ones that the gateway
// only accepts.
func resolveJWTSeeds(cfg config.Config, logger *slog.Logger) ([][]byte, error) {
	seed, err := resolveJWTSeed(cfg, logger)
	if err != nil {
		return nil, err
	}
	seeds := [][]byte{seed}
	for _, key := range cfg.JWTOtherKeys {
		seed, err := decodeBase64Key(key)
		if err != nil {
			return nil, fmt.Errorf("decode GATEWAY_JWT_OTHER_KEYS: %w", err)
		}
		seeds = append(seeds, seed)
	}
	return seeds, nil
}

// deriveKeys returns a key for another purpose from each seed.
func deriveKeys(purpose string, seeds [][]byte) [][]byte {
	var keys [][]byte
	for _, seed := range seeds {
		key := sha256.Sum256(append([]byte("mcp-oauth21-gateway:"+purpose+":v1\x00"), seed...))
		keys = append(keys, key[:])
	}
	return keys
}

func resolveJWTSeed(cfg config.Config, logger *slog.Logger) ([]byte, error) {
	if cfg.JWTPrivateKey != "" {
		seed, err := decodeBase64Key(cfg.JWTPrivateKey)
		if err != nil {
			return nil, fmt.Errorf("decode JWT private key: %w", err)
		}
		if len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("JWT private key must decode to %d bytes", ed25519.SeedSize)
		}
		return seed, nil
	}
	if cfg.Environment != "development" && cfg.Environment != "test" {
		return nil, errors.New("JWT private key is required outside development and test")
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, fmt.Errorf("generate ephemeral JWT seed: %w", err)
	}
	logger.Warn("using ephemeral Ed25519 signing key; configure GATEWAY_JWT_PRIVATE_KEY for stable tokens")
	return seed, nil
}

func resolveApprovers(cfg config.Config, mcpServers []server.MCPServer, logger *slog.Logger) (*oauth.Approvers, error) {
	parse := oauth.ParseApprovers
	if cfg.OIDC.Issuer != "" {
		parse = oauth.ParseCompanyApprovers
	}
	approvers, err := parse(cfg.Approvers)
	if err != nil {
		return nil, fmt.Errorf("load GATEWAY_APPROVERS: %w", err)
	}
	approvable := approvers.Agents()
	if len(approvable) == 0 && cfg.CompanyAccess == "" {
		logger.Warn("GATEWAY_APPROVERS is empty; nobody can approve an authorization request")
	}
	for _, agentID := range approvable {
		if !hasAgent(mcpServers, agentID) {
			return nil, fmt.Errorf("GATEWAY_APPROVERS lists agent %q, which is not in the policy", agentID)
		}
	}
	return approvers, nil
}

func resolveClients(cfg config.Config, mcpServers []server.MCPServer, logger *slog.Logger) (*oauth.ListedClients, error) {
	clients, err := oauth.ParseListedClients(cfg.Clients, logger)
	if err != nil {
		return nil, fmt.Errorf("load GATEWAY_CLIENTS: %w", err)
	}
	for _, agentID := range clients.Agents() {
		if !hasAgent(mcpServers, agentID) {
			return nil, fmt.Errorf("GATEWAY_CLIENTS lists agent %q, which is not in the policy", agentID)
		}
	}
	return clients, nil
}

// resolveCompanyAccess returns nil if company access is not configured.
func resolveCompanyAccess(cfg config.Config, mcpServers []server.MCPServer) (*oauth.CompanyAccess, error) {
	access, err := oauth.ParseCompanyAccess(cfg.CompanyAccess)
	if err != nil {
		return nil, fmt.Errorf("load GATEWAY_COMPANY_ACCESS: %w", err)
	}
	for _, agentID := range access.Agents() {
		if !hasAgent(mcpServers, agentID) {
			return nil, fmt.Errorf("GATEWAY_COMPANY_ACCESS lists agent %q, which is not in the policy", agentID)
		}
	}
	if access != nil && (cfg.Environment == "staging" || cfg.Environment == "production") {
		// Whoever can change the traffic could replace the keys, or read a statement.
		if !strings.HasPrefix(access.Issuer(), "https://") || !strings.HasPrefix(cfg.OAuthIssuer, "https://") {
			return nil, fmt.Errorf("the issuer in GATEWAY_COMPANY_ACCESS and GATEWAY_OAUTH_ISSUER must use https in %s", cfg.Environment)
		}
	}
	return access, nil
}

// newCompanySignIn returns nil if the company login is not configured.
func newCompanySignIn(ctx context.Context, cfg config.Config, jwtSeeds [][]byte, logger *slog.Logger) (*oauth.CompanySignIn, error) {
	if cfg.OIDC.Issuer == "" {
		return nil, nil
	}
	company, err := oauth.NewCompanySignIn(oauth.CompanySignInConfig{
		Issuer:       cfg.OIDC.Issuer,
		ClientID:     cfg.OIDC.ClientID,
		ClientSecret: cfg.OIDC.ClientSecret,
		Scopes:       strings.Fields(cfg.OIDC.Scopes),
		GroupsClaim:  cfg.OIDC.GroupsClaim,
		RedirectURL:  strings.TrimRight(cfg.OAuthIssuer, "/") + oauth.CallbackPath,
		Keys:         deriveKeys("company-sign-in-key", jwtSeeds),
	})
	if err != nil {
		return nil, fmt.Errorf("initialize company login: %w", err)
	}
	// An early warning. The gateway asks again at the next sign-in.
	go func() {
		if err := company.Discover(ctx); err != nil && ctx.Err() == nil {
			logger.Warn("the company login does not answer; nobody can approve an agent until it does", "error", err)
		}
	}()
	return company, nil
}

// resolveAuditKey returns the key for new audit records, and the secret from which the
// key for the hashes in them comes. A key in AWS KMS never leaves it, so the hashes then
// depend on the signing key.
func resolveAuditKey(ctx context.Context, cfg config.Config, jwtSeed []byte, logger *slog.Logger) (envelope.KeyWrapper, []byte, error) {
	if cfg.TraceKMSKey == "" {
		kek, err := resolveTraceKEK(cfg, logger)
		if err != nil {
			return nil, nil, err
		}
		key, err := envelope.NewAESGCMKeyWrapper(cfg.TraceKeyID, kek)
		if err != nil {
			return nil, nil, fmt.Errorf("initialize trace key wrapper: %w", err)
		}
		return key, kek, nil
	}
	key, err := awskms.New(ctx, cfg.TraceKMSKey, logger)
	if err != nil {
		return nil, nil, err
	}
	if err := key.Check(ctx); err != nil {
		return nil, nil, fmt.Errorf("the gateway cannot use GATEWAY_TRACE_KMS_KEY: %w", err)
	}
	return key, jwtSeed, nil
}

func resolveTraceKEK(cfg config.Config, logger *slog.Logger) ([]byte, error) {
	if cfg.TraceKEK != "" {
		kek, err := decodeBase64Key(cfg.TraceKEK)
		if err != nil {
			return nil, fmt.Errorf("decode trace KEK: %w", err)
		}
		if len(kek) != envelope.DEKSize {
			return nil, fmt.Errorf("trace KEK must decode to %d bytes", envelope.DEKSize)
		}
		return kek, nil
	}
	if cfg.Environment != "development" && cfg.Environment != "test" {
		return nil, errors.New("trace KEK is required outside development and test")
	}
	kek := make([]byte, envelope.DEKSize)
	if _, err := rand.Read(kek); err != nil {
		return nil, fmt.Errorf("generate ephemeral trace KEK: %w", err)
	}
	logger.Warn("using ephemeral trace KEK; configure GATEWAY_TRACE_KEK for durable audit decryption")
	return kek, nil
}

func decodeBase64Key(raw string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(raw)
}
