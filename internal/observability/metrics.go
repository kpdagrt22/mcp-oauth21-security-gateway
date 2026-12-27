package observability

import (
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"net/http"
	"time"
)

var (
	httpMethods   = map[string]struct{}{"GET": {}, "POST": {}, "OTHER": {}}
	httpRoutes    = map[string]struct{}{"well-known": {}, "oauth_authorize": {}, "oauth_callback": {}, "oauth_token": {}, "oauth_revoke": {}, "mcp": {}, "healthz": {}, "readyz": {}, "unmatched": {}}
	oauthEvents   = map[string]struct{}{"authorize": {}, "token_issued": {}, "refresh_rotated": {}, "refresh_reuse_detected": {}, "revoked": {}, "rejected": {}, "other": {}}
	oauthReasons  = map[string]struct{}{"access_denied": {}, "invalid_request": {}, "invalid_client": {}, "invalid_grant": {}, "invalid_scope": {}, "invalid_target": {}, "unauthorized_client": {}, "unsupported_grant_type": {}, "unsupported_response_type": {}, "server_error": {}, "other": {}}
	mcpDecisions  = map[string]struct{}{"allow": {}, "deny": {}, "method_denied": {}, "rate_limited": {}, "would_deny": {}, "invalid_request": {}, "upstream_error": {}, "other": {}}
	auditOps      = map[string]struct{}{"encrypt": {}, "persist": {}, "other": {}}
	toolChanges   = map[string]struct{}{"changed": {}, "new": {}, "missing": {}, "other": {}}
	auditOutcomes = map[string]struct{}{"success": {}, "error": {}, "other": {}}
)

// Metrics owns the gateway's isolated Prometheus registry and bounded metrics.
type Metrics struct {
	registry        *prometheus.Registry
	httpRequests    *prometheus.CounterVec
	httpDuration    *prometheus.HistogramVec
	oauthEvents     *prometheus.CounterVec
	oauthRejections *prometheus.CounterVec
	mcpDecisions    *prometheus.CounterVec
	auditOperations *prometheus.CounterVec
	unapprovedTools *prometheus.GaugeVec
	trialMode       *prometheus.GaugeVec
}

// NewMetrics constructs a dedicated Prometheus registry with gateway metrics.
func NewMetrics() *Metrics {
	registry := prometheus.NewRegistry()
	m := &Metrics{
		registry: registry,
		httpRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_http_requests_total",
			Help: "Total HTTP requests processed by the public gateway listener.",
		}, []string{"method", "route", "status_class"}),
		httpDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "gateway_http_request_duration_seconds",
			Help:    "HTTP request duration in seconds on the public gateway listener.",
			Buckets: prometheus.DefBuckets,
		}, []string{"method", "route"}),
		oauthEvents: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_oauth_events_total",
			Help: "OAuth 2.1 events by bounded event name.",
		}, []string{"event"}),
		oauthRejections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_oauth_rejections_total",
			Help: "Rejected OAuth requests by bounded OAuth error code.",
		}, []string{"reason"}),
		mcpDecisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_mcp_decisions_total",
			Help: "MCP proxy decisions and outcomes by bounded decision name.",
		}, []string{"decision", "server"}),
		auditOperations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "gateway_audit_operations_total",
			Help: "Audit persistence and encryption outcomes.",
		}, []string{"operation", "outcome"}),
		unapprovedTools: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gateway_tools_not_approved",
			Help: "Tools in the policy that differ from their approved definition, at the last check.",
		}, []string{"change", "server"}),
		trialMode: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "gateway_trial_mode",
			Help: "Whether calls go through that the policy forbids: 1 for yes, 0 for no.",
		}, []string{"server"}),
	}
	registry.MustRegister(
		m.httpRequests,
		m.httpDuration,
		m.oauthEvents,
		m.oauthRejections,
		m.mcpDecisions,
		m.auditOperations,
		m.unapprovedTools,
		m.trialMode,
	)
	m.startCountersAtZero()
	return m
}

// startCountersAtZero shows each counter of events before its first event.
// Prometheus cannot see an increase without a value from before, so an alert for
// something that happens once, such as a stolen token, would miss it. The label
// "other" stays hidden, because nothing should ever use it.
func (m *Metrics) startCountersAtZero() {
	for counter, labels := range map[*prometheus.CounterVec]map[string]struct{}{
		m.oauthEvents:     oauthEvents,
		m.oauthRejections: oauthReasons,
	} {
		for label := range labels {
			if label != "other" {
				counter.WithLabelValues(label)
			}
		}
	}
	for operation := range auditOps {
		for outcome := range auditOutcomes {
			if operation != "other" && outcome != "other" {
				m.auditOperations.WithLabelValues(operation, outcome)
			}
		}
	}
}

// Registry exposes the underlying registry for tests and advanced scrapers.
func (m *Metrics) Registry() *prometheus.Registry {
	if m == nil {
		return nil
	}
	return m.registry
}

// Handler returns the Prometheus scrape handler for this registry.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// ObserveHTTP observes one HTTP request with bounded label normalization.
func (m *Metrics) ObserveHTTP(method, route string, status int, duration time.Duration) {
	if m == nil {
		return
	}
	method = normalizeLabel(method, httpMethods, "OTHER")
	route = normalizeLabel(route, httpRoutes, "unmatched")
	statusClass := statusClassFor(status)
	m.httpRequests.WithLabelValues(method, route, statusClass).Inc()
	m.httpDuration.WithLabelValues(method, route).Observe(duration.Seconds())
}

// OAuthEvent increments the OAuth event counter with bounded normalization.
func (m *Metrics) OAuthEvent(event string) {
	if m == nil {
		return
	}
	m.oauthEvents.WithLabelValues(normalizeLabel(event, oauthEvents, "other")).Inc()
}

// OAuthRejected increments the OAuth rejection counter with bounded normalization.
func (m *Metrics) OAuthRejected(reason string) {
	if m == nil {
		return
	}
	m.oauthRejections.WithLabelValues(normalizeLabel(reason, oauthReasons, "other")).Inc()
}

// startServer shows the counters of an MCP server before its first event. Each server
// has its own name. If the gateway has only one, the name is empty, and Prometheus leaves
// out an empty label.
func (m *Metrics) startServer(server string) {
	if m == nil {
		return
	}
	for decision := range mcpDecisions {
		if decision != "other" {
			m.mcpDecisions.WithLabelValues(decision, server)
		}
	}
}

// MCPDecision increments the MCP decision counter with bounded normalization.
func (m *Metrics) MCPDecision(server, decision string) {
	if m == nil {
		return
	}
	m.mcpDecisions.WithLabelValues(normalizeLabel(decision, mcpDecisions, "other"), server).Inc()
}

// AuditOperation increments the audit operation counter with bounded normalization.
func (m *Metrics) AuditOperation(operation, outcome string) {
	if m == nil {
		return
	}
	m.auditOperations.WithLabelValues(
		normalizeLabel(operation, auditOps, "other"),
		normalizeLabel(outcome, auditOutcomes, "other"),
	).Inc()
}

// ToolsNotApproved sets how many tools have a kind of change since their approval.
func (m *Metrics) ToolsNotApproved(server, change string, count int) {
	if m == nil {
		return
	}
	m.unapprovedTools.WithLabelValues(normalizeLabel(change, toolChanges, "other"), server).Set(float64(count))
}

// TrialMode sets whether calls go through that the policy forbids.
func (m *Metrics) TrialMode(server string, on bool) {
	if m == nil {
		return
	}
	value := 0.0
	if on {
		value = 1
	}
	m.trialMode.WithLabelValues(server).Set(value)
}

func statusClassFor(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500 && status < 600:
		return "5xx"
	default:
		return "other"
	}
}

func normalizeLabel(value string, allowed map[string]struct{}, fallback string) string {
	value = strings.TrimSpace(value)
	if _, ok := allowed[value]; ok {
		return value
	}
	return fallback
}

func normalizeHTTPMethod(method string) string {
	switch method {
	case http.MethodGet:
		return "GET"
	case http.MethodPost:
		return "POST"
	default:
		return "OTHER"
	}
}

func routeLabel(path string) string {
	if strings.HasPrefix(path, "/.well-known/oauth-protected-resource") {
		return "well-known"
	}
	if strings.HasPrefix(path, "/mcp/") { // one of several servers
		return "mcp"
	}
	switch path {
	case "/.well-known/oauth-authorization-server":
		return "well-known"
	case "/oauth/authorize":
		return "oauth_authorize"
	case "/oauth/token":
		return "oauth_token"
	case "/oauth/callback":
		return "oauth_callback"
	case "/oauth/revoke":
		return "oauth_revoke"
	case "/mcp":
		return "mcp"
	case "/healthz":
		return "healthz"
	case "/readyz":
		return "readyz"
	default:
		return "unmatched"
	}
}
