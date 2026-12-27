package server

import (
	"net/http"
	"net/url"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/problem"
)

// requireOwnOrigin rejects requests that a browser sent from another site. MCP
// requires this check against DNS rebinding. Clients outside a browser send no
// Origin header.
func (s *proxy) requireOwnOrigin(next http.Handler) http.Handler {
	own := ""
	if parsed, err := url.Parse(s.Address); err == nil && parsed.Host != "" {
		own = parsed.Scheme + "://" + parsed.Host
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, origin := range r.Header.Values("Origin") {
			if origin != own {
				s.deps.Telemetry.MCPDecision("deny")
				problem.WriteStatus(w, http.StatusForbidden, "origin_denied", "Forbidden", "Requests from this origin are not allowed.")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
