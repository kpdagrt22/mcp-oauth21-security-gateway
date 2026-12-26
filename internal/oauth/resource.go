package oauth

import (
	"fmt"
	"net/url"
	"strings"
)

const protectedResourcePath = "/.well-known/oauth-protected-resource"

// ProtectedResourceMetadata tells MCP clients which authorization server
// protects the gateway (RFC 9728).
type ProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
}

// ProtectedResourceMetadataURL returns where the metadata for a resource is
// published: the well-known path goes between the host and the resource path.
func ProtectedResourceMetadataURL(resource string) (string, error) {
	parsed, err := url.Parse(resource)
	if err != nil || !parsed.IsAbs() || parsed.Host == "" {
		return "", fmt.Errorf("oauth: resource %q must be an absolute URL", resource)
	}
	metadata := url.URL{
		Scheme:   parsed.Scheme,
		Host:     parsed.Host,
		Path:     protectedResourcePath + strings.TrimSuffix(parsed.Path, "/"),
		RawQuery: parsed.RawQuery,
	}
	return metadata.String(), nil
}

// redirectURIAllowed reports whether a client registered the redirect URI. It
// must match exactly, except that a loopback URI may use any port, because
// native apps listen on whichever port is free (RFC 8252, section 7.3).
func redirectURIAllowed(registered []string, requested string) bool {
	requestedKey, requestedLoopback := loopbackKey(requested)
	for _, candidate := range registered {
		if candidate == requested {
			return true
		}
		if key, ok := loopbackKey(candidate); ok && requestedLoopback && key == requestedKey {
			return true
		}
	}
	return false
}

func isLoopbackURI(raw string) bool {
	_, ok := loopbackKey(raw)
	return ok
}

// loopbackKey returns the URI without its port if it is a loopback http URI.
func loopbackKey(raw string) (string, bool) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "http" || parsed.User != nil || parsed.Fragment != "" {
		return "", false
	}
	host := parsed.Hostname()
	switch host {
	case "localhost", "127.0.0.1", "::1":
	default:
		return "", false
	}
	return host + " " + parsed.EscapedPath() + "?" + parsed.RawQuery, true
}
