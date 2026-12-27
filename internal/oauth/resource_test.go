package oauth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestProtectedResourceMetadata(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	mux := newTestMux(t, env)
	canonical, err := ProtectedResourceMetadataURL(testAudience)
	if err != nil {
		t.Fatalf("ProtectedResourceMetadataURL() error = %v", err)
	}
	parsed, err := url.Parse(canonical)
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}
	for path, status := range map[string]int{
		parsed.Path:                    http.StatusOK,
		protectedResourcePath:          http.StatusOK,
		protectedResourcePath + "/foo": http.StatusNotFound,
	} {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != status {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, status)
		}
		if status != http.StatusOK {
			continue
		}
		var got ProtectedResourceMetadata
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode metadata: %v", err)
		}
		if got.Resource != testAudience || len(got.AuthorizationServers) != 1 || got.AuthorizationServers[0] != env.svc.Metadata().Issuer {
			t.Errorf("GET %s metadata = %+v", path, got)
		}
	}
}

func TestProtectedResourceMetadataURL(t *testing.T) {
	t.Parallel()

	for resource, want := range map[string]string{
		"https://gw.example/mcp":  "https://gw.example/.well-known/oauth-protected-resource/mcp",
		"https://gw.example":      "https://gw.example/.well-known/oauth-protected-resource",
		"https://gw.example/":     "https://gw.example/.well-known/oauth-protected-resource",
		"http://localhost:80/a/b": "http://localhost:80/.well-known/oauth-protected-resource/a/b",
		"/mcp":                    "",
		"gateway":                 "",
	} {
		got, err := ProtectedResourceMetadataURL(resource)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("ProtectedResourceMetadataURL(%q) = %q, %v, want %q", resource, got, err, want)
		}
	}
}

func TestRedirectURIAllowed(t *testing.T) {
	t.Parallel()

	registered := []string{"http://localhost:3118/callback", "http://[::1]/cb", "https://app.example/callback"}
	for uri, want := range map[string]bool{
		"http://localhost:3118/callback":      true,
		"http://localhost:51999/callback":     true,
		"http://localhost/callback":           true,
		"http://[::1]:4000/cb":                true,
		"https://app.example/callback":        true,
		"https://app.example:8443/callback":   false,
		"http://127.0.0.1:3118/callback":      false,
		"http://localhost:3118/other":         false,
		"http://localhost:3118/callback?x=1":  false,
		"https://localhost:3118/callback":     false,
		"http://user@localhost:3118/callback": false,
		"http://localhost:3118/callback#x":    false,
		"http://localhost.evil.test/callback": false,
		"http://localhost:3118@evil/callback": false,
		"http://localhost:3118/callback%2f..": false,
		"http://localhost:notaport/callback":  false,
	} {
		if got := redirectURIAllowed(registered, uri); got != want {
			t.Errorf("redirectURIAllowed(%q) = %v, want %v", uri, got, want)
		}
	}
}
