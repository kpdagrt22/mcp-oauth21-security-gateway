package oauth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/problem"
)

const maxOAuthFormBytes int64 = 64 << 10

// Handler serves the OAuth HTTP endpoints and maps errors to RFC 9457 Problems.
type Handler struct {
	svc *Service
}

// NewHandler creates an OAuth HTTP handler.
func NewHandler(svc *Service) (*Handler, error) {
	if svc == nil {
		return nil, errors.New("oauth: service is required")
	}
	return &Handler{svc: svc}, nil
}

// Register installs all OAuth routes on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", h.HandleMetadata)
	mux.HandleFunc("GET /oauth/authorize", h.HandleAuthorize)
	mux.HandleFunc("POST /oauth/authorize", h.HandleAuthorize)
	mux.HandleFunc("POST /oauth/token", h.HandleToken)
	mux.HandleFunc("POST /oauth/revoke", h.HandleRevoke)
}

// HandleMetadata serves authorization server metadata.
func (h *Handler) HandleMetadata(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(h.svc.Metadata()); err != nil {
		return
	}
}

// HandleAuthorize processes GET query and POST form authorization requests.
func (h *Handler) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	form, err := parseOAuthForm(w, r)
	if err != nil {
		problem.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "malformed authorization request")
		return
	}
	result, err := h.svc.Authorize(r.Context(), AuthorizeRequest{
		ResponseType:        form.Get("response_type"),
		ClientID:            form.Get("client_id"),
		RedirectURI:         form.Get("redirect_uri"),
		Scope:               form.Get("scope"),
		State:               form.Get("state"),
		CodeChallenge:       form.Get("code_challenge"),
		CodeChallengeMethod: form.Get("code_challenge_method"),
		Resource:            form.Get("resource"),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", result.RedirectURL)
	w.WriteHeader(http.StatusFound)
}

// HandleToken processes authorization_code and refresh_token grants.
func (h *Handler) HandleToken(w http.ResponseWriter, r *http.Request) {
	form, err := parseOAuthForm(w, r)
	if err != nil {
		problem.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "malformed token request")
		return
	}
	response, err := h.svc.Token(r.Context(), TokenRequest{
		GrantType:    form.Get("grant_type"),
		Code:         form.Get("code"),
		RedirectURI:  form.Get("redirect_uri"),
		ClientID:     form.Get("client_id"),
		CodeVerifier: form.Get("code_verifier"),
		Resource:     form.Get("resource"),
		RefreshToken: form.Get("refresh_token"),
		Scope:        form.Get("scope"),
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	// Encode the OAuth token response fields explicitly; access_token is a
	// protocol response value, not a leaked credential.
	payload := map[string]any{
		"access_token":  response.AccessToken,
		"token_type":    response.TokenType,
		"expires_in":    response.ExpiresIn,
		"refresh_token": response.RefreshToken,
		"scope":         response.Scope,
	}
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		return
	}
}

// HandleRevoke processes token revocation requests.
func (h *Handler) HandleRevoke(w http.ResponseWriter, r *http.Request) {
	form, err := parseOAuthForm(w, r)
	if err != nil {
		problem.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "malformed revocation request")
		return
	}
	if err := h.svc.Revoke(r.Context(), form.Get("token"), form.Get("client_id")); err != nil {
		h.writeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) writeError(w http.ResponseWriter, err error) {
	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) {
		problem.WriteOAuth(w, http.StatusBadRequest, oauthErr.Code, oauthErr.Description)
		return
	}
	problem.WriteStatus(w, http.StatusInternalServerError, "server_error", "Internal Server Error", "The authorization server encountered an unexpected error.")
}

func parseOAuthForm(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	if r.Method == http.MethodGet {
		return r.URL.Query(), nil
	}
	if r.Method != http.MethodPost {
		return nil, errors.New("unsupported method")
	}
	mediaType := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if mediaType != "" && mediaType != "application/x-www-form-urlencoded" {
		return nil, errors.New("unsupported content type")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxOAuthFormBytes)
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	return r.PostForm, nil
}
