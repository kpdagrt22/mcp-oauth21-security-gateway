package oauth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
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
	mux.HandleFunc("GET "+protectedResourcePath, h.HandleProtectedResourceMetadata)
	mux.HandleFunc("GET "+protectedResourcePath+"/", h.HandleProtectedResourceMetadata)
	mux.HandleFunc("GET /oauth/authorize", h.HandleConsent)
	mux.HandleFunc("POST /oauth/authorize", h.HandleAuthorize)
	if h.svc.company != nil {
		mux.HandleFunc("GET "+CallbackPath, h.HandleCallback)
	}
	mux.HandleFunc("POST /oauth/token", h.HandleToken)
	mux.HandleFunc("POST /oauth/revoke", h.HandleRevoke)
}

// HandleMetadata serves authorization server metadata.
func (h *Handler) HandleMetadata(w http.ResponseWriter, _ *http.Request) {
	writeMetadata(w, h.svc.Metadata())
}

// HandleProtectedResourceMetadata serves RFC 9728 metadata for the MCP
// endpoint at the path derived from its URL, and also at the root if there is only one.
func (h *Handler) HandleProtectedResourceMetadata(w http.ResponseWriter, r *http.Request) {
	metadata, ok := h.svc.ProtectedResourceMetadata(r.URL.Path)
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeMetadata(w, metadata)
}

func writeMetadata(w http.ResponseWriter, metadata any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if err := json.NewEncoder(w).Encode(metadata); err != nil {
		return
	}
}

// HandleConsent shows the sign-in and approval page for a valid request.
func (h *Handler) HandleConsent(w http.ResponseWriter, r *http.Request) {
	req := authorizeRequest(r.URL.Query())
	prompt, err := h.svc.PrepareConsent(r.Context(), req)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	if h.svc.company != nil {
		h.beginCompanySignIn(w, r, req)
		return
	}
	writeConsentPage(w, http.StatusOK, prompt, req, "")
}

// HandleAuthorize processes the approver's decision.
func (h *Handler) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	form, err := parseOAuthForm(w, r)
	if err != nil {
		problem.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "malformed authorization request")
		return
	}
	if h.svc.company != nil {
		h.handleCompanyDecision(w, r, form)
		return
	}
	req := authorizeRequest(form)

	var redirectURL string
	switch form.Get("decision") {
	case "approve":
		req.Username = form.Get("username")
		req.Password = form.Get("password")
		var result AuthorizeResult
		result, err = h.svc.Authorize(r.Context(), req)
		redirectURL = result.RedirectURL
	case "deny":
		redirectURL, err = h.svc.DenyAuthorization(r.Context(), req)
	default:
		problem.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "decision must be approve or deny")
		return
	}

	switch {
	case errors.Is(err, errSignInFailed):
		h.retryConsent(w, r, http.StatusForbidden, req, "Wrong username or password, or this account may not approve this agent.")
	case errors.Is(err, errTooManyAttempts):
		w.Header().Set("Retry-After", strconv.Itoa(int(signInRefill.Seconds())))
		h.retryConsent(w, r, http.StatusTooManyRequests, req, "Too many attempts. Wait a moment, then try again.")
	case err != nil:
		h.writeError(w, r, err)
	default:
		// 303 makes the browser drop the form, so the password never reaches
		// the client.
		redirectBrowser(w, http.StatusSeeOther, redirectURL)
	}
}

func (h *Handler) retryConsent(w http.ResponseWriter, r *http.Request, status int, req AuthorizeRequest, message string) {
	prompt, err := h.svc.PrepareConsent(r.Context(), req)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeConsentPage(w, status, prompt, req, message)
}

func authorizeRequest(form url.Values) AuthorizeRequest {
	return AuthorizeRequest{
		ResponseType:        form.Get("response_type"),
		ClientID:            form.Get("client_id"),
		RedirectURI:         form.Get("redirect_uri"),
		Scope:               form.Get("scope"),
		State:               form.Get("state"),
		CodeChallenge:       form.Get("code_challenge"),
		CodeChallengeMethod: form.Get("code_challenge_method"),
		Resource:            form.Get("resource"),
		DPoPJKT:             form.Get("dpop_jkt"),
	}
}

func singleDPoPProof(r *http.Request) (string, error) {
	values := r.Header.Values(DPoPHeader)
	if len(values) == 0 {
		return "", nil
	}
	if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
		return "", oauthError("invalid_dpop_proof", "exactly one DPoP header is allowed")
	}
	return strings.TrimSpace(values[0]), nil
}

// HandleToken processes all grants.
func (h *Handler) HandleToken(w http.ResponseWriter, r *http.Request) {
	form, err := parseOAuthForm(w, r)
	if err != nil {
		problem.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "malformed token request")
		return
	}
	client, err := clientCredentials(r, form)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	dpopProof, err := singleDPoPProof(r)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	response, err := h.svc.Token(r.Context(), TokenRequest{
		GrantType:    form.Get("grant_type"),
		Code:         form.Get("code"),
		RedirectURI:  form.Get("redirect_uri"),
		Client:       client,
		Assertion:    form.Get("assertion"),
		CodeVerifier: form.Get("code_verifier"),
		Resource:     form.Get("resource"),
		RefreshToken: form.Get("refresh_token"),
		Scope:        form.Get("scope"),
		DPoPProof:    dpopProof,
	})
	if err != nil {
		h.writeClientError(w, r, err)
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
		"access_token": response.AccessToken,
		"token_type":   response.TokenType,
		"expires_in":   response.ExpiresIn,
		"scope":        response.Scope,
	}
	if response.RefreshToken != "" {
		payload["refresh_token"] = response.RefreshToken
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
	client, err := clientCredentials(r, form)
	if err == nil {
		err = h.svc.Revoke(r.Context(), form.Get("token"), client)
	}
	if err != nil {
		h.writeClientError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// writeClientError is for the endpoints where a client has to prove who it is.
func (h *Handler) writeClientError(w http.ResponseWriter, r *http.Request, err error) {
	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) && oauthErr.Code == "invalid_client" {
		w.Header().Set("WWW-Authenticate", `Basic realm="mcp-gateway"`)
		problem.WriteOAuth(w, http.StatusUnauthorized, oauthErr.Code, oauthErr.Description)
		return
	}
	h.writeError(w, r, err)
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var nonceErr *DPoPNonceError
	if errors.As(err, &nonceErr) {
		w.Header().Set("DPoP-Nonce", nonceErr.Nonce)
		w.Header().Set("Cache-Control", "no-store")
		problem.WriteOAuth(w, http.StatusBadRequest, "use_dpop_nonce", "a DPoP nonce is required; retry with the DPoP-Nonce header value")
		return
	}
	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) {
		if oauthErr.Code == codeUnavailable {
			w.Header().Set("Retry-After", strconv.Itoa(int(clientDocumentRetry.Seconds())))
			problem.WriteOAuth(w, http.StatusServiceUnavailable, oauthErr.Code, oauthErr.Description)
			return
		}
		problem.WriteOAuth(w, http.StatusBadRequest, oauthErr.Code, oauthErr.Description)
		return
	}
	operation, cause := safeErrorFields(err)
	h.svc.logger.ErrorContext(r.Context(), "oauth request failed", "operation", operation, "cause", cause)
	problem.WriteStatus(w, http.StatusInternalServerError, "server_error", "Internal Server Error", "The authorization server encountered an unexpected error.")
}

func parseOAuthForm(w http.ResponseWriter, r *http.Request) (url.Values, error) {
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
