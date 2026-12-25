package oauth

import (
	"bytes"
	_ "embed"
	"errors"
	"html/template"
	"net/http"
	"net/url"
)

//go:embed company.html
var companyHTML string

var companyTemplate = template.Must(template.New("company").Parse(companyHTML))

type companyPage struct {
	Style    template.CSS
	Prompt   ConsentPrompt
	Request  AuthorizeRequest
	Approver string
	Ticket   string
	Error    string
}

const (
	messageSignInExpired   = "This sign-in is too old, or it was started in another browser. Connect again from your client."
	messageApprovalExpired = "This approval is too old. Connect again from your client."
	messageCompanyDown     = "The company login did not answer. Wait a moment, then connect again from your client."
	messageCompanyRejected = "The company login was not accepted. Connect again from your client. If this happens again, ask the operator of this gateway to look at its log."
	messageMayNotApprove   = "You are signed in, but your account may not approve this agent. If you have another account, sign out of the company login first."
)

// beginCompanySignIn sends a person with a valid request to the company login.
func (h *Handler) beginCompanySignIn(w http.ResponseWriter, r *http.Request, req AuthorizeRequest) {
	target, cookie, err := h.svc.company.begin(r.Context(), req)
	if errors.Is(err, errCompanyUnavailable) {
		h.svc.logger.WarnContext(r.Context(), "company sign-in is not available", "error", err)
		writeCompanyPage(w, http.StatusBadGateway, companyPage{Error: messageCompanyDown})
		return
	}
	if err != nil {
		h.writeError(w, err)
		return
	}
	http.SetCookie(w, cookie)
	redirectBrowser(w, http.StatusFound, target)
}

// HandleCallback receives a person who comes back from the company login and
// shows them what they are asked to approve. It never issues a code.
func (h *Handler) HandleCallback(w http.ResponseWriter, r *http.Request) {
	company, query := h.svc.company, r.URL.Query()
	state := query.Get("state")
	pending, err := company.resume(r, state)
	if err != nil {
		writeCompanyPage(w, http.StatusBadRequest, companyPage{Error: messageSignInExpired})
		return
	}
	used := company.cookie(state)
	used.MaxAge = -1
	http.SetCookie(w, used)

	reject := func(cause error) {
		h.svc.logger.WarnContext(r.Context(), "company sign-in failed", "error", cause)
		h.svc.companySignInFailed(r.Context(), pending.Request, cause)
		if errors.Is(cause, errCompanyUnavailable) {
			writeCompanyPage(w, http.StatusBadGateway, companyPage{Error: messageCompanyDown})
			return
		}
		writeCompanyPage(w, http.StatusForbidden, companyPage{Error: messageCompanyRejected})
	}
	// RFC 9207: the answer has to come from the provider that was asked.
	if issuer := query.Get("iss"); issuer != "" && issuer != company.cfg.Issuer {
		reject(errors.Join(errCompanyRejected, errors.New("answer names another issuer")))
		return
	}
	if query.Get("error") != "" || query.Get("code") == "" {
		reject(errors.Join(errCompanyRejected, errors.New("the provider returned an error instead of a code")))
		return
	}
	who, err := company.finish(r.Context(), pending, query.Get("code"))
	if err != nil {
		reject(err)
		return
	}

	prompt, who, err := h.svc.prepareCompanyApproval(r.Context(), pending.Request, who)
	if err != nil {
		h.companyDecisionFailed(w, err)
		return
	}
	ticket, err := company.newTicket(pending.Request, who)
	if err != nil {
		h.writeError(w, err)
		return
	}
	writeCompanyPage(w, http.StatusOK, companyPage{Prompt: prompt, Request: pending.Request, Approver: who.Name, Ticket: ticket})
}

// handleCompanyDecision acts on the button that a signed-in person pressed. The
// request comes from the ticket, so it is the one that the person saw.
func (h *Handler) handleCompanyDecision(w http.ResponseWriter, r *http.Request, form url.Values) {
	ticket, err := h.svc.company.openTicket(form.Get("ticket"))
	if err != nil {
		writeCompanyPage(w, http.StatusBadRequest, companyPage{Error: messageApprovalExpired})
		return
	}
	var redirectURL string
	switch form.Get("decision") {
	case "approve":
		var result AuthorizeResult
		result, err = h.svc.AuthorizeAs(r.Context(), ticket.Request, ticket.Approver)
		redirectURL = result.RedirectURL
	case "deny":
		redirectURL, err = h.svc.DenyAuthorization(r.Context(), ticket.Request)
	default:
		err = oauthError("invalid_request", "decision must be approve or deny")
	}
	if err != nil {
		h.companyDecisionFailed(w, err)
		return
	}
	redirectBrowser(w, http.StatusSeeOther, redirectURL)
}

func (h *Handler) companyDecisionFailed(w http.ResponseWriter, err error) {
	if errors.Is(err, errSignInFailed) {
		writeCompanyPage(w, http.StatusForbidden, companyPage{Error: messageMayNotApprove})
		return
	}
	h.writeError(w, err)
}

func redirectBrowser(w http.ResponseWriter, status int, target string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Location", target)
	w.WriteHeader(status)
}

func writeCompanyPage(w http.ResponseWriter, status int, page companyPage) {
	page.Style = template.CSS(consentCSS) //nolint:gosec // Embedded at build time, never user input.
	var body bytes.Buffer
	if err := companyTemplate.Execute(&body, page); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	writePage(w, status, body.Bytes())
}
