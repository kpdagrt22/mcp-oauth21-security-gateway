package oauth

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"html/template"
	"net/http"
	"strings"
)

//go:embed consent.html
var consentHTML string

//go:embed consent.css
var consentCSSFile string

// Browsers normalize line endings before hashing the stylesheet, and a Windows
// checkout may embed CRLF.
var consentCSS = strings.ReplaceAll(consentCSSFile, "\r\n", "\n")

var consentTemplate = template.Must(template.New("consent").Parse(consentHTML))

// consentCSP allows the page's own stylesheet and nothing else. It leaves out
// form-action on purpose: Chrome applies it to the redirect that follows the
// form, which would block the return to the client.
var consentCSP = func() string {
	sum := sha256.Sum256([]byte(consentCSS))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; base-uri 'none'; frame-ancestors 'none'"
}()

type consentPage struct {
	Style         template.CSS
	Prompt        ConsentPrompt
	Request       AuthorizeRequest
	Username      string
	Error         string
	InvalidSignIn bool
}

func writeConsentPage(w http.ResponseWriter, status int, prompt ConsentPrompt, req AuthorizeRequest, message string) {
	var body bytes.Buffer
	err := consentTemplate.Execute(&body, consentPage{
		Style:         template.CSS(consentCSS), //nolint:gosec // Embedded at build time, never user input.
		Prompt:        prompt,
		Request:       req,
		Username:      req.Username,
		Error:         message,
		InvalidSignIn: status == http.StatusForbidden,
	})
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	writePage(w, status, body.Bytes())
}

func writePage(w http.ResponseWriter, status int, body []byte) {
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Security-Policy", consentCSP)
	header.Set("X-Frame-Options", "DENY")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
