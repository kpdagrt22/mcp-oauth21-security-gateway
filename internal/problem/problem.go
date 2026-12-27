// Package problem writes RFC 9457 Problem Details responses.
package problem

import (
	"encoding/json"
	"net/http"
)

// Problem is an RFC 9457 Problem Details payload. Error is an optional OAuth
// error-code extension, and ErrorDescription is the detail under the name that OAuth
// clients look for. Additional extension members are allowed by the schema.
type Problem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
	Error  string `json:"error,omitempty"`

	ErrorDescription string `json:"error_description,omitempty"`
}

// New builds a Problem with a gateway URN type derived from code.
func New(status int, code, title, detail string) Problem {
	problemType := "about:blank"
	if code != "" {
		problemType = "urn:mcp-oauth21-security-gateway:problem:" + code
	}
	return Problem{
		Type:   problemType,
		Title:  title,
		Status: status,
		Detail: detail,
		Error:  code,
	}
}

// Write writes an RFC 9457 response with no-store and nosniff headers.
func Write(w http.ResponseWriter, p Problem) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(p.Status)
	if err := json.NewEncoder(w).Encode(p); err != nil {
		return
	}
}

// WriteStatus writes a Problem derived from status, code, title, and detail.
func WriteStatus(w http.ResponseWriter, status int, code, title, detail string) {
	Write(w, New(status, code, title, detail))
}

// WriteOAuth writes an OAuth error Problem; New already sets the error extension.
func WriteOAuth(w http.ResponseWriter, status int, code, detail string) {
	p := New(status, code, "OAuth error", detail)
	p.ErrorDescription = detail
	Write(w, p)
}
