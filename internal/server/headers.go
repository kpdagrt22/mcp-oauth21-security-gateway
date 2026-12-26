package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
)

const (
	headerSessionID       = "Mcp-Session-Id"
	headerProtocolVersion = "Mcp-Protocol-Version"
	headerMethod          = "Mcp-Method"
	headerName            = "Mcp-Name"
	headerParamPrefix     = "Mcp-Param-"

	rpcHeaderMismatch = -32020
)

// forwardedHeaders returns the MCP headers to send upstream. Mcp-Method and
// Mcp-Name repeat values from the body. They must match it, or an upstream that
// trusts the header would run something else than the policy allowed.
func forwardedHeaders(r *http.Request, request *guardrails.RPCRequest, toolName string) (http.Header, error) {
	forwarded := http.Header{}
	for name, values := range r.Header {
		isParam := strings.HasPrefix(name, headerParamPrefix)
		switch name {
		case headerSessionID, headerProtocolVersion, headerMethod, headerName:
		default:
			if !isParam {
				continue
			}
		}
		if len(values) != 1 {
			return nil, fmt.Errorf("%s must be sent once", name)
		}
		forwarded[name] = values
	}
	if method := forwarded.Get(headerMethod); method != "" && method != request.Method {
		return nil, fmt.Errorf("%s does not match the request body", headerMethod)
	}
	if name := forwarded.Get(headerName); name != "" && decodeHeaderValue(name) != toolName {
		return nil, fmt.Errorf("%s does not match the request body", headerName)
	}
	return forwarded, nil
}

// decodeHeaderValue undoes the =?base64?...?= form that MCP uses for values
// that are not plain ASCII.
func decodeHeaderValue(value string) string {
	encoded, ok := strings.CutPrefix(value, "=?base64?")
	if !ok {
		return value
	}
	encoded, ok = strings.CutSuffix(encoded, "?=")
	if !ok {
		return value
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return value
	}
	return string(decoded)
}

func writeRPCError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": code, "message": message},
	})
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	writeRPCBody(w, status, body)
}

func writeRPCBody(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(body) //nolint:gosec // G705 false positive: JSON with nosniff, not a page.
}
