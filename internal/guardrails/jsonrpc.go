// Package guardrails provides bounded JSON-RPC validation, token-bucket rate
// limiting, and trace redaction for the MCP proxy.
package guardrails

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
)

var (
	// ErrBodyTooLarge indicates the request body exceeded the configured limit.
	ErrBodyTooLarge = errors.New("guardrails: request body too large")
	// ErrInvalidJSONRPC indicates a malformed JSON-RPC request or response.
	ErrInvalidJSONRPC = errors.New("guardrails: invalid JSON-RPC message")
)

const methodToolsCall = "tools/call"

// JSONRPCDecoder enforces a maximum request size and strict JSON-RPC 2.0 shape.
type JSONRPCDecoder struct {
	maxBytes int64
}

// NewJSONRPCDecoder constructs a decoder with a positive body-size limit.
func NewJSONRPCDecoder(maxBytes int64) (*JSONRPCDecoder, error) {
	if maxBytes <= 0 {
		return nil, errors.New("guardrails: max request bytes must be positive")
	}
	return &JSONRPCDecoder{maxBytes: maxBytes}, nil
}

// MaxBytes returns the configured body-size limit.
func (d *JSONRPCDecoder) MaxBytes() int64 {
	return d.maxBytes
}

// RPCRequest is a validated JSON-RPC 2.0 request or notification.
type RPCRequest struct {
	Raw     []byte
	JSONRPC string
	Method  string
	ID      json.RawMessage
	Params  map[string]any
}

// IsNotification reports whether the request omitted an id.
func (r *RPCRequest) IsNotification() bool {
	return len(r.ID) == 0
}

// ToolCall extracts the tool name and arguments for a tools/call request.
func (r *RPCRequest) ToolCall() (string, map[string]any, error) {
	if r.Method != methodToolsCall {
		return "", nil, fmt.Errorf("%w: request is not tools/call", ErrInvalidJSONRPC)
	}
	if r.Params == nil {
		return "", nil, fmt.Errorf("%w: tools/call params are required", ErrInvalidJSONRPC)
	}
	if err := requireSpelling(r.Params, "name", "arguments"); err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrInvalidJSONRPC, err)
	}
	nameValue, ok := r.Params["name"]
	if !ok {
		return "", nil, fmt.Errorf("%w: tools/call params.name is required", ErrInvalidJSONRPC)
	}
	name, ok := nameValue.(string)
	if !ok || strings.TrimSpace(name) == "" {
		return "", nil, fmt.Errorf("%w: tools/call params.name must be a non-empty string", ErrInvalidJSONRPC)
	}
	arguments := map[string]any{}
	if rawArguments, exists := r.Params["arguments"]; exists {
		typed, ok := rawArguments.(map[string]any)
		if !ok {
			return "", nil, fmt.Errorf("%w: tools/call params.arguments must be an object", ErrInvalidJSONRPC)
		}
		arguments = typed
	}
	return name, arguments, nil
}

// DecodeRequest reads a bounded body from r and validates it as JSON-RPC 2.0.
func (d *JSONRPCDecoder) DecodeRequest(w http.ResponseWriter, r *http.Request) (*RPCRequest, error) {
	if w == nil || r == nil || r.Body == nil {
		return nil, fmt.Errorf("%w: missing request body", ErrInvalidJSONRPC)
	}
	limited := http.MaxBytesReader(w, r.Body, d.maxBytes)
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, ErrBodyTooLarge
		}
		return nil, fmt.Errorf("%w: read body", ErrInvalidJSONRPC)
	}
	request, err := ParseRPCRequest(body)
	if err != nil {
		return nil, err
	}
	request.Raw = body
	return request, nil
}

// ParseRPCRequest strictly validates a JSON-RPC 2.0 request or notification.
func ParseRPCRequest(raw []byte) (*RPCRequest, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("%w: empty body", ErrInvalidJSONRPC)
	}

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var wire struct {
		JSONRPC string          `json:"jsonrpc"`
		Method  string          `json:"method"`
		ID      json.RawMessage `json:"id"`
		Params  json.RawMessage `json:"params"`
	}
	if err := decoder.Decode(&wire); err != nil {
		return nil, fmt.Errorf("%w: malformed request", ErrInvalidJSONRPC)
	}
	if err := requireJSONEOF(decoder); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSONRPC, err)
	}
	if err := requireUnambiguousJSON(raw); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidJSONRPC, err)
	}
	if wire.JSONRPC != "2.0" {
		return nil, fmt.Errorf("%w: jsonrpc must be 2.0", ErrInvalidJSONRPC)
	}
	if strings.TrimSpace(wire.Method) == "" {
		return nil, fmt.Errorf("%w: method must be non-empty", ErrInvalidJSONRPC)
	}

	id, err := validateRPCID(wire.ID)
	if err != nil {
		return nil, err
	}
	params, err := parseParams(wire.Params)
	if err != nil {
		return nil, err
	}

	return &RPCRequest{
		Raw:     append([]byte(nil), raw...),
		JSONRPC: wire.JSONRPC,
		Method:  wire.Method,
		ID:      id,
		Params:  params,
	}, nil
}

// ValidateRPCResponse validates a JSON-RPC 2.0 success or error response against
// the original request ID.
func ValidateRPCResponse(body []byte, requestID json.RawMessage) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return fmt.Errorf("%w: empty response body", ErrInvalidJSONRPC)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var wire struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	if err := decoder.Decode(&wire); err != nil {
		return fmt.Errorf("%w: malformed response", ErrInvalidJSONRPC)
	}
	if err := requireJSONEOF(decoder); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidJSONRPC, err)
	}
	if wire.JSONRPC != "2.0" {
		return fmt.Errorf("%w: response jsonrpc must be 2.0", ErrInvalidJSONRPC)
	}
	if len(wire.ID) == 0 || !jsonIDsEqual(wire.ID, requestID) {
		return fmt.Errorf("%w: response id does not match request", ErrInvalidJSONRPC)
	}

	hasResult := len(wire.Result) > 0
	hasError := len(wire.Error) > 0
	if hasResult == hasError {
		return fmt.Errorf("%w: response must contain exactly one of result or error", ErrInvalidJSONRPC)
	}
	if hasResult {
		return validateJSONObject(wire.Result)
	}
	return validateJSONRPCError(wire.Error)
}

// DecodeJSONValue decodes any valid JSON value for trace redaction.
func DecodeJSONValue(raw []byte) (any, error) {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, fmt.Errorf("guardrails: decode JSON value: %w", err)
	}
	return value, nil
}

func validateRPCID(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("%w: invalid id", ErrInvalidJSONRPC)
	}
	switch value.(type) {
	case string, json.Number:
		return append(json.RawMessage(nil), raw...), nil
	default:
		return nil, fmt.Errorf("%w: id must be a string or number", ErrInvalidJSONRPC)
	}
}

func parseParams(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, fmt.Errorf("%w: params must be an object", ErrInvalidJSONRPC)
	}
	// Numbers keep their digits: float64 would make large IDs compare as equal.
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var params map[string]any
	if err := decoder.Decode(&params); err != nil || params == nil {
		return nil, fmt.Errorf("%w: params must be an object", ErrInvalidJSONRPC)
	}
	return params, nil
}

func requireJSONEOF(decoder *json.Decoder) error {
	var extra any
	err := decoder.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return errors.New("multiple JSON values")
	}
	return err
}

func jsonIDsEqual(left, right json.RawMessage) bool {
	leftValue, ok := decodeID(left)
	if !ok {
		return false
	}
	rightValue, ok := decodeID(right)
	if !ok {
		return false
	}
	switch l := leftValue.(type) {
	case string:
		r, ok := rightValue.(string)
		return ok && l == r
	case json.Number:
		r, ok := rightValue.(json.Number)
		if !ok {
			return false
		}
		lr, lok := new(big.Rat).SetString(l.String())
		rr, rok := new(big.Rat).SetString(r.String())
		return lok && rok && lr.Cmp(rr) == 0
	default:
		return false
	}
}

func decodeID(raw json.RawMessage) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	switch value.(type) {
	case string, json.Number:
		return value, true
	default:
		return nil, false
	}
}

func validateJSONObject(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("%w: result must be an object", ErrInvalidJSONRPC)
	}
	var object map[string]any
	if err := json.Unmarshal(trimmed, &object); err != nil || object == nil {
		return fmt.Errorf("%w: result must be an object", ErrInvalidJSONRPC)
	}
	return nil
}

func validateJSONRPCError(raw json.RawMessage) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var wire struct {
		Code    json.RawMessage `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := decoder.Decode(&wire); err != nil {
		return fmt.Errorf("%w: malformed error object", ErrInvalidJSONRPC)
	}
	if err := requireJSONEOF(decoder); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidJSONRPC, err)
	}
	if len(bytes.TrimSpace(wire.Code)) == 0 {
		return fmt.Errorf("%w: error.code is required", ErrInvalidJSONRPC)
	}
	codeDecoder := json.NewDecoder(bytes.NewReader(wire.Code))
	codeDecoder.UseNumber()
	var codeValue any
	if err := codeDecoder.Decode(&codeValue); err != nil {
		return fmt.Errorf("%w: error.code must be an integer", ErrInvalidJSONRPC)
	}
	codeNumber, ok := codeValue.(json.Number)
	if !ok {
		return fmt.Errorf("%w: error.code must be an integer", ErrInvalidJSONRPC)
	}
	if _, err := strconv.ParseInt(codeNumber.String(), 10, 64); err != nil {
		return fmt.Errorf("%w: error.code must be an integer", ErrInvalidJSONRPC)
	}
	if strings.TrimSpace(wire.Message) == "" {
		return fmt.Errorf("%w: error.message is required", ErrInvalidJSONRPC)
	}
	return nil
}
