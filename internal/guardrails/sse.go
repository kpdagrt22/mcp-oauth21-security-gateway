package guardrails

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
)

// ErrResponseTooLarge indicates an upstream response exceeded the limit.
var ErrResponseTooLarge = errors.New("guardrails: response too large")

// ReadRPCResponse returns the JSON body of an upstream response. For an event
// stream, that is the message that answers the request. A notification has no
// requestID and gets no such message.
func ReadRPCResponse(resp *http.Response, requestID json.RawMessage, maxBytes int64) ([]byte, error) {
	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err == nil && mediaType == "text/event-stream" && len(requestID) > 0 {
		return ReadSSEResponse(resp.Body, requestID, maxBytes)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, ErrResponseTooLarge
	}
	return body, nil
}

// ReadSSEResponse reads a Server-Sent Events stream until the JSON-RPC response
// to requestID and returns it. It stops there, because a server may keep the
// stream open. Other messages, such as progress notifications, are skipped.
func ReadSSEResponse(stream io.Reader, requestID json.RawMessage, maxBytes int64) ([]byte, error) {
	limited := &io.LimitedReader{R: stream, N: maxBytes + 1}
	reader := bufio.NewReader(limited)
	var data [][]byte
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			if limited.N <= 0 {
				return nil, ErrResponseTooLarge
			}
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("%w: stream ended without a response", ErrInvalidJSONRPC)
			}
			return nil, err
		}
		line = bytes.TrimRight(line, "\r\n")
		if len(line) == 0 {
			message := bytes.Join(data, []byte("\n"))
			data = nil
			if isResponseTo(message, requestID) {
				return message, nil
			}
			continue
		}
		if field, value, _ := bytes.Cut(line, []byte(":")); string(field) == "data" {
			data = append(data, bytes.TrimPrefix(value, []byte(" ")))
		}
	}
}

func isResponseTo(message []byte, requestID json.RawMessage) bool {
	var envelope struct {
		ID     json.RawMessage `json:"id"`
		Method *string         `json:"method"`
	}
	if err := json.Unmarshal(message, &envelope); err != nil {
		return false
	}
	return envelope.Method == nil && jsonIDsEqual(envelope.ID, requestID)
}

// IsRPCError reports whether body is a JSON-RPC error for requestID, or one
// without an id, which servers send when they reject the HTTP request itself.
func IsRPCError(body []byte, requestID json.RawMessage) bool {
	var envelope struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || envelope.JSONRPC != "2.0" {
		return false
	}
	if len(envelope.ID) > 0 && !bytes.Equal(envelope.ID, []byte("null")) && !jsonIDsEqual(envelope.ID, requestID) {
		return false
	}
	return len(envelope.Error) > 0 && validateJSONRPCError(envelope.Error) == nil
}
