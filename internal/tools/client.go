package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync/atomic"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
)

const (
	statelessVersion = "2026-07-28" // since this version, there is no handshake
	handshakeVersion = "2025-11-25"
	maxPages         = 100
	maxErrorText     = 200
)

// Client asks an MCP server for the tools that it offers, and for its instructions.
type Client struct {
	HTTP     *http.Client
	URL      string
	Version  string // of this program
	MaxBytes int64  // per response

	needsHandshake atomic.Bool // remembered from the last call
}

// List returns the definitions of all tools. It tries the current version of
// MCP first and then the older one with a handshake.
func (c *Client) List(ctx context.Context) ([]json.RawMessage, error) {
	var statelessErr error
	if !c.needsHandshake.Load() {
		var offered []json.RawMessage
		offered, statelessErr = c.listStateless(ctx)
		var unreachable *url.Error
		if statelessErr == nil || errors.As(statelessErr, &unreachable) {
			return offered, statelessErr
		}
	}
	offered, err := c.listWithHandshake(ctx)
	c.needsHandshake.Store(err == nil)
	if err != nil && statelessErr != nil {
		return nil, fmt.Errorf("MCP %s: %w; MCP %s: %w", statelessVersion, statelessErr, handshakeVersion, err)
	}
	return offered, err
}

func (c *Client) clientInfo() map[string]any {
	return map[string]any{"name": "mcp-oauth21-security-gateway", "version": c.Version}
}

// Instructions returns the text that the server sends to each client that connects, or
// an empty text. Call it after List, which finds out what the server speaks.
func (c *Client) Instructions(ctx context.Context) (string, error) {
	var statelessErr error
	if !c.needsHandshake.Load() {
		var raw json.RawMessage
		header, params := c.stateless("server/discover")
		if raw, _, statelessErr = c.call(ctx, header, 1, "server/discover", params); statelessErr == nil {
			return instructionsOf(raw)
		}
		// An older server can answer tools/list without a handshake, but this method
		// is new.
	}
	raw, received, err := c.initialize(ctx)
	if err != nil {
		return "", fmt.Errorf("read the instructions of the server: %w", errors.Join(statelessErr, err))
	}
	if session := received.Get("Mcp-Session-Id"); session != "" {
		header := http.Header{}
		header.Set("Mcp-Session-Id", session)
		c.endSession(ctx, header)
	}
	return instructionsOf(raw)
}

func instructionsOf(result json.RawMessage) (string, error) {
	var members map[string]json.RawMessage // a struct would ignore letter case
	if err := json.Unmarshal(result, &members); err != nil {
		return "", fmt.Errorf("read the instructions of the server: %w", err)
	}
	var instructions string
	if raw, ok := members["instructions"]; ok {
		if err := json.Unmarshal(raw, &instructions); err != nil {
			return "", fmt.Errorf("read the instructions of the server: %w", err)
		}
	}
	return instructions, nil
}

// stateless returns what each request needs in the version without a handshake.
func (c *Client) stateless(method string) (http.Header, map[string]any) {
	header := http.Header{}
	header.Set("Mcp-Protocol-Version", statelessVersion)
	header.Set("Mcp-Method", method)
	return header, map[string]any{"_meta": map[string]any{
		"io.modelcontextprotocol/protocolVersion":    statelessVersion,
		"io.modelcontextprotocol/clientInfo":         c.clientInfo(),
		"io.modelcontextprotocol/clientCapabilities": map[string]any{},
	}}
}

func (c *Client) listStateless(ctx context.Context) ([]json.RawMessage, error) {
	header, params := c.stateless("tools/list")
	return c.pages(ctx, header, params)
}

func (c *Client) initialize(ctx context.Context) (json.RawMessage, http.Header, error) {
	return c.call(ctx, nil, 1, "initialize", map[string]any{
		"protocolVersion": handshakeVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      c.clientInfo(),
	})
}

func (c *Client) listWithHandshake(ctx context.Context) ([]json.RawMessage, error) {
	raw, received, err := c.initialize(ctx)
	if err != nil {
		return nil, err
	}
	var server struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(raw, &server); err != nil || server.ProtocolVersion == "" {
		return nil, errors.New("initialize: the server did not name its protocol version")
	}
	header := http.Header{}
	header.Set("Mcp-Protocol-Version", server.ProtocolVersion)
	if session := received.Get("Mcp-Session-Id"); session != "" {
		header.Set("Mcp-Session-Id", session)
		defer c.endSession(ctx, header)
	}
	if _, _, err := c.call(ctx, header, 0, "notifications/initialized", nil); err != nil {
		return nil, err
	}
	return c.pages(ctx, header, map[string]any{})
}

// endSession is a courtesy. A server may refuse it.
func (c *Client) endSession(ctx context.Context, header http.Header) {
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.URL, nil)
	if err != nil {
		return
	}
	request.Header = header
	if response, err := c.HTTP.Do(request); err == nil { //nolint:gosec // The operator chooses the URL.
		_ = response.Body.Close()
	}
}

func (c *Client) pages(ctx context.Context, header http.Header, params map[string]any) ([]json.RawMessage, error) {
	var offered []json.RawMessage
	for page := 1; page <= maxPages; page++ {
		raw, _, err := c.call(ctx, header, page+1, "tools/list", params)
		if err != nil {
			return nil, err
		}
		var result struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor string            `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &result); err != nil || result.Tools == nil {
			return nil, errors.New("tools/list: the result has no list of tools")
		}
		offered = append(offered, result.Tools...)
		if result.NextCursor == "" {
			return offered, nil
		}
		params["cursor"] = result.NextCursor
	}
	return nil, fmt.Errorf("tools/list: more than %d pages", maxPages)
}

// call sends a request, or a notification if id is 0, and returns the result.
func (c *Client) call(ctx context.Context, header http.Header, id int, method string, params map[string]any) (json.RawMessage, http.Header, error) {
	message := map[string]any{"jsonrpc": "2.0", "method": method}
	var rawID json.RawMessage
	if id != 0 {
		rawID = json.RawMessage(fmt.Sprint(id))
		message["id"] = id
	}
	if params != nil {
		message["params"] = params
	}
	body, err := json.Marshal(message)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", method, err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(body))
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", method, err)
	}
	for name, values := range header {
		request.Header[name] = values
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	response, err := c.HTTP.Do(request) //nolint:gosec // The operator chooses the URL.
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", method, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return nil, nil, fmt.Errorf("%s: the server answered %s", method, response.Status)
	}
	if id == 0 {
		return nil, response.Header, nil
	}
	raw, err := guardrails.ReadRPCResponse(response, rawID, c.MaxBytes)
	if err == nil {
		err = guardrails.ValidateRPCResponse(raw, rawID)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", method, err)
	}
	var answer struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int64  `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", method, err)
	}
	if answer.Error != nil {
		text := answer.Error.Message
		return nil, nil, fmt.Errorf("%s: the server answered with error %d: %q", method, answer.Error.Code, text[:min(len(text), maxErrorText)])
	}
	return answer.Result, response.Header, nil
}
