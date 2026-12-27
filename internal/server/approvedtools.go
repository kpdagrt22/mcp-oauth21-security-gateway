package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/problem"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/tools"
)

// toolCheckInterval is how long the gateway relies on its last look at the
// tools of the MCP server.
const toolCheckInterval = time.Minute

// toolCheck remembers how the tools of the MCP server compare with their
// approved definitions.
type toolCheck struct {
	running chan struct{} // holds one value while a check runs

	mu       sync.Mutex
	at       time.Time // of the last check
	status   map[string]tools.Status
	reported map[string]string // the last reported definition of each tool
	// The last reported instructions, or empty if they are as approved.
	reportedInstructions string
}

func newToolCheck() *toolCheck {
	return &toolCheck{running: make(chan struct{}, 1), reported: map[string]string{}}
}

func (c *toolCheck) isFresh() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.at.IsZero() && time.Since(c.at) < toolCheckInterval
}

// checkTools asks the MCP server for its tools and compares them with their
// approved definitions, at most once per interval.
func (s *Server) checkTools(ctx context.Context, principal policy.Principal) error {
	if s.toolCheck.isFresh() {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, s.toolCheckTimeout)
	defer cancel()
	select {
	case s.toolCheck.running <- struct{}{}:
		defer func() { <-s.toolCheck.running }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if s.toolCheck.isFresh() { // another request did it in the meantime
		return nil
	}

	ctx, span := s.deps.Telemetry.Start(ctx, "mcp.tools.check", trace.SpanKindInternal)
	defer span.End()
	if s.deps.ToolClient == nil {
		return errors.New("no upstream MCP server is configured")
	}
	offered, err := s.deps.ToolClient.List(ctx)
	if err != nil {
		span.SetStatus(codes.Error, "check failed")
		return err
	}
	compared := s.deps.ApprovedTools.Compare(offered)
	compared = append(compared, s.deps.ApprovedTools.Missing(compared)...)
	s.reportTools(ctx, principal, compared, true)
	return nil
}

// reportTools records each tool that is not as approved, once per definition.
// Tools that are not in the policy do not matter, because no agent can use them,
// except in trial mode.
// The list is complete if it comes from a check, not from an agent's request.
func (s *Server) reportTools(ctx context.Context, principal policy.Principal, compared []tools.Tool, complete bool) {
	status := make(map[string]tools.Status, len(compared))
	reported := map[string]string{}
	count := map[tools.Status]int{}
	var unreported []tools.Tool
	outdated := false // the last check found something else

	c := s.toolCheck
	c.mu.Lock()
	for _, tool := range compared {
		if _, inPolicy := s.deps.Policy.Tool(tool.Name); !inPolicy && !s.trialMode {
			continue
		}
		status[tool.Name] = tool.Status
		outdated = outdated || c.status[tool.Name] != tool.Status
		if tool.Status == tools.Unchanged {
			continue
		}
		count[tool.Status]++
		definition := string(tool.Status) + string(tool.Definition)
		if last, ok := c.reported[tool.Name]; !ok || last != definition {
			unreported = append(unreported, tool)
		}
		reported[tool.Name] = definition
	}
	if complete {
		c.at, c.status, c.reported = time.Now(), status, reported
	} else {
		maps.Copy(c.reported, reported)
		if outdated {
			c.at = time.Time{} // check again before the next call
		}
	}
	c.mu.Unlock()

	if complete {
		for _, kind := range []tools.Status{tools.Changed, tools.New, tools.Missing} {
			s.deps.Telemetry.ToolsNotApproved(string(kind), count[kind])
		}
	}
	// The record must not get lost if the agent hangs up.
	ctx = context.WithoutCancel(ctx)
	for _, tool := range unreported {
		record := map[string]any{
			"tool":    tool.Name,
			"outcome": "blocked",
			"reason":  "tool_" + string(tool.Status),
			"fields":  tool.Fields,
		}
		if len(tool.Definition) > 0 {
			// The evidence, so it is not redacted. It comes from the server and
			// contains no data of a call.
			record["definition"] = json.RawMessage(tools.ShowHidden(tool.Definition))
		}
		s.recordBestEffort(ctx, "mcp.tool.changed", principal, record)
	}
}

// approveInstructions removes the instructions of the MCP server from the response to a
// client that connects, unless a person has approved this text. Many clients put it into
// the system prompt.
func (s *Server) approveInstructions(ctx context.Context, principal policy.Principal, body []byte) ([]byte, error) {
	return changeResult(body, func(result map[string]json.RawMessage) error {
		for key := range result {
			// Some JSON parsers ignore letter case. They must not find another text.
			if key != "instructions" && strings.EqualFold(key, "instructions") {
				return errors.New("the result has two instructions")
			}
		}
		text := string(result["instructions"]) // if it is not a text, nobody has approved it
		_ = json.Unmarshal(result["instructions"], &text)
		status := s.deps.ApprovedTools.CompareInstructions(text)
		if status != tools.Unchanged {
			delete(result, "instructions")
		}
		s.reportInstructions(ctx, principal, status, text)
		return nil
	})
}

// reportInstructions records a text that the gateway has removed, once.
func (s *Server) reportInstructions(ctx context.Context, principal policy.Principal, status tools.Status, text string) {
	removed := status == tools.Changed || status == tools.New
	s.toolCheck.mu.Lock()
	known := s.toolCheck.reportedInstructions
	if s.toolCheck.reportedInstructions = ""; removed {
		s.toolCheck.reportedInstructions = text
	}
	s.toolCheck.mu.Unlock()
	if !removed || text == known {
		return
	}
	encoded, _ := json.Marshal(text) // a text always works
	s.recordBestEffort(context.WithoutCancel(ctx), "mcp.instructions.changed", principal, map[string]any{
		"outcome": "removed",
		"reason":  "instructions_" + string(status),
		// The evidence, so it is not redacted, like the definition of a tool.
		"instructions": json.RawMessage(tools.ShowHidden(encoded)),
	})
}

// approvedTools returns the approved definitions of the offered tools and leaves
// out the others.
func (s *Server) approvedTools(ctx context.Context, principal policy.Principal, offered []json.RawMessage) ([]json.RawMessage, error) {
	compared := s.deps.ApprovedTools.Compare(offered)
	s.reportTools(ctx, principal, compared, false)
	approved := make([]json.RawMessage, 0, len(compared))
	for _, tool := range compared {
		if tool.Status != tools.Unchanged {
			continue
		}
		definition, err := s.deps.ApprovedTools.Definition(tool.Name)
		if err != nil {
			return nil, fmt.Errorf("encode approved tool: %w", err)
		}
		approved = append(approved, definition)
	}
	return approved, nil
}

// visibleTools returns the tools that an agent gets to see.
func (s *Server) visibleTools(ctx context.Context, principal policy.Principal, offered []json.RawMessage) ([]json.RawMessage, error) {
	if s.deps.ApprovedTools != nil {
		var err error
		if offered, err = s.approvedTools(ctx, principal, offered); err != nil {
			return nil, err
		}
	}
	if s.trialMode {
		// Agents cannot try a tool that they do not see.
		return offered, nil
	}
	visible := make([]json.RawMessage, 0, len(offered))
	for _, tool := range offered {
		var named struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(tool, &named); err != nil {
			return nil, fmt.Errorf("decode tool: %w", err)
		}
		if !s.deps.Policy.MayCall(principal.Agent.ID, principal.Claims.Scopes(), named.Name) {
			continue
		}
		if named, _ := s.deps.Policy.Tool(named.Name); len(named.HideInResult) > 0 {
			var err error
			if tool, err = withoutOutputSchema(tool); err != nil {
				return nil, err
			}
		}
		visible = append(visible, tool)
	}
	return visible, nil
}

// withoutOutputSchema is for a tool with hidden fields. Clients compare each result with
// the schema, and would refuse one in which a required field is missing.
func withoutOutputSchema(tool json.RawMessage) (json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(tool, &members); err != nil {
		return nil, fmt.Errorf("decode tool: %w", err)
	}
	delete(members, "outputSchema")
	return json.Marshal(members)
}

// requireApprovedTool answers the request and returns false if the tool is not
// as approved, or if the gateway cannot find out.
func (s *Server) requireApprovedTool(w http.ResponseWriter, r *http.Request, request *guardrails.RPCRequest, principal policy.Principal, toolName string, arguments map[string]any) bool {
	ctx := r.Context()
	if err := s.checkTools(ctx, principal); err != nil {
		s.deps.Telemetry.MCPDecision("upstream_error")
		s.logger.WarnContext(ctx, "could not compare the tools of the MCP server with the approved ones", "agent_id", principal.Agent.ID, "error", err)
		s.recordBestEffort(ctx, "mcp.upstream.error", principal, map[string]any{
			"method":  request.Method,
			"tool":    toolName,
			"outcome": "upstream_error",
			"reason":  "tool_check_failed",
			"request": s.requestTrace(request, toolName, arguments),
		})
		problem.WriteStatus(w, http.StatusBadGateway, "tool_check_failed", "Bad Gateway", "The gateway could not check whether the MCP server changed its tools.")
		return false
	}
	s.toolCheck.mu.Lock()
	status, ok := s.toolCheck.status[toolName]
	s.toolCheck.mu.Unlock()
	if status == tools.Unchanged {
		return true
	}
	if !ok {
		status = tools.New // neither offered nor approved
	}
	s.deps.Telemetry.MCPDecision("deny")
	s.recordBestEffort(ctx, "mcp.tool.denied", principal, map[string]any{
		"method":    request.Method,
		"tool":      toolName,
		"outcome":   "denied",
		"reason":    "tool_" + string(status),
		"arguments": s.redactedArguments(toolName, arguments),
	})
	problem.WriteStatus(w, http.StatusForbidden, "tool_not_approved", "Forbidden", "The MCP server changed this tool, or nobody approved it.")
	return false
}
