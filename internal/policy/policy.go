// Package policy loads the declarative MCP tool policy and enforces bound
// agent identity, scopes, RBAC roles, and ABAC conditions.
package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/observability"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/schemas"
)

// Document is the JSON policy document defined by
// schemas/mcp-tool-policy.schema.json.
type Document struct {
	Version string          `json:"version"`
	Agents  []Agent         `json:"agents"`
	Tools   map[string]Tool `json:"tools"`
}

// Agent is a bound bot/agent identity.
type Agent struct {
	ID          string         `json:"id"`
	Subject     string         `json:"subject"`
	Description string         `json:"description,omitempty"`
	Scopes      []string       `json:"scopes"`
	Roles       []string       `json:"roles"`
	Attributes  map[string]any `json:"attributes,omitempty"`
}

// Tool is a per-tool authorization policy.
type Tool struct {
	Description    string          `json:"description,omitempty"`
	RequiredScopes []string        `json:"requiredScopes"`
	Rules          []Rule          `json:"rules"`
	Redaction      []RedactionRule `json:"redaction,omitempty"`
	HideInResult   []HideRule      `json:"hideInResult,omitempty"`
	RateLimit      *RateLimit      `json:"rateLimit,omitempty"`
}

// Rule is an explicit allow or deny rule.
type Rule struct {
	ID     string     `json:"id"`
	Effect string     `json:"effect"`
	Roles  []string   `json:"roles,omitempty"`
	When   *Condition `json:"when,omitempty"`
}

// Condition is an ABAC condition over agent attributes and tool arguments.
type Condition struct {
	Attribute string      `json:"attribute,omitempty"`
	Operator  string      `json:"operator,omitempty"`
	Value     any         `json:"value,omitempty"`
	ValueFrom string      `json:"valueFrom,omitempty"`
	All       []Condition `json:"all,omitempty"`
	Any       []Condition `json:"any,omitempty"`
}

// RedactionRule declares an argument path redaction for traces and logs.
type RedactionRule struct {
	Argument string `json:"argument"`
	Strategy string `json:"strategy"`
}

// HideRule names a field that agents do not get in the result of a tool.
type HideRule struct {
	Field    string `json:"field"`
	Strategy string `json:"strategy"`
}

// RateLimit is a per-tool token-bucket limit.
type RateLimit struct {
	Requests      int    `json:"requests"`
	WindowSeconds int    `json:"windowSeconds"`
	Scope         string `json:"scope"`
}

// Decision is the result of evaluating a tool call against policy.
type Decision struct {
	Allowed bool
	Reason  string
	RuleID  string
}

// Policy is an immutable, schema-validated tool policy.
type Policy struct {
	doc             Document
	agentsByID      map[string]Agent
	agentsBySubject map[string]Agent
	tools           map[string]Tool
	arguments       map[string]argumentNames // that the rules of each tool read
	telemetry       *observability.Telemetry
}

// WithTelemetry attaches observability instrumentation to the policy engine.
func (p *Policy) WithTelemetry(telemetry *observability.Telemetry) *Policy {
	p.telemetry = telemetry
	return p
}

// LoadFile reads, schema-validates, and compiles a policy file.
func LoadFile(path string) (*Policy, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("policy: path is required")
	}
	clean := filepath.Clean(path)
	root := filepath.Dir(clean)
	base := filepath.Base(clean)
	data, err := fs.ReadFile(os.DirFS(root), base)
	if err != nil {
		return nil, fmt.Errorf("policy: read %q: %w", path, err)
	}
	return Load(data)
}

var policySchema = sync.OnceValues(func() (*jsonschema.Schema, error) {
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.PolicySchema))
	if err != nil {
		return nil, fmt.Errorf("policy: parse embedded schema: %w", err)
	}
	compiler := jsonschema.NewCompiler()
	const resource = "mcp-tool-policy.schema.json"
	if err := compiler.AddResource(resource, document); err != nil {
		return nil, fmt.Errorf("policy: load schema resource: %w", err)
	}
	schema, err := compiler.Compile(resource)
	if err != nil {
		return nil, fmt.Errorf("policy: compile schema: %w", err)
	}
	return schema, nil
})

// Load schema-validates and compiles policy JSON.
func Load(data []byte) (*Policy, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("policy: empty document")
	}
	// Of two equal keys, only the last one would count, for example of two lists of rules.
	if _, err := guardrails.DecodeUnambiguousJSON(data); err != nil {
		return nil, fmt.Errorf("policy: parse document: %w", err)
	}

	schema, err := policySchema()
	if err != nil {
		return nil, err
	}
	policyDoc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("policy: parse document: %w", err)
	}
	if err := schema.Validate(policyDoc); err != nil {
		return nil, fmt.Errorf("policy: schema validation failed: %w", err)
	}

	var doc Document
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("policy: decode document: %w", err)
	}
	if err := validateSemantics(doc); err != nil {
		return nil, err
	}

	compiled := &Policy{
		doc:             doc,
		agentsByID:      make(map[string]Agent, len(doc.Agents)),
		agentsBySubject: make(map[string]Agent, len(doc.Agents)),
		tools:           doc.Tools,
		arguments:       make(map[string]argumentNames, len(doc.Tools)),
	}
	for name, tool := range doc.Tools {
		compiled.arguments[name] = namesIn(tool.Rules)
	}
	for _, agent := range doc.Agents {
		compiled.agentsByID[agent.ID] = agent
		compiled.agentsBySubject[agent.Subject] = agent
	}
	return compiled, nil
}

func validateSemantics(doc Document) error {
	if len(doc.Agents) == 0 {
		return errors.New("policy: at least one agent is required")
	}
	if len(doc.Tools) == 0 {
		return errors.New("policy: at least one tool is required")
	}
	seenIDs := make(map[string]struct{}, len(doc.Agents))
	seenSubjects := make(map[string]struct{}, len(doc.Agents))
	for _, agent := range doc.Agents {
		if _, exists := seenIDs[agent.ID]; exists {
			return fmt.Errorf("policy: duplicate agent id %q", agent.ID)
		}
		if _, exists := seenSubjects[agent.Subject]; exists {
			return fmt.Errorf("policy: duplicate agent subject %q", agent.Subject)
		}
		wantSubject := "agent:" + agent.ID
		if agent.Subject != wantSubject {
			return fmt.Errorf("policy: agent %q subject must equal %q", agent.ID, wantSubject)
		}
		seenIDs[agent.ID] = struct{}{}
		seenSubjects[agent.Subject] = struct{}{}
	}
	for toolName, tool := range doc.Tools {
		ruleIDs := make(map[string]struct{}, len(tool.Rules))
		for _, rule := range tool.Rules {
			if _, exists := ruleIDs[rule.ID]; exists {
				return fmt.Errorf("policy: tool %q has duplicate rule id %q", toolName, rule.ID)
			}
			ruleIDs[rule.ID] = struct{}{}
		}
	}
	return nil
}

// AgentByID returns the agent with the given ID.
func (p *Policy) AgentByID(id string) (Agent, bool) {
	agent, ok := p.agentsByID[id]
	return agent, ok
}

// AgentBySubject returns the agent bound to the given OAuth subject.
func (p *Policy) AgentBySubject(subject string) (Agent, bool) {
	agent, ok := p.agentsBySubject[subject]
	return agent, ok
}

// AgentForToken implements the OAuth service's agent catalog lookup.
func (p *Policy) AgentForToken(agentID string) (subject string, allowedScopes []string, ok bool) {
	agent, found := p.agentsByID[agentID]
	if !found {
		return "", nil, false
	}
	scopes := make([]string, len(agent.Scopes))
	copy(scopes, agent.Scopes)
	return agent.Subject, scopes, true
}

// Tool returns the policy for a named MCP tool.
func (p *Policy) Tool(name string) (Tool, bool) {
	tool, ok := p.tools[name]
	return tool, ok
}

// AgentIDs returns the IDs of all agents in the policy in alphabetical order.
func (p *Policy) AgentIDs() []string {
	return slices.Sorted(maps.Keys(p.agentsByID))
}

// ToolNames returns the names of all tools in the policy in alphabetical order.
func (p *Policy) ToolNames() []string {
	return slices.Sorted(maps.Keys(p.tools))
}

// Authorize enforces required scopes and evaluates all matching RBAC/ABAC
// rules. Explicit deny overrides allow; missing allow defaults to deny.
func (p *Policy) Authorize(agentID string, tokenScopes []string, toolName string, arguments map[string]any) Decision {
	return p.AuthorizeWithContext(context.Background(), agentID, tokenScopes, toolName, arguments)
}

// AuthorizeWithContext is Authorize with OpenTelemetry span propagation.
func (p *Policy) AuthorizeWithContext(ctx context.Context, agentID string, tokenScopes []string, toolName string, arguments map[string]any) Decision {
	_, span := p.telemetry.Start(ctx, "policy.authorize", trace.SpanKindInternal)
	defer span.End()

	decision := p.authorize(agentID, tokenScopes, toolName, arguments)
	outcome := "deny"
	if decision.Allowed {
		outcome = "allow"
	}
	span.SetAttributes(
		attribute.String("policy.decision", outcome),
		attribute.String("policy.reason", decision.Reason),
	)
	return decision
}

// MayCall reports whether the agent could call the tool with some arguments. It
// decides what tools/list shows. It does not replace Authorize, which decides
// about each call.
func (p *Policy) MayCall(agentID string, tokenScopes []string, toolName string) bool {
	agent, tool, reason := p.resolve(agentID, tokenScopes, toolName)
	if reason != "" {
		return false
	}
	allowed := false
	for _, rule := range tool.Rules {
		if len(rule.Roles) > 0 && !hasAnyRole(agent.Roles, rule.Roles) {
			continue
		}
		canMatch, canMiss := true, false
		if rule.When != nil {
			canMatch, canMiss = conditionOutcomes(*rule.When, agent)
		}
		switch rule.Effect {
		case "deny":
			if !canMiss {
				return false
			}
		case "allow":
			allowed = allowed || canMatch
		}
	}
	return allowed
}

// resolve looks up the agent and the tool and checks the scopes. The reason is
// empty if the rules of the tool decide.
func (p *Policy) resolve(agentID string, tokenScopes []string, toolName string) (agent Agent, tool Tool, reason string) {
	agent, ok := p.agentsByID[agentID]
	if !ok {
		return agent, tool, "agent_not_found"
	}
	tokenScopeSet := toSet(tokenScopes)
	for scope := range tokenScopeSet {
		if !contains(agent.Scopes, scope) {
			return agent, tool, "scope_not_allowed"
		}
	}
	tool, ok = p.tools[toolName]
	if !ok {
		return agent, tool, "tool_not_found"
	}
	for _, required := range tool.RequiredScopes {
		if _, present := tokenScopeSet[required]; !present {
			return agent, tool, "missing_required_scope"
		}
	}
	return agent, tool, ""
}

func (p *Policy) authorize(agentID string, tokenScopes []string, toolName string, arguments map[string]any) Decision {
	agent, tool, reason := p.resolve(agentID, tokenScopes, toolName)
	if reason != "" {
		return Decision{Allowed: false, Reason: reason}
	}
	if p.arguments[toolName].misspelled(arguments) {
		return Decision{Allowed: false, Reason: "argument_in_other_letter_case"}
	}

	allowed := false
	allowRuleID := ""
	for _, rule := range tool.Rules {
		if len(rule.Roles) > 0 && !hasAnyRole(agent.Roles, rule.Roles) {
			continue
		}
		if rule.When != nil && !evalCondition(*rule.When, agent, arguments) {
			continue
		}
		switch rule.Effect {
		case "deny":
			return Decision{Allowed: false, Reason: "explicit_deny", RuleID: rule.ID}
		case "allow":
			if !allowed {
				allowed = true
				allowRuleID = rule.ID
			}
		}
	}
	if allowed {
		return Decision{Allowed: true, Reason: "allowed", RuleID: allowRuleID}
	}
	return Decision{Allowed: false, Reason: "no_matching_allow"}
}

func toSet(values []string) map[string]struct{} {
	out := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value != "" {
			out[value] = struct{}{}
		}
	}
	return out
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func hasAnyRole(agentRoles, ruleRoles []string) bool {
	for _, role := range ruleRoles {
		if contains(agentRoles, role) {
			return true
		}
	}
	return false
}
