package policy

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
)

// choices turns the bytes of the fuzzer into decisions, so that it finds new policies step
// by step. Without bytes, it always takes the first choice.
type choices struct{ bytes []byte }

func (c *choices) number(below int) int {
	if len(c.bytes) == 0 {
		return 0
	}
	first := int(c.bytes[0])
	c.bytes = c.bytes[1:]
	return first % below
}

func pick[T any](c *choices, from ...T) T { return from[c.number(len(from))] }

func (c *choices) some(from ...string) []string {
	var chosen []string
	for _, value := range from {
		if c.number(2) == 1 {
			chosen = append(chosen, value)
		}
	}
	return chosen
}

func (c *choices) scalar() any {
	return pick[any](c, json.Number("5"), json.Number("5.0"), json.Number("1e1000001"), "eu", "5", true, false)
}

// argument has values that a policy cannot have, but a call can.
func (c *choices) argument() any {
	return pick[any](c, c.scalar(), "", nil, []any{json.Number("5")}, map[string]any{})
}

func (c *choices) condition(depth int) Condition {
	if kind := c.number(4); depth > 0 && kind > 1 {
		children := make([]Condition, 1+c.number(3))
		for i := range children {
			children[i] = c.condition(depth - 1)
		}
		if kind == 2 {
			return Condition{All: children}
		}
		return Condition{Any: children}
	}
	condition := Condition{
		Attribute: pick(c, "agent.attributes.region", "agent.attributes.limit", "agent.attributes.unset", "arguments.a", "arguments.b.c"),
		Operator:  pick(c, "equals", "notEquals", "greaterThan", "lessThan", "in", "notIn"),
	}
	numeric := condition.Operator == "greaterThan" || condition.Operator == "lessThan"
	switch {
	case condition.Operator == "in" || condition.Operator == "notIn":
		condition.Value = []any{c.scalar(), "us"} // never two equal ones
	case c.number(2) == 1:
		condition.ValueFrom = pick(c, "arguments.a", "arguments.b.c")
	case numeric:
		condition.Value = pick[any](c, json.Number("5"), json.Number("-0.5"))
	default:
		condition.Value = c.scalar()
	}
	return condition
}

func (c *choices) rules() []Rule {
	rules := make([]Rule, 1+c.number(4))
	for i := range rules {
		rules[i] = Rule{ID: "rule-" + string(rune('a'+i)), Effect: pick(c, "allow", "deny"), Roles: c.some("reader", "admin")}
		if c.number(2) == 1 {
			condition := c.condition(2)
			rules[i].When = &condition
		}
	}
	return rules
}

func (c *choices) arguments() map[string]any {
	arguments := map[string]any{}
	if c.number(4) > 0 {
		arguments["a"] = c.argument()
	}
	if c.number(4) == 1 {
		arguments["A"] = c.argument()
	}
	switch c.number(4) {
	case 1:
		arguments["b"] = c.argument()
	case 2:
		arguments["b"] = map[string]any{"c": c.argument()}
	case 3:
		arguments["b"] = map[string]any{pick(c, "c", "C"): c.argument(), "d": c.argument()}
	}
	return arguments
}

// ignoringCase returns the arguments as an MCP server sees them that ignores letter case,
// and for which the unusual spelling wins.
func ignoringCase(arguments map[string]any) map[string]any {
	seen := maps.Clone(arguments)
	for key, value := range arguments {
		if object, ok := value.(map[string]any); ok {
			value = ignoringCase(object)
			seen[key] = value
		}
		if lower := strings.ToLower(key); lower != key {
			seen[lower] = value
		}
	}
	return seen
}

// FuzzPolicy makes a policy and a call. Whatever they are, these rules hold: a call that the
// policy allows is one for a tool that the agent sees, a deny rule wins, the order of the rules
// does not matter, and an MCP server that ignores letter case does not get a call that the
// policy would refuse.
func FuzzPolicy(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte{1, 0, 1, 0, 2, 1, 1, 1, 0, 0, 1, 0, 3, 2, 1, 0, 1, 1, 3, 0})
	f.Add([]byte{3, 0, 0, 0, 1, 3, 2, 0, 0, 0, 3, 1, 0, 1, 2, 3, 4, 5, 6, 7, 1, 1, 1, 2, 2, 2, 3, 3, 3})
	f.Fuzz(func(t *testing.T, input []byte) {
		c := &choices{input}
		tool := Tool{RequiredScopes: []string{"tools:read"}, Rules: c.rules()}
		agent := Agent{
			ID: "agent", Subject: "agent:agent", Scopes: []string{"tools:read", "tools:write"}, Roles: []string{"reader"},
			Attributes: map[string]any{"region": "eu", "limit": json.Number("5")},
		}
		document, err := json.Marshal(Document{Version: "1.0", Agents: []Agent{agent}, Tools: map[string]Tool{"tool": tool}})
		if err != nil {
			t.Fatal(err)
		}
		policy, err := Load(document)
		if err != nil {
			t.Fatalf("%v\n%s", err, document)
		}
		tool, _ = policy.Tool("tool")
		scopes, arguments := []string{"tools:read"}, c.arguments()
		allowedWith := func(rules ...Rule) bool {
			other := *policy
			other.tools = map[string]Tool{"tool": {RequiredScopes: tool.RequiredScopes, Rules: rules}}
			return other.Authorize("agent", scopes, "tool", arguments).Allowed
		}
		show := func() string {
			text, _ := json.Marshal(map[string]any{"rules": tool.Rules, "arguments": arguments})
			return string(text)
		}

		decision := policy.Authorize("agent", scopes, "tool", arguments)
		if decision.Allowed && !policy.MayCall("agent", scopes, "tool") {
			t.Errorf("the agent may do this call, but does not see the tool: %s", show())
		}
		if policy.Authorize("agent", nil, "tool", arguments).Allowed {
			t.Errorf("allowed without the scope: %s", show())
		}
		if decision.Allowed && !policy.Authorize("agent", scopes, "tool", ignoringCase(arguments)).Allowed {
			t.Errorf("allowed, but not as a server reads it that ignores letter case: %s", show())
		}
		denied, allowed := false, false
		for _, rule := range tool.Rules {
			if rule.Effect == "deny" {
				// Next to a rule that allows everything, it shows whether it applies.
				denied = denied || !allowedWith(Rule{ID: "allow-all", Effect: "allow"}, rule)
			} else {
				allowed = allowed || allowedWith(rule)
			}
		}
		if want := allowed && !denied; decision.Allowed != want {
			t.Errorf("allowed = %v, the single rules say %v: %s", decision.Allowed, want, show())
		}
		reversed := slices.Clone(tool.Rules)
		slices.Reverse(reversed)
		if got := allowedWith(reversed...); got != decision.Allowed {
			t.Errorf("allowed = %v, and %v with the rules in the other order: %s", decision.Allowed, got, show())
		}
	})
}
