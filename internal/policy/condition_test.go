package policy

import (
	"encoding/json"
	"testing"
)

func TestEvalConditionOperatorsAndPaths(t *testing.T) {
	t.Parallel()

	agent := Agent{
		ID:      "test-agent",
		Subject: "agent:test-agent",
		Scopes:  []string{"scope:read"},
		Roles:   []string{"tester"},
		Attributes: map[string]any{
			"tenant":    "acme-dev",
			"clearance": "standard",
			"level":     float64(2),
			"active":    true,
		},
	}
	arguments := map[string]any{
		"tenant":   "acme-dev",
		"priority": "high",
		"level":    float64(2),
		"active":   true,
		"nested":   map[string]any{"flag": false, "count": 3},
	}

	tests := []struct {
		name      string
		condition Condition
		want      bool
	}{
		{name: "equals constant", condition: Condition{Attribute: "agent.attributes.tenant", Operator: "equals", Value: "acme-dev"}, want: true},
		{name: "equals mismatch", condition: Condition{Attribute: "agent.attributes.tenant", Operator: "equals", Value: "other"}, want: false},
		{name: "notEquals true", condition: Condition{Attribute: "agent.attributes.tenant", Operator: "notEquals", Value: "other"}, want: true},
		{name: "notEquals false", condition: Condition{Attribute: "agent.attributes.tenant", Operator: "notEquals", Value: "acme-dev"}, want: false},
		{name: "equals valueFrom", condition: Condition{Attribute: "agent.attributes.tenant", Operator: "equals", ValueFrom: "arguments.tenant"}, want: true},
		{name: "valueFrom mismatch", condition: Condition{Attribute: "agent.attributes.tenant", Operator: "equals", ValueFrom: "arguments.priority"}, want: false},
		{name: "argument constant", condition: Condition{Attribute: "arguments.priority", Operator: "equals", Value: "high"}, want: true},
		{name: "argument nested", condition: Condition{Attribute: "arguments.nested.count", Operator: "equals", Value: 3}, want: true},
		{name: "numeric equality", condition: Condition{Attribute: "agent.attributes.level", Operator: "equals", Value: 2}, want: true},
		{name: "boolean equality", condition: Condition{Attribute: "agent.attributes.active", Operator: "equals", Value: true}, want: true},
		{name: "in true", condition: Condition{Attribute: "agent.attributes.clearance", Operator: "in", Value: []any{"standard", "elevated"}}, want: true},
		{name: "in false", condition: Condition{Attribute: "agent.attributes.clearance", Operator: "in", Value: []any{"secret"}}, want: false},
		{name: "notIn true", condition: Condition{Attribute: "agent.attributes.clearance", Operator: "notIn", Value: []any{"secret"}}, want: true},
		{name: "notIn false", condition: Condition{Attribute: "agent.attributes.clearance", Operator: "notIn", Value: []any{"standard"}}, want: false},
		{name: "all true", condition: Condition{All: []Condition{
			{Attribute: "agent.attributes.tenant", Operator: "equals", ValueFrom: "arguments.tenant"},
			{Attribute: "arguments.priority", Operator: "in", Value: []any{"low", "high"}},
		}}, want: true},
		{name: "all false", condition: Condition{All: []Condition{
			{Attribute: "agent.attributes.tenant", Operator: "equals", ValueFrom: "arguments.tenant"},
			{Attribute: "arguments.priority", Operator: "equals", Value: "low"},
		}}, want: false},
		{name: "any true", condition: Condition{Any: []Condition{
			{Attribute: "arguments.priority", Operator: "equals", Value: "low"},
			{Attribute: "arguments.priority", Operator: "equals", Value: "high"},
		}}, want: true},
		{name: "any false", condition: Condition{Any: []Condition{
			{Attribute: "arguments.priority", Operator: "equals", Value: "low"},
		}}, want: false},
		{name: "missing agent attribute", condition: Condition{Attribute: "agent.attributes.missing", Operator: "equals", Value: "x"}, want: false},
		{name: "missing argument", condition: Condition{Attribute: "arguments.missing", Operator: "equals", Value: "x"}, want: false},
		{name: "missing valueFrom", condition: Condition{Attribute: "agent.attributes.tenant", Operator: "equals", ValueFrom: "arguments.missing"}, want: false},
		{name: "missing constant", condition: Condition{Attribute: "agent.attributes.tenant", Operator: "equals"}, want: false},
		{name: "unknown selector", condition: Condition{Attribute: "subject", Operator: "equals", Value: "x"}, want: false},
		{name: "attribute path too deep", condition: Condition{Attribute: "agent.attributes.tenant.child", Operator: "equals", Value: "x"}, want: false},
		{name: "empty attribute", condition: Condition{Attribute: "agent.attributes.", Operator: "equals", Value: "x"}, want: false},
		{name: "invalid operator", condition: Condition{Attribute: "agent.attributes.tenant", Operator: "regex", Value: ".*"}, want: false},
		{name: "invalid membership value", condition: Condition{Attribute: "agent.attributes.tenant", Operator: "in", Value: "acme-dev"}, want: false},
		{name: "empty condition", condition: Condition{}, want: false},
		{name: "nil argument map", condition: Condition{Attribute: "arguments.priority", Operator: "equals", Value: "high"}, want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			args := arguments
			if test.name == "nil argument map" {
				args = nil
			}
			if got := evalCondition(test.condition, agent, args); got != test.want {
				t.Errorf("evalCondition() = %v, want %v", got, test.want)
			}
		})
	}
}

func TestConditionEdgeCasesAndScalarEquality(t *testing.T) {
	t.Parallel()

	agent := Agent{Attributes: map[string]any{"nil": nil, "text": "x"}}
	if evalCondition(Condition{Attribute: "agent.attributes.nil", Operator: "equals", Value: "x"}, agent, nil) {
		t.Error("nil attribute should not resolve")
	}
	if evalCondition(Condition{Attribute: "arguments.obj", Operator: "equals", Value: "x"}, agent, map[string]any{"obj": "scalar"}) {
		// resolveArgumentPath descends into non-map only when more segments exist.
		t.Log("single-segment argument path resolves scalar")
	}
	if _, ok := resolveArgumentPath("arguments.a.b", map[string]any{"a": "scalar"}); ok {
		t.Error("resolveArgumentPath should fail when traversing a scalar")
	}
	if _, ok := resolveArgumentPath("invalid", map[string]any{}); ok {
		t.Error("resolveArgumentPath should require arguments. prefix")
	}
	if evalCondition(Condition{All: []Condition{{Attribute: "agent.attributes.text", Operator: "equals", Value: "x"}}}, agent, nil) != true {
		t.Error("all condition should evaluate true")
	}

	values := []any{float64(1), float32(1), int(1), int8(1), int16(1), int32(1), int64(1), uint(1), uint8(1), uint16(1), uint32(1), uint64(1), json.Number("1")}
	for _, value := range values {
		if !scalarEqual(value, float64(1)) {
			t.Errorf("scalarEqual(%T(1), 1) = false, want true", value)
		}
	}
	if scalarEqual(nil, nil) || scalarEqual("1", 1) || scalarEqual(true, "true") {
		t.Error("scalarEqual should reject nil, cross-type, and bool/string mismatches")
	}
	if !scalarEqual(map[string]any{"a": 1}, map[string]any{"a": 1}) {
		t.Error("scalarEqual should compare composite values with DeepEqual")
	}
	if _, ok := numericValue("not-a-number"); ok {
		t.Error("numericValue(string) should be false")
	}
	if _, ok := numericValue(json.Number("bad")); ok {
		t.Error("numericValue(invalid json.Number) should be false")
	}
}

func TestNumbersCompareExactly(t *testing.T) {
	t.Parallel()

	tests := []struct {
		left, right any
		want        bool
	}{
		{json.Number("9007199254740993"), json.Number("9007199254740992"), false},
		{json.Number("9007199254740993"), json.Number("9007199254740993"), true},
		{json.Number("1.0"), json.Number("1"), true},
		{json.Number("1e3"), 1000, true},
		{json.Number("0.1"), 0.1, true},
		{json.Number("1"), "1", false},
	}
	for _, tt := range tests {
		if got := scalarEqual(tt.left, tt.right); got != tt.want {
			t.Errorf("scalarEqual(%v, %v) = %v, want %v", tt.left, tt.right, got, tt.want)
		}
	}
}

func TestNumericConditionOperators(t *testing.T) {
	t.Parallel()
	agent := Agent{Attributes: map[string]any{"limit": json.Number("9007199254740993")}}
	tests := []struct {
		name      string
		condition Condition
		arguments map[string]any
		want      bool
	}{
		{"greater constant", Condition{Attribute: "arguments.x", Operator: "greaterThan", Value: json.Number("-2.1")}, map[string]any{"x": json.Number("-2.0")}, true},
		{"less constant", Condition{Attribute: "arguments.x", Operator: "lessThan", Value: 1.1}, map[string]any{"x": 1}, true},
		{"greater equal", Condition{Attribute: "arguments.x", Operator: "greaterThan", Value: json.Number("1.0")}, map[string]any{"x": 1}, false},
		{"less equal", Condition{Attribute: "arguments.x", Operator: "lessThan", Value: json.Number("-1.0")}, map[string]any{"x": -1}, false},
		{"greater false", Condition{Attribute: "arguments.x", Operator: "greaterThan", Value: -1}, map[string]any{"x": -2}, false},
		{"less false", Condition{Attribute: "arguments.x", Operator: "lessThan", Value: -2}, map[string]any{"x": -1}, false},
		{"greater valueFrom exact", Condition{Attribute: "agent.attributes.limit", Operator: "greaterThan", ValueFrom: "arguments.nested.x"}, map[string]any{"nested": map[string]any{"x": json.Number("9007199254740992")}}, true},
		{"less valueFrom", Condition{Attribute: "arguments.x", Operator: "lessThan", ValueFrom: "arguments.y"}, map[string]any{"x": -0.2, "y": -0.1}, true},
		{"missing left", Condition{Attribute: "arguments.x", Operator: "lessThan", Value: 2}, nil, false},
		{"missing right", Condition{Attribute: "arguments.x", Operator: "greaterThan", ValueFrom: "arguments.y"}, map[string]any{"x": 1}, false},
		{"text left", Condition{Attribute: "arguments.x", Operator: "lessThan", Value: 2}, map[string]any{"x": "1"}, false},
		{"text right", Condition{Attribute: "arguments.x", Operator: "greaterThan", ValueFrom: "arguments.y"}, map[string]any{"x": 2, "y": "1"}, false},
		{"bool right", Condition{Attribute: "arguments.x", Operator: "greaterThan", ValueFrom: "arguments.y"}, map[string]any{"x": 2, "y": true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := evalCondition(tt.condition, agent, tt.arguments); got != tt.want {
				t.Errorf("evalCondition() = %v, want %v", got, tt.want)
			}
		})
	}
}
