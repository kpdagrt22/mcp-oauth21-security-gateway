package policy

import (
	"encoding/json"
	"reflect"
	"strings"
)

func evalCondition(condition Condition, agent Agent, arguments map[string]any) bool {
	if len(condition.All) > 0 {
		for _, child := range condition.All {
			if !evalCondition(child, agent, arguments) {
				return false
			}
		}
		return true
	}
	if len(condition.Any) > 0 {
		for _, child := range condition.Any {
			if evalCondition(child, agent, arguments) {
				return true
			}
		}
		return false
	}

	left, ok := resolveSelector(condition.Attribute, agent, arguments)
	if !ok {
		return false
	}

	switch condition.Operator {
	case "equals", "notEquals":
		var right any
		if condition.ValueFrom != "" {
			right, ok = resolveArgumentPath(condition.ValueFrom, arguments)
		} else {
			right, ok = condition.Value, condition.Value != nil
		}
		if !ok {
			return false
		}
		equal := scalarEqual(left, right)
		if condition.Operator == "equals" {
			return equal
		}
		return !equal
	case "in", "notIn":
		values, ok := condition.Value.([]any)
		if !ok {
			return false
		}
		found := false
		for _, candidate := range values {
			if scalarEqual(left, candidate) {
				found = true
				break
			}
		}
		if condition.Operator == "in" {
			return found
		}
		return !found
	default:
		return false
	}
}

func resolveSelector(selector string, agent Agent, arguments map[string]any) (any, bool) {
	switch {
	case strings.HasPrefix(selector, "agent.attributes."):
		name := strings.TrimPrefix(selector, "agent.attributes.")
		if name == "" || agent.Attributes == nil {
			return nil, false
		}
		value, ok := agent.Attributes[name]
		if !ok || value == nil {
			return nil, false
		}
		return value, true
	case strings.HasPrefix(selector, "arguments."):
		return resolveArgumentPath(selector, arguments)
	default:
		return nil, false
	}
}

func resolveArgumentPath(path string, arguments map[string]any) (any, bool) {
	if !strings.HasPrefix(path, "arguments.") || arguments == nil {
		return nil, false
	}
	segments := strings.Split(strings.TrimPrefix(path, "arguments."), ".")
	var current any = arguments
	for _, segment := range segments {
		object, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		value, exists := object[segment]
		if !exists || value == nil {
			return nil, false
		}
		current = value
	}
	return current, true
}

func scalarEqual(left, right any) bool {
	if left == nil || right == nil {
		return false
	}
	if leftNumber, ok := numericValue(left); ok {
		rightNumber, ok := numericValue(right)
		return ok && leftNumber == rightNumber
	}
	switch l := left.(type) {
	case string:
		r, ok := right.(string)
		return ok && l == r
	case bool:
		r, ok := right.(bool)
		return ok && l == r
	default:
		return reflect.DeepEqual(left, right)
	}
}

func numericValue(value any) (float64, bool) {
	switch typed := value.(type) {
	case float64:
		return typed, true
	case float32:
		return float64(typed), true
	case int:
		return float64(typed), true
	case int8:
		return float64(typed), true
	case int16:
		return float64(typed), true
	case int32:
		return float64(typed), true
	case int64:
		return float64(typed), true
	case uint:
		return float64(typed), true
	case uint8:
		return float64(typed), true
	case uint16:
		return float64(typed), true
	case uint32:
		return float64(typed), true
	case uint64:
		return float64(typed), true
	case json.Number:
		parsed, err := typed.Float64()
		return parsed, err == nil
	default:
		return 0, false
	}
}
