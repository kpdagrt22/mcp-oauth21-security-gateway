package policy

import (
	"encoding/json"
	"fmt"
	"math/big"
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
	case "equals", "notEquals", "greaterThan", "lessThan":
		var right any
		if condition.ValueFrom != "" {
			right, ok = resolveArgumentPath(condition.ValueFrom, arguments)
		} else {
			right, ok = condition.Value, condition.Value != nil
		}
		if !ok {
			return false
		}
		if condition.Operator == "greaterThan" || condition.Operator == "lessThan" {
			leftNumber, leftOK := numericValue(left)
			rightNumber, rightOK := numericValue(right)
			if !leftOK || !rightOK {
				return false
			}
			comparison := leftNumber.Cmp(rightNumber)
			if condition.Operator == "greaterThan" {
				return comparison > 0
			}
			return comparison < 0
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

// conditionOutcomes reports whether the condition can match, and whether it can
// fail to match, when the arguments are not known.
func conditionOutcomes(condition Condition, agent Agent) (canMatch, canMiss bool) {
	switch {
	case len(condition.All) > 0:
		canMatch = true
		for _, child := range condition.All {
			childMatch, childMiss := conditionOutcomes(child, agent)
			canMatch = canMatch && childMatch
			canMiss = canMiss || childMiss
		}
		return canMatch, canMiss
	case len(condition.Any) > 0:
		canMiss = true
		for _, child := range condition.Any {
			childMatch, childMiss := conditionOutcomes(child, agent)
			canMatch = canMatch || childMatch
			canMiss = canMiss && childMiss
		}
		return canMatch, canMiss
	case strings.HasPrefix(condition.Attribute, "arguments."):
		return true, true
	}
	if _, ok := resolveSelector(condition.Attribute, agent, nil); ok && condition.ValueFrom != "" {
		return true, true
	}
	matches := evalCondition(condition, agent, nil)
	return matches, !matches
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
		return ok && leftNumber.Cmp(rightNumber) == 0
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

// numericValue converts any JSON or Go number without losing digits.
func numericValue(value any) (*big.Rat, bool) {
	switch typed := value.(type) {
	case json.Number:
		return new(big.Rat).SetString(typed.String())
	case float32, float64, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return new(big.Rat).SetString(fmt.Sprint(typed))
	default:
		return nil, false
	}
}
