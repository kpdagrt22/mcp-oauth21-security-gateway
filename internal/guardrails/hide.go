package guardrails

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// HideRule names a field that an agent does not get in the result of a tool.
type HideRule struct {
	// Field is the name, or also the names of the objects around it: customer.email.
	// It counts wherever it is in the result, because the same data comes in different
	// forms. Structured content, for example, is often wrapped in another object.
	Field    string
	Strategy string // remove, mask or hash
}

// Hidden says what HideInResponse did.
type Hidden struct {
	Fields int
	// Withheld is the reason why the agent gets nothing of the result. Otherwise, it
	// is empty.
	Withheld string
}

// Reasons to withhold a result.
const (
	withheldNotJSON = "result_not_json" // text without fields, or damaged JSON
	withheldNotText = "result_not_text" // for example an image
	withheldError   = "error_text"
)

const (
	withheldResultText = "The tool has run, but the gateway withheld its result. The policy hides some fields of it, and the gateway could not find them, because the result is not JSON. Calling the tool again does not help."
	withheldErrorText  = "The MCP server returned an error. The gateway withheld its text, because the policy hides some fields of this tool."
)

// errWithheld wraps a reason.
type errWithheld string

func (e errWithheld) Error() string { return "guardrails: withheld: " + string(e) }

// HideInResponse applies the rules to the response to a tool call. It looks for the
// fields in structured content, and in text that is JSON. Any other text could have the
// data anywhere, so the agent then gets an error instead of the result.
func (r *Redactor) HideInResponse(body []byte, rules []HideRule) ([]byte, Hidden, error) {
	decoded, err := DecodeUnambiguousJSON(body)
	if err != nil {
		return nil, Hidden{}, fmt.Errorf("guardrails: decode response: %w", err)
	}
	response, _ := decoded.(map[string]any)
	if err := requireSpelling(response, "result", "error"); err != nil {
		return nil, Hidden{}, err
	}
	h := &hider{hashKey: r.hashKey}
	for _, rule := range rules {
		h.rules = append(h.rules, hidePath{names: strings.Split(rule.Field, "."), strategy: rule.Strategy})
	}

	var hidden Hidden
	if result, ok := response["result"].(map[string]any); ok {
		var reason errWithheld
		if err := h.result(result); errors.As(err, &reason) {
			hidden.Withheld = string(reason)
			notice := map[string]any{"content": []any{map[string]any{"type": "text", "text": withheldResultText}}, "isError": true}
			if _, ok := result["resultType"]; ok { // in the newer protocol
				notice["resultType"] = "complete"
			}
			response["result"] = notice
		} else if err != nil {
			return nil, Hidden{}, err
		}
	} else if failure, ok := response["error"].(map[string]any); ok {
		hidden.Withheld = withheldError
		failure["message"] = withheldErrorText
		if data, ok := failure["data"]; ok {
			if failure["data"], err = h.walk(data); err != nil {
				delete(failure, "data")
			}
		}
	} else {
		return nil, Hidden{}, errors.New("guardrails: the response has neither a result nor an error")
	}
	if hidden.Withheld == "" {
		hidden.Fields = h.hidden
	}
	filtered, err := encodeJSON(response)
	return []byte(filtered), hidden, err
}

type hidePath struct {
	names    []string
	strategy string
}

type hider struct {
	rules   []hidePath
	hashKey []byte
	hidden  int
}

func (h *hider) result(result map[string]any) error {
	if err := requireSpelling(result, "content", "structuredContent"); err != nil {
		return err
	}
	if content, ok := result["content"]; ok {
		blocks, ok := content.([]any)
		if !ok {
			return errors.New("guardrails: the content of the result is not a list")
		}
		for _, block := range blocks {
			if err := h.block(block); err != nil {
				return err
			}
		}
	}
	return h.members(result, "content")
}

// block handles one part of the content.
func (h *hider) block(value any) error {
	block, _ := value.(map[string]any)
	if err := requireSpelling(block, "type", "resource"); err != nil {
		return err
	}
	switch block["type"] {
	case "text":
		return h.text(block)
	case "resource":
		resource, _ := block["resource"].(map[string]any)
		if err := h.text(resource); err != nil {
			return err
		}
		return h.members(block, "resource")
	case "resource_link": // an address, and not the data
		return h.members(block)
	default:
		return errWithheld(withheldNotText)
	}
}

// text handles an object with a text that has to be JSON.
func (h *hider) text(object map[string]any) error {
	if err := requireSpelling(object, "text", "blob"); err != nil {
		return err
	}
	text, ok := object["text"].(string)
	if _, binary := object["blob"]; binary || !ok {
		return errWithheld(withheldNotText)
	}
	value, ok, err := h.parse(text)
	if err != nil {
		return err
	}
	if !ok {
		return errWithheld(withheldNotJSON)
	}
	before := h.hidden
	if value, err = h.walk(value); err != nil {
		return err
	}
	if h.hidden > before {
		if object["text"], err = encodeJSON(value); err != nil {
			return err
		}
	}
	return h.members(object, "text")
}

// requireSpelling refuses these names in another letter case, such as Content. Some
// clients ignore the case, and would read a second result that the gateway did not filter.
func requireSpelling(object map[string]any, names ...string) error {
	for key := range object {
		for _, name := range names {
			if key != name && strings.EqualFold(key, name) {
				return fmt.Errorf("guardrails: the response has %q instead of %q", key, name)
			}
		}
	}
	return nil
}

// members handles the values in an object of the protocol. The names of its own members
// are not fields of the data.
func (h *hider) members(object map[string]any, except ...string) error {
	for key, value := range object {
		if len(except) > 0 && key == except[0] {
			continue
		}
		var err error
		if object[key], err = h.walk(value); err != nil {
			return err
		}
	}
	return nil
}

// walk applies all rules to value, and to everything in it.
func (h *hider) walk(value any) (any, error) {
	switch typed := value.(type) {
	case map[string]any:
		for _, rule := range h.rules {
			if _, err := h.apply(typed, rule.names, rule.strategy); err != nil {
				return nil, err
			}
		}
		return typed, h.members(typed)
	case []any:
		for i, child := range typed {
			var err error
			if typed[i], err = h.walk(child); err != nil {
				return nil, err
			}
		}
	case string:
		return h.inside(typed, h.walk)
	}
	return value, nil
}

// apply hides the field at the end of the names. Lists do not count as a step.
func (h *hider) apply(value any, names []string, strategy string) (any, error) {
	switch typed := value.(type) {
	case map[string]any:
		child, ok := typed[names[0]]
		if !ok {
			return value, nil
		}
		if len(names) > 1 {
			var err error
			typed[names[0]], err = h.apply(child, names[1:], strategy)
			return typed, err
		}
		h.hidden++
		switch strategy {
		case "mask":
			typed[names[0]] = maskForAgent(child)
		case "hash":
			typed[names[0]] = hashValue(h.hashKey, child)
		default:
			delete(typed, names[0])
		}
	case []any:
		for i, child := range typed {
			var err error
			if typed[i], err = h.apply(child, names, strategy); err != nil {
				return nil, err
			}
		}
	case string:
		return h.inside(typed, func(value any) (any, error) { return h.apply(value, names, strategy) })
	}
	return value, nil
}

// inside changes the JSON in a text. Without a hidden field, the text stays as it is.
func (h *hider) inside(text string, change func(any) (any, error)) (any, error) {
	value, ok, err := h.parse(text)
	if err != nil || !ok {
		return text, err
	}
	before := h.hidden
	if value, err = change(value); err != nil || h.hidden == before {
		return text, err
	}
	return encodeJSON(value)
}

// maskForAgent leaves the last four characters of a long value, so that an agent can
// tell two cards apart. Of a short value, four characters would be too much.
func maskForAgent(value any) string {
	switch value.(type) {
	case string, json.Number:
		if text := fmt.Sprint(value); len([]rune(text)) >= 12 {
			return maskValue(text)
		}
	}
	return "****"
}

// parse decodes text if it is a JSON object or list. A text that only looks like one,
// and that seems to have a hidden field, is not safe.
func (h *hider) parse(text string) (value any, ok bool, err error) {
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return nil, false, nil
	}
	value, err = DecodeUnambiguousJSON([]byte(trimmed))
	if err == nil {
		return value, true, nil
	}
	for _, rule := range h.rules {
		name := regexp.QuoteMeta(rule.names[len(rule.names)-1])
		if regexp.MustCompile(name + `[\\"']*\s*[:=]`).MatchString(trimmed) {
			return nil, false, errWithheld(withheldNotJSON)
		}
	}
	return nil, false, nil
}

func encodeJSON(value any) (string, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return "", fmt.Errorf("guardrails: encode JSON: %w", err)
	}
	return strings.TrimSuffix(out.String(), "\n"), nil
}
