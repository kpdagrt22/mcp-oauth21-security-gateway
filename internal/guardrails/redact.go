package guardrails

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// RedactionRule mirrors a policy-declared argument redaction rule.
type RedactionRule struct {
	Argument string `json:"argument"`
	Strategy string `json:"strategy"`
}

// Redactor scrubs PII and applies policy-declared argument redaction to copies
// of data intended for audit traces and logs. It never mutates its input.
type Redactor struct {
	hashKey []byte
}

// NewRedactor creates a redactor with a keyed hash secret for the policy "hash"
// strategy. The key must be at least 16 bytes.
func NewRedactor(hashKey []byte) (*Redactor, error) {
	if len(hashKey) < 16 {
		return nil, errors.New("guardrails: redaction hash key must be at least 16 bytes")
	}
	keyCopy := make([]byte, len(hashKey))
	copy(keyCopy, hashKey)
	return &Redactor{hashKey: keyCopy}, nil
}

type scrubPattern struct {
	replacement string
	pattern     *regexp.Regexp
}

var piiPatterns = []scrubPattern{
	{
		replacement: "[REDACTED:email]",
		pattern:     regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b`),
	},
	{
		replacement: "Bearer [REDACTED:token]",
		pattern:     regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b`),
	},
	{
		replacement: "[REDACTED:token]",
		pattern:     regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
	},
	{
		replacement: "[REDACTED:secret]",
		pattern:     regexp.MustCompile(`(?i)\b(?:api[_-]?key|apikey|secret|access[_-]?token|refresh[_-]?token|client[_-]?secret)\s*[:=]\s*["']?[A-Za-z0-9._\-]{8,}["']?`),
	},
	{
		replacement: "[REDACTED:secret]",
		pattern:     regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b`),
	},
	{
		replacement: "[REDACTED:government_id]",
		pattern:     regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
	},
	{
		replacement: "[REDACTED:card]",
		pattern:     regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`),
	},
	{
		replacement: "[REDACTED:government_id]",
		pattern:     regexp.MustCompile(`\b\d{4}\s\d{4}\s\d{4}\b`),
	},
	{
		replacement: "[REDACTED:government_id]",
		pattern:     regexp.MustCompile(`\b[A-Z]{1,2}\d{7,9}\b`),
	},
	{
		replacement: "[REDACTED:phone]",
		pattern:     regexp.MustCompile(`(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}\b`),
	},
	{
		replacement: "[REDACTED:phone]",
		pattern:     regexp.MustCompile(`\+\d{1,3}[\s.-]?\d{6,14}\b`),
	},
}

// ScrubString removes sensitive patterns from a single string.
func (r *Redactor) ScrubString(value string) string {
	out := value
	for _, item := range piiPatterns {
		out = item.pattern.ReplaceAllString(out, item.replacement)
	}
	return out
}

// Scrub returns a deep copy of value with secret/PII patterns removed from
// strings.
func (r *Redactor) Scrub(value any) any {
	switch typed := value.(type) {
	case string:
		return r.ScrubString(typed)
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			out[key] = r.Scrub(child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, child := range typed {
			out[index] = r.Scrub(child)
		}
		return out
	default:
		return value
	}
}

// RedactArguments returns a scrubbed deep copy of MCP tool arguments after
// applying policy-declared argument paths. The original map is not mutated.
func (r *Redactor) RedactArguments(arguments map[string]any, rules []RedactionRule) map[string]any {
	copyMap, _ := deepCopy(arguments).(map[string]any)
	if copyMap == nil {
		copyMap = map[string]any{}
	}
	for _, rule := range rules {
		r.applyPolicyRule(copyMap, rule)
	}
	scrubbed, _ := r.Scrub(copyMap).(map[string]any)
	if scrubbed == nil {
		return map[string]any{}
	}
	return scrubbed
}

func (r *Redactor) applyPolicyRule(arguments map[string]any, rule RedactionRule) {
	path := strings.TrimPrefix(rule.Argument, "arguments.")
	if path == rule.Argument || path == "" {
		return
	}
	r.applyPath(arguments, strings.Split(path, "."), rule.Strategy)
}

// Lists do not consume a path segment: apply the same remaining path to
// every element, including elements that are lists themselves.
func (r *Redactor) applyPath(current any, segments []string, strategy string) {
	switch object := current.(type) {
	case []any:
		for _, child := range object {
			r.applyPath(child, segments, strategy)
		}
	case map[string]any:
		value, exists := object[segments[0]]
		if !exists {
			return
		}
		if len(segments) > 1 {
			r.applyPath(value, segments[1:], strategy)
			return
		}
		switch strategy {
		case "remove":
			delete(object, segments[0])
		case "mask":
			object[segments[0]] = maskValue(value)
		case "hash":
			object[segments[0]] = hashValue(r.hashKey, value)
		}
	}
}

func maskValue(value any) string {
	text := stringify(value)
	runes := []rune(text)
	if len(runes) <= 4 {
		return "****"
	}
	return "****" + string(runes[len(runes)-4:])
}

func stringify(value any) string {
	if text, ok := value.(string); ok {
		return text
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	return string(encoded)
}

func hashValue(key []byte, value any) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(stringify(value)))
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}

func deepCopy(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			out[key] = deepCopy(child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, child := range typed {
			out[index] = deepCopy(child)
		}
		return out
	default:
		return value
	}
}
