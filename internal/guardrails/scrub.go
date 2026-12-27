package guardrails

import (
	"regexp"
	"strings"
)

// scrubPattern finds one kind of sensitive text. A regular expression is slow, and most of
// a tool result cannot contain anything sensitive. So it only sees the parts that can.
type scrubPattern struct {
	replacement string
	pattern     *regexp.Regexp
	// chars are the bytes that a match can consist of. More than necessary are fine.
	chars byteSet
	// possible is quick, and reports whether such a part can have a match.
	possible func(part string) bool
}

type byteSet [256]bool

const (
	digits  = "0123456789"
	upper   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	letters = upper + "abcdefghijklmnopqrstuvwxyz"
	spaces  = "\t\n\f\r "
)

// charsOf returns a set with these characters.
func charsOf(chars ...string) byteSet {
	var set byteSet
	for _, char := range []byte(strings.Join(chars, "")) {
		set[char] = true
	}
	return set
}

// ignoringCase is for patterns with (?i). There, "k" and "s" also match two letters outside
// of ASCII, so every byte of those counts.
func ignoringCase(chars ...string) byteSet {
	set := charsOf(chars...)
	for char := 0x80; char < len(set); char++ {
		set[char] = true
	}
	return set
}

var piiPatterns = []scrubPattern{
	{
		replacement: "[REDACTED:email]",
		pattern:     regexp.MustCompile(`(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b`),
		chars:       ignoringCase(letters, digits, "._%+-@"),
		possible:    func(part string) bool { return strings.Contains(part, "@") },
	},
	{
		replacement: "Bearer [REDACTED:token]",
		pattern:     regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}\b`),
		chars:       ignoringCase(letters, digits, "._~+/=-", spaces),
		possible:    func(part string) bool { return containsFold(part, "bearer") },
	},
	{
		replacement: "[REDACTED:token]",
		pattern:     regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
		chars:       charsOf(letters, digits, "_-."),
		possible:    func(part string) bool { return strings.Contains(part, "eyJ") },
	},
	{
		replacement: "[REDACTED:secret]",
		pattern:     regexp.MustCompile(`(?i)\b(?:api[_-]?key|apikey|secret|access[_-]?token|refresh[_-]?token|client[_-]?secret)\s*[:=]\s*["']?[A-Za-z0-9._\-]{8,}["']?`),
		chars:       ignoringCase(letters, digits, "._-:=\"'", spaces),
		possible:    func(part string) bool { return strings.ContainsAny(part, ":=") && containsSecretName(part) },
	},
	{
		replacement: "[REDACTED:secret]",
		pattern:     regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b`),
		chars:       charsOf(letters, digits, "_-"),
		possible: func(part string) bool {
			return strings.Contains(part, "sk-") || strings.Contains(part, "gh") || strings.Contains(part, "AKIA") || strings.Contains(part, "xox")
		},
	},
	{
		replacement: "[REDACTED:government_id]",
		pattern:     regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
		chars:       charsOf(digits, "-"),
		possible:    hasDigits(9),
	},
	{
		replacement: "[REDACTED:card]",
		pattern:     regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`),
		chars:       charsOf(digits, " -"),
		possible:    hasDigits(13),
	},
	{
		replacement: "[REDACTED:government_id]",
		pattern:     regexp.MustCompile(`\b\d{4}\s\d{4}\s\d{4}\b`),
		chars:       charsOf(digits, spaces),
		possible:    hasDigits(12),
	},
	{
		replacement: "[REDACTED:government_id]",
		pattern:     regexp.MustCompile(`\b[A-Z]{1,2}\d{7,9}\b`),
		chars:       charsOf(digits, upper),
		possible:    hasDigits(7),
	},
	{
		replacement: "[REDACTED:phone]",
		pattern:     regexp.MustCompile(`(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}\b`),
		chars:       charsOf(digits, spaces, ".-+()"),
		possible:    hasDigits(10),
	},
	{
		replacement: "[REDACTED:phone]",
		pattern:     regexp.MustCompile(`\+\d{1,3}[\s.-]?\d{6,14}\b`),
		chars:       charsOf(digits, spaces, ".-+"),
		possible:    hasDigits(7),
	},
}

func hasDigits(atLeast int) func(string) bool {
	return func(part string) bool {
		found := 0
		for i := 0; i < len(part) && found < atLeast; i++ {
			if '0' <= part[i] && part[i] <= '9' {
				found++
			}
		}
		return found == atLeast
	}
}

// containsSecretName reports whether one of the names in the pattern can be there. The last
// two are the letters that (?i) treats like s and k.
func containsSecretName(part string) bool {
	return containsFold(part, "key") || containsFold(part, "secret") || containsFold(part, "token") ||
		strings.Contains(part, "\u017f") || strings.Contains(part, "\u212a")
}

// containsFold expects a word of lower-case ASCII letters.
func containsFold(text, word string) bool {
	for i := 0; i+len(word) <= len(text); i++ {
		if text[i]|0x20 == word[0] && strings.EqualFold(text[i:i+len(word)], word) {
			return true
		}
	}
	return false
}

// replaceIn does the same as pattern.ReplaceAllString.
func (p *scrubPattern) replaceIn(text string) string {
	if !p.possible(text) {
		return text
	}
	var out strings.Builder
	copied := 0
	for start := 0; start < len(text); start++ {
		if !p.chars[text[start]] {
			continue
		}
		end := start + 1
		for end < len(text) && p.chars[text[end]] {
			end++
		}
		if p.possible(text[start:end]) {
			// The next byte on each side decides whether a word ends there. It cannot be
			// a part of a match, so it is still there afterwards.
			from, to := max(start-1, 0), min(end+1, len(text))
			replaced := p.pattern.ReplaceAllString(text[from:to], p.replacement)
			_, _ = out.WriteString(text[copied:start])
			_, _ = out.WriteString(replaced[start-from : len(replaced)-(to-end)])
			copied = end
		}
		start = end
	}
	if copied == 0 {
		return text
	}
	_, _ = out.WriteString(text[copied:])
	return out.String()
}
