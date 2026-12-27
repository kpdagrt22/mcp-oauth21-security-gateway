package guardrails

import (
	"math/rand/v2"
	"strings"
	"testing"
)

// scrubSlowly shows the whole text to each pattern. ScrubString must find the same.
func scrubSlowly(text string) string {
	for _, item := range piiPatterns {
		text = item.pattern.ReplaceAllString(text, item.replacement)
	}
	return text
}

// scrubParts are sensitive texts, almost sensitive ones, and what can be between them.
var scrubParts = []string{
	"alice@example.com", "a@b.co", "@", "@@", "x@y", "a.b-c+d%e_f@g-h.example.museum", "ſk@ſk.ſk", "K@example.K\u212a",
	"Bearer abcdefgh12345678", "bEARER\t\n a.b~c+d/e=f-g", "bearer", "Bearer short",
	"eyJhbGciOiJF.eyJzdWIiOiJh.c2lnbmF0dXJl", "eyJ", "eyJhbGciOiJF.eyJzdWIiOiJh",
	"api_key=supersecretvalue123", "API-KEY : 'supersecretvalue123'", "apikey=\"abcdefgh\"", "\u017fecret=abcdefgh", "api_\u212aey: abcdefgh", "client secret: x", "refresh-token=12345678",
	"sk-abcdefghijklmnop", "ghp_abcdefghijklmnopqrst", "AKIA" + "ABCDEFGHIJKLMNOP", "xoxb-1234567890", "ghx_", "sk-",
	"123-45-6789", "4111 1111 1111 1111", "4111-1111-1111-1111", "1234 5678 9012", "1234\t5678\n9012", "A12345678", "AB1234567", "ABC1234567",
	"+1 415-555-2671", "(415) 555-2671", "415.555.2671", "+4915112345678", "+1", "2026-12-27T05:21:46Z", "0.4.1", "1798346653",
	" ", "  ", "\n", "-", ".", ",", ":", "=", "_", "+", "(", ")", "\"", "'", "/", "[", "]", "a", "Z", "k", "s", "0", "7", "é", "ü1", "日本", "\u212a", "\u017f", "\xff", "\xc5",
	"The customer cannot sign in since the update.", "Ticket T-1042 is OPEN",
}

func TestScrubFindsTheSameInParts(t *testing.T) {
	t.Parallel()
	redactor, err := NewRedactor(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // The same texts each time.
	changed := 0
	for range 200_000 {
		var text strings.Builder
		for range random.IntN(9) {
			part := scrubParts[random.IntN(len(scrubParts))]
			if random.IntN(4) == 0 {
				part = part[random.IntN(len(part)+1):]
			}
			text.WriteString(part)
		}
		want := scrubSlowly(text.String())
		if got := redactor.ScrubString(text.String()); got != want {
			t.Fatalf("ScrubString(%q)\n = %q\nwant %q", text.String(), got, want)
		}
		if want != text.String() {
			changed++
		}
	}
	if changed < 50_000 {
		t.Errorf("only %d texts had something to scrub", changed)
	}
}

func FuzzScrubFindsTheSame(f *testing.F) {
	redactor, err := NewRedactor(make([]byte, 32))
	if err != nil {
		f.Fatal(err)
	}
	for _, part := range scrubParts {
		f.Add(part)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if got, want := redactor.ScrubString(text), scrubSlowly(text); got != want {
			t.Fatalf("ScrubString(%q)\n = %q\nwant %q", text, got, want)
		}
	})
}

// TestScrubPatternsKnowTheirCharacters finds a match that has a character which is not in
// chars, because ScrubString would miss it.
func TestScrubPatternsKnowTheirCharacters(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewPCG(3, 4)) //nolint:gosec // The same texts each time.
	for i := range piiPatterns {
		pattern, matches := &piiPatterns[i], 0
		for range 100_000 {
			var text strings.Builder
			for range 1 + random.IntN(4) {
				text.WriteString(scrubParts[random.IntN(len(scrubParts))])
			}
			for _, match := range pattern.pattern.FindAllString(text.String(), -1) {
				matches++
				if !pattern.possible(match) {
					t.Fatalf("%s: possible(%q) = false", pattern.pattern, match)
				}
				for _, char := range []byte(match) {
					if !pattern.chars[char] {
						t.Fatalf("%s: %q has %q, which is not in chars", pattern.pattern, match, char)
					}
				}
			}
		}
		if matches == 0 {
			t.Errorf("%s: no match", pattern.pattern)
		}
	}
}

func BenchmarkScrub(b *testing.B) {
	redactor, err := NewRedactor(make([]byte, 32))
	if err != nil {
		b.Fatal(err)
	}
	const prose = "Ticket T-1042 (2026-12-27 05:21): The customer cannot sign in since the update to 0.4.1, see https://example.com/t/1042?page=2. "
	for name, text := range map[string]string{
		"2 KB of text":      strings.Repeat(prose, 16),
		"with an address":   strings.Repeat(prose, 16) + "alice@example.com, +1 415-555-2671",
		"1 MB of text":      strings.Repeat(prose, 8192),
		"1 MB of addresses": strings.Repeat("alice@example.com 4111 1111 1111 1111\n", 27594),
	} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			for b.Loop() {
				redactor.ScrubString(text)
			}
		})
		b.Run(name+", slowly", func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			for b.Loop() {
				scrubSlowly(text)
			}
		})
	}
}
