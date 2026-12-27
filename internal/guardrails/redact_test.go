package guardrails

import (
	"reflect"
	"strings"
	"testing"
)

func TestRedactorScrubsPIIAndSecrets(t *testing.T) {
	t.Parallel()

	redactor, err := NewRedactor([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewRedactor() error = %v", err)
	}

	jwtFixture := strings.Join([]string{
		"eyJhbGciOiJFZERTQSJ9",
		"eyJzdWIiOiJhZ2VudDoxIn0",
		"c2lnbmF0dXJlMTIzNDU",
	}, ".")
	awsKeyFixture := "AKIA" + "ABCDEFGHIJKLMNOP"

	tests := []struct {
		name        string
		input       string
		replacement string
	}{
		{name: "email", input: "contact alice@example.com now", replacement: "[REDACTED:email]"},
		{name: "bearer token", input: "Authorization: Bearer abcdefgh12345678", replacement: "Bearer [REDACTED:token]"},
		{name: "JWT", input: "token " + jwtFixture, replacement: "[REDACTED:token]"},
		{name: "API key assignment", input: `api_key="supersecretvalue123"`, replacement: "[REDACTED:secret]"},
		{name: "known key prefix", input: "key " + awsKeyFixture, replacement: "[REDACTED:secret]"},
		{name: "SSN", input: "ssn 123-45-6789", replacement: "[REDACTED:government_id]"},
		{name: "grouped government id", input: "id 1234 5678 9012", replacement: "[REDACTED:government_id]"},
		{name: "passport-like id", input: "passport A12345678", replacement: "[REDACTED:government_id]"},
		{name: "credit card", input: "card 4111 1111 1111 1111", replacement: "[REDACTED:card]"},
		{name: "phone", input: "call +1 415-555-2671", replacement: "[REDACTED:phone]"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got := redactor.ScrubString(test.input)
			if !strings.Contains(got, test.replacement) {
				t.Errorf("ScrubString(%q) = %q, want replacement %q", test.input, got, test.replacement)
			}
			if got == test.input {
				t.Errorf("ScrubString(%q) did not change input", test.input)
			}
		})
	}

	clean := "ordinary support ticket text"
	if got := redactor.ScrubString(clean); got != clean {
		t.Errorf("ScrubString(clean) = %q, want %q", got, clean)
	}
}

func TestScrubDeepCopiesAndDoesNotMutateInput(t *testing.T) {
	t.Parallel()

	redactor, err := NewRedactor([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewRedactor() error = %v", err)
	}
	original := map[string]any{
		"email": "alice@example.com",
		"nested": map[string]any{
			"phone": "+1 415-555-2671",
			"list":  []any{"bob@example.com", 42, true},
		},
	}
	scrubbed, ok := redactor.Scrub(original).(map[string]any)
	if !ok {
		t.Fatal("Scrub() did not return map[string]any")
	}
	if original["email"] != "alice@example.com" {
		t.Fatal("Scrub mutated original map")
	}
	if scrubbed["email"] != "[REDACTED:email]" {
		t.Errorf("scrubbed email = %v", scrubbed["email"])
	}
	nested := scrubbed["nested"].(map[string]any)
	list := nested["list"].([]any)
	if list[0] != "[REDACTED:email]" || list[1] != float64(42) && list[1] != 42 {
		t.Errorf("scrubbed list = %+v", list)
	}
}

func TestRedactArgumentsPolicyStrategies(t *testing.T) {
	t.Parallel()

	redactorA, err := NewRedactor([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewRedactor() error = %v", err)
	}
	redactorB, err := NewRedactor([]byte("fedcba9876543210fedcba9876543210"))
	if err != nil {
		t.Fatalf("NewRedactor(B) error = %v", err)
	}

	arguments := map[string]any{
		"tenant": "acme",
		"customer": map[string]any{
			"email": "alice@example.com",
			"phone": "+1 415-555-2671",
			"ssn":   "123-45-6789",
		},
		"internal_notes": "secret note",
		"card":           map[string]any{"number": "4111 1111 1111 1111"},
	}
	rules := []RedactionRule{
		{Argument: "arguments.customer.email", Strategy: "mask"},
		{Argument: "arguments.customer.phone", Strategy: "hash"},
		{Argument: "arguments.internal_notes", Strategy: "remove"},
		{Argument: "arguments.customer.ssn", Strategy: "mask"},
		{Argument: "arguments.missing.path", Strategy: "remove"},
		{Argument: "malformed", Strategy: "remove"},
	}

	got := redactorA.RedactArguments(arguments, rules)
	customer := got["customer"].(map[string]any)
	if customer["email"] != "****.com" {
		t.Errorf("masked email = %v, want ****.com", customer["email"])
	}
	hashA, ok := customer["phone"].(string)
	if !ok || !strings.HasPrefix(hashA, "hmac-sha256:") {
		t.Fatalf("hashed phone = %v, want hmac-sha256 prefix", customer["phone"])
	}
	if strings.Contains(hashA, "415") {
		t.Fatalf("hashed value leaks raw phone: %q", hashA)
	}
	if customer["ssn"] != "****6789" {
		t.Errorf("masked ssn = %v, want ****6789", customer["ssn"])
	}
	if _, exists := got["internal_notes"]; exists {
		t.Error("remove strategy left internal_notes present")
	}
	if got["tenant"] != "acme" {
		t.Errorf("tenant = %v, want acme", got["tenant"])
	}
	if card := got["card"].(map[string]any); card["number"] == "4111 1111 1111 1111" || !strings.Contains(card["number"].(string), "[REDACTED:card]") {
		t.Errorf("raw credit card number was not scrubbed: %v", card["number"])
	}
	if originalCustomer := arguments["customer"].(map[string]any); originalCustomer["email"] != "alice@example.com" {
		t.Fatal("RedactArguments mutated original arguments")
	}
	if arguments["internal_notes"] != "secret note" {
		t.Fatal("RedactArguments removed key from original arguments")
	}

	hashedB := redactorB.RedactArguments(map[string]any{
		"customer": map[string]any{"phone": "+1 415-555-2671"},
	}, []RedactionRule{{Argument: "arguments.customer.phone", Strategy: "hash"}})
	if hashedB["customer"].(map[string]any)["phone"] == hashA {
		t.Fatal("hash strategy did not use the configured key")
	}
}

func TestRedactorValidationAndEdgeCases(t *testing.T) {
	t.Parallel()

	if _, err := NewRedactor(nil); err == nil {
		t.Fatal("NewRedactor(nil) error = nil, want error")
	}
	if _, err := NewRedactor([]byte("short")); err == nil {
		t.Fatal("NewRedactor(short key) error = nil, want error")
	}
	redactor, err := NewRedactor([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewRedactor() error = %v", err)
	}

	masked := redactor.RedactArguments(map[string]any{"x": map[string]any{"short": "abc"}}, []RedactionRule{
		{Argument: "arguments.x.short", Strategy: "mask"},
	})
	if masked["x"].(map[string]any)["short"] != "****" {
		t.Errorf("short mask = %v, want ****", masked["x"].(map[string]any)["short"])
	}

	unknown := redactor.RedactArguments(map[string]any{"value": "keep"}, []RedactionRule{
		{Argument: "arguments.value", Strategy: "unknown"},
	})
	if unknown["value"] != "keep" {
		t.Errorf("unknown strategy changed value: %v", unknown["value"])
	}

	nonMap := redactor.RedactArguments(map[string]any{"value": "keep"}, []RedactionRule{
		{Argument: "arguments.value.child", Strategy: "remove"},
	})
	if nonMap["value"] != "keep" {
		t.Errorf("non-map traversal changed value: %v", nonMap["value"])
	}

	hashNonString := redactor.RedactArguments(map[string]any{"count": 42}, []RedactionRule{
		{Argument: "arguments.count", Strategy: "hash"},
	})
	if value, ok := hashNonString["count"].(string); !ok || !strings.HasPrefix(value, "hmac-sha256:") {
		t.Errorf("non-string hash = %v", hashNonString["count"])
	}

	nilArgs := redactor.RedactArguments(nil, []RedactionRule{{Argument: "arguments.x", Strategy: "remove"}})
	if len(nilArgs) != 0 {
		t.Errorf("RedactArguments(nil) = %v, want empty map", nilArgs)
	}
	if got := redactor.Scrub([]any{"alice@example.com", 5}); len(got.([]any)) != 2 {
		t.Errorf("Scrub(slice) = %v", got)
	}
}

func TestRedactArgumentsTraversesNestedLists(t *testing.T) {
	t.Parallel()
	key := []byte("0123456789abcdef0123456789abcdef")
	redactor, err := NewRedactor(key)
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"customers": []any{
		map[string]any{"notes": "note-one", "code": "value-one", "private": "private-one", "name": "first"},
		[]any{nil, 7, map[string]any{"notes": "note-two", "code": "value-two", "private": "private-two"}},
		map[string]any{"other": "unchanged"},
		[]any{},
	}}
	original := deepCopy(args)
	got := redactor.RedactArguments(args, []RedactionRule{
		{Argument: "arguments.customers.notes", Strategy: "mask"},
		{Argument: "arguments.customers.code", Strategy: "hash"},
		{Argument: "arguments.customers.private", Strategy: "remove"},
	})
	want := map[string]any{"customers": []any{
		map[string]any{"notes": "****-one", "code": hashValue(key, "value-one"), "name": "first"},
		[]any{nil, 7, map[string]any{"notes": "****-two", "code": hashValue(key, "value-two")}},
		map[string]any{"other": "unchanged"},
		[]any{},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("redacted arguments = %#v, want %#v", got, want)
	}
	if !reflect.DeepEqual(args, original) {
		t.Error("redacting nested lists mutated original arguments")
	}
}

func TestRedactArgumentsIgnoresLetterCase(t *testing.T) {
	t.Parallel()
	redactor, err := NewRedactor(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	got := redactor.RedactArguments(map[string]any{
		"card": "a-long-value-1", "Card": "a-long-value-2", "User": map[string]any{"PIN": 1, "name": "x"},
	}, []RedactionRule{{Argument: "arguments.card", Strategy: "mask"}, {Argument: "arguments.user.pin", Strategy: "remove"}})
	want := map[string]any{"card": "****ue-1", "Card": "****ue-2", "User": map[string]any{"name": "x"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("RedactArguments() = %v, want %v", got, want)
	}
}
