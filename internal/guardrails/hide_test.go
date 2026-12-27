package guardrails

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const testCard = "4111111111111111"

// response puts a result into a response, with the text as one block of the content.
func response(structured string, texts ...string) string {
	var members []string
	blocks := []string{}
	for _, text := range texts {
		encoded, _ := json.Marshal(text)
		blocks = append(blocks, fmt.Sprintf(`{"type":"text","text":%s}`, encoded))
	}
	members = append(members, `"content":[`+strings.Join(blocks, ",")+`]`)
	if structured != "" {
		members = append(members, `"structuredContent":`+structured)
	}
	return `{"id":1,"jsonrpc":"2.0","result":{` + strings.Join(members, ",") + `}}`
}

func hide(t *testing.T, body string, rules ...HideRule) (string, Hidden, error) {
	t.Helper()
	redactor, err := NewRedactor([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	out, hidden, err := redactor.HideInResponse([]byte(body), rules)
	return string(out), hidden, err
}

func TestHideInResponse(t *testing.T) {
	t.Parallel()
	card, email := HideRule{"card", "remove"}, HideRule{"customer.email", "remove"}
	for _, test := range []struct {
		name   string
		rules  []HideRule
		in     string
		want   string
		fields int
	}{
		{"structured content and the same as text", []HideRule{card},
			response(`{"name":"Alice","card":"4111111111111111"}`, `{"name": "Alice", "card": "4111111111111111"}`),
			response(`{"name":"Alice"}`, `{"name":"Alice"}`), 2},
		{"at any depth", []HideRule{card},
			response(`{"result":{"customer":{"card":"4111111111111111","payment":[{"card":"4111111111111111"}]}}}`),
			response(`{"result":{"customer":{"payment":[{}]}}}`), 2},
		{"lists in lists", []HideRule{card},
			response("", `[[{"card":"4111111111111111","id":1}],{"id":2}]`),
			response("", `[[{"id":1}],{"id":2}]`), 1},
		{"a whole object", []HideRule{card},
			response(`{"card":{"number":"4111111111111111","holder":"Alice"}}`), response(`{}`), 1},
		{"only in this object", []HideRule{email},
			response(`{"data":[{"customer":{"email":"a@example.com","id":7}}],"support":{"email":"help@example.com"}}`),
			response(`{"data":[{"customer":{"id":7}}],"support":{"email":"help@example.com"}}`), 1},
		{"a list in the path", []HideRule{email},
			response(`{"customer":[{"email":"a@example.com"},{"email":"b@example.com"}]}`),
			response(`{"customer":[{},{}]}`), 2},
		{"JSON in a field", []HideRule{card, email},
			response(`{"result":"{\"card\":\"4111111111111111\",\"id\":1}","customer":"{\"email\":\"a@example.com\"}"}`),
			response(`{"result":"{\"id\":1}","customer":"{}"}`), 2},
		{"mask", []HideRule{{"card", "mask"}, {"pin", "mask"}},
			response(`[{"card":"4111111111111111","pin":1234},{"card":4111111111111111,"pin":"12345678901"},{"card":{"number":"4111111111111111"}}]`),
			response(`[{"card":"****1111","pin":"****"},{"card":"****1111","pin":"****"},{"card":"****"}]`), 5},
		{"a note that mentions the field", []HideRule{card},
			response(`{"card":1,"note":"[card] is lost"}`), response(`{"note":"[card] is lost"}`), 1},
		{"nothing to hide leaves the text alone", []HideRule{card},
			response(`{"id":12345678901234567890,"note":"a < b"}`, `{ "id": 12345678901234567890, "note": "[urgent] a < b" }`),
			response(`{"id":12345678901234567890,"note":"a < b"}`, `{ "id": 12345678901234567890, "note": "[urgent] a < b" }`), 0},
		{"exact numbers", []HideRule{card},
			response("", `{"id":12345678901234567890,"price":1.10,"card":1,"note":"a < b"}`),
			response("", `{"id":12345678901234567890,"note":"a < b","price":1.10}`), 1},
		{"names of the protocol are not fields", []HideRule{{"text", "remove"}, {"content", "remove"}, {"type", "remove"}},
			response(`{"content":"4111111111111111"}`, `{"text":"4111111111111111","id":1}`),
			response(`{}`, `{"id":1}`), 2},
		{"embedded file", []HideRule{card},
			`{"id":1,"jsonrpc":"2.0","result":{"content":[{"resource":{"text":"{\"card\":1}","uri":"file:///a"},"type":"resource"}]}}`,
			`{"id":1,"jsonrpc":"2.0","result":{"content":[{"resource":{"text":"{}","uri":"file:///a"},"type":"resource"}]}}`, 1},
		{"metadata", []HideRule{card},
			`{"id":1,"jsonrpc":"2.0","result":{"_meta":{"row":{"card":1}},"content":[]}}`,
			`{"id":1,"jsonrpc":"2.0","result":{"_meta":{"row":{}},"content":[]}}`, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got, hidden, err := hide(t, test.in, test.rules...)
			if err != nil || hidden != (Hidden{Fields: test.fields}) {
				t.Errorf("hidden = %+v, %v, want %d fields", hidden, err, test.fields)
			}
			if !sameJSON(t, got, test.want) {
				t.Errorf("got  %s\nwant %s", got, test.want)
			}
		})
	}
}

// sameJSON ignores the order of members, but not a difference in a text or a number.
func sameJSON(t *testing.T, left, right string) bool {
	t.Helper()
	var texts [2]string
	for i, raw := range []string{left, right} {
		value, err := DecodeUnambiguousJSON([]byte(raw))
		if err != nil {
			t.Fatalf("%v: %s", err, raw)
		}
		if texts[i], err = encodeJSON(value); err != nil {
			t.Fatal(err)
		}
	}
	return texts[0] == texts[1]
}

func TestHashHidesTheValueButNotThatItIsTheSame(t *testing.T) {
	t.Parallel()
	got, _, err := hide(t, response(`[{"card":"4111111111111111"},{"card":"4111111111111111"},{"card":"5500000000000004"}]`), HideRule{"card", "hash"})
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Result struct {
			StructuredContent []struct{ Card string }
		}
	}
	if err := json.Unmarshal([]byte(got), &out); err != nil {
		t.Fatal(err)
	}
	cards := out.Result.StructuredContent
	if !strings.HasPrefix(cards[0].Card, "hmac-sha256:") || cards[0] != cards[1] || cards[0] == cards[2] {
		t.Errorf("hashes = %v, want the first two equal and the last one different", cards)
	}
}

// TestResultsWithoutFieldsAreWithheld has the hidden data in places where the gateway
// cannot find it.
func TestResultsWithoutFieldsAreWithheld(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ body, reason string }{
		"plain text":              {response("", "Alice pays with "+testCard), withheldNotJSON},
		"text around JSON":        {response("", `Found: {"card":"`+testCard+`"}`), withheldNotJSON},
		"a bare value":            {response("", `"`+testCard+`"`), withheldNotJSON},
		"a bare number":           {response("", testCard), withheldNotJSON},
		"JSON that is cut off":    {response("", `{"card":"`+testCard), withheldNotJSON},
		"two members of one name": {response("", `{"card":1,"card":"`+testCard+`"}`), withheldNotJSON},
		"not JSON but Python":     {response("", `{'card': '`+testCard+`'}`), withheldNotJSON},
		"the same in a field":     {response(`{"result":"{'card': '` + testCard + `'}"}`), withheldNotJSON},
		"a field that is cut off": {response(`{"result":"{\"card\":\"` + testCard + `"}`), withheldNotJSON},
		"only one of two texts":   {response("", `{"id":1}`, "card "+testCard), withheldNotJSON},
		"next to good content":    {response(`{"id":1}`, "card "+testCard), withheldNotJSON},
		"an image":                {`{"id":1,"jsonrpc":"2.0","result":{"content":[{"type":"image","data":"` + testCard + `","mimeType":"image/png"}]}}`, withheldNotText},
		"a binary file":           {`{"id":1,"jsonrpc":"2.0","result":{"content":[{"type":"resource","resource":{"uri":"a","blob":"` + testCard + `"}}]}}`, withheldNotText},
		"a file in both forms":    {`{"id":1,"jsonrpc":"2.0","result":{"content":[{"type":"resource","resource":{"uri":"a","text":"{}","blob":"` + testCard + `"}}]}}`, withheldNotText},
		"an unknown type":         {`{"id":1,"jsonrpc":"2.0","result":{"content":[{"type":"new","text":"` + testCard + `"}]}}`, withheldNotText},
		"a block without a type":  {`{"id":1,"jsonrpc":"2.0","result":{"content":["` + testCard + `"]}}`, withheldNotText},
		"an error of the tool":    {`{"id":1,"jsonrpc":"2.0","result":{"isError":true,"content":[{"type":"text","text":"` + testCard + ` is blocked"}]}}`, withheldNotJSON},
		"an error of the server":  {`{"id":1,"jsonrpc":"2.0","error":{"code":-32602,"message":"` + testCard + ` is blocked","data":{"card":"` + testCard + `"}}}`, withheldError},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, hidden, err := hide(t, test.body, HideRule{"card", "remove"})
			if err != nil || hidden != (Hidden{Withheld: test.reason}) {
				t.Errorf("hidden = %+v, %v, want %s", hidden, err, test.reason)
			}
			if strings.Contains(got, testCard) {
				t.Errorf("the agent gets %s", got)
			}
			if err := ValidateRPCResponse([]byte(got), json.RawMessage("1")); err != nil {
				t.Errorf("%v: %s", err, got)
			}
			if test.reason != withheldError && !strings.Contains(got, `"isError":true`) {
				t.Errorf("the agent does not see an error: %s", got)
			}
		})
	}
}

func TestHideInResponseRefusesAmbiguousResults(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"two results in one":      `{"id":1,"jsonrpc":"2.0","result":{"structuredContent":{"card":1},"structuredContent":{}}}`,
		"content in other case":   `{"id":1,"jsonrpc":"2.0","result":{"Content":[{"type":"text","text":"card 1"}]}}`,
		"a second result":         `{"id":1,"jsonrpc":"2.0","result":{"content":[]},"Result":{"content":[{"type":"text","text":"card 1"}]}}`,
		"a second text":           `{"id":1,"jsonrpc":"2.0","result":{"content":[{"type":"text","text":"{}","Text":"card 1"}]}}`,
		"content without a list":  `{"id":1,"jsonrpc":"2.0","result":{"content":"card 1"}}`,
		"result in other case":    `{"id":1,"jsonrpc":"2.0","Result":{"content":[]}}`,
		"result without a member": `{"id":1,"jsonrpc":"2.0","result":[]}`,
	} {
		if got, _, err := hide(t, body, HideRule{"card", "remove"}); err == nil {
			t.Errorf("%s: %s, want an error", name, got)
		}
	}
}

func FuzzHideInResponse(f *testing.F) {
	f.Add(response(`{"a":{"card":"x"}}`, `{"card":"x"}`))
	f.Add(response(`{"result":"{\"card\":\"x\"}"}`, `{"card":`))
	f.Fuzz(func(t *testing.T, body string) {
		got, hidden, err := hide(t, body, HideRule{"card", "remove"}, HideRule{"a.b", "mask"})
		if err != nil {
			return
		}
		again, twice, err := hide(t, got, HideRule{"card", "remove"})
		if err != nil {
			t.Fatalf("the filtered response is not valid: %v\n%s", err, got)
		}
		if hidden.Withheld == "" && twice != (Hidden{}) {
			t.Fatalf("a field was left: %s\n%s", got, again)
		}
	})
}
