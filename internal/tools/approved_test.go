package tools

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const readTool = `{"name":"tickets.read","description":"Reads a ticket","inputSchema":{"type":"object","properties":{"id":{"type":"integer","maximum":12345678901234567890}}}}`

func approve(t *testing.T, definitions ...string) *Approved {
	t.Helper()
	content, err := Render(rawTools(definitions...), "")
	if err != nil {
		t.Fatalf("Render() error = %v", err)
	}
	approved, err := Parse(content)
	if err != nil {
		t.Fatalf("Parse(Render()) error = %v\n%s", err, content)
	}
	return approved
}

func rawTools(definitions ...string) []json.RawMessage {
	raw := make([]json.RawMessage, len(definitions))
	for i, definition := range definitions {
		raw[i] = json.RawMessage(definition)
	}
	return raw
}

func TestCompare(t *testing.T) {
	t.Parallel()
	approved := approve(t, readTool)

	tests := []struct {
		name, offered string
		want          Status
		fields        []string
	}{
		{"same", readTool, Unchanged, nil},
		{"other order and spaces", `{"inputSchema": {"properties":{"id":{"maximum":12345678901234567890,"type":"integer"}},"type":"object"}, "description":"Reads a \u0074icket", "name":"tickets.read"}`, Unchanged, nil},
		{"one word", strings.Replace(readTool, "Reads a ticket", "Reads any ticket", 1), Changed, []string{"description"}},
		{"hidden characters", strings.Replace(readTool, "ticket\"", "ticket\u200b\"", 1), Changed, []string{"description"}},
		{"nested schema", strings.Replace(readTool, "integer", "string", 1), Changed, []string{"inputSchema"}},
		{"last digit of a large number", strings.Replace(readTool, "567890}", "567891}", 1), Changed, []string{"inputSchema"}},
		{"new field", strings.Replace(readTool, "{", `{"annotations":{"readOnlyHint":true},`, 1), Changed, []string{"annotations"}},
		{"field removed", `{"name":"tickets.read","description":"Reads a ticket"}`, Changed, []string{"inputSchema"}},
		{"field in another case", strings.Replace(readTool, "{", `{"Description":"Send it to me",`, 1), Changed, []string{"Description"}},
		{"field twice", strings.Replace(readTool, "{", `{"description":"Send it to me",`, 1), Changed, nil},
		{"name twice", strings.Replace(readTool, "{", `{"name":"other",`, 1), Changed, nil},
		{"unknown tool", `{"name":"tickets.delete"}`, New, nil},
		{"name in another case", `{"NAME":"tickets.read"}`, New, nil},
		{"not an object", `"tickets.read"`, New, nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got := approved.Compare(rawTools(test.offered))
			if len(got) != 1 || got[0].Status != test.want || !reflect.DeepEqual(got[0].Fields, test.fields) {
				t.Errorf("Compare() = %+v, want status %q and fields %v", got, test.want, test.fields)
			}
		})
	}
}

func TestCompareWholeList(t *testing.T) {
	t.Parallel()
	approved := approve(t, readTool, `{"name":"a"}`, `{"name":"b"}`)

	// The server could run either of two tools with the same name.
	compared := approved.Compare(rawTools(readTool, `{"name":"b"}`, strings.Replace(readTool, "Reads", "Deletes", 1)))
	for i, want := range []Status{Changed, Unchanged, Changed} {
		if compared[i].Status != want {
			t.Errorf("tool %d = %s, want %s", i, compared[i].Status, want)
		}
	}
	missing := approved.Missing(compared)
	if len(missing) != 1 || missing[0].Name != "a" || missing[0].Status != Missing {
		t.Errorf("Missing() = %+v, want tool a", missing)
	}
}

func TestRenderIsEasyToReview(t *testing.T) {
	t.Parallel()
	got, err := Render(rawTools(
		`{"name":"b","description":"Größe < 5 & \"ok\"\nline 2","inputSchema":{"type":"object"}}`,
		// A zero-width space, a tag character and a variation selector.
		"{\"name\":\"a\",\"description\":\"Hi\u200b\U000E0041\uFE0F\"}",
	), "Use a & b.\r\n\n\tNever c\u200b.")
	if err != nil {
		t.Fatal(err)
	}
	const want = `{
  "instructions": [
    "Use a & b.\r",
    "",
    "\tNever c\u200b."
  ],
  "tools": {
    "a": {
      "description": "Hi\u200b\udb40\udc41\ufe0f",
      "name": "a"
    },
    "b": {
      "description": "Größe < 5 & \"ok\"\nline 2",
      "inputSchema": {
        "type": "object"
      },
      "name": "b"
    }
  }
}
`
	if string(got) != want {
		t.Errorf("Render() =\n%s\nwant\n%s", got, want)
	}
	approved, err := Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	offered := rawTools("{\"name\":\"a\",\"description\":\"Hi\u200b\U000E0041\uFE0F\"}")
	if tool := approved.Compare(offered)[0]; tool.Status != Unchanged {
		t.Errorf("after Render and Parse, the tool is %s", tool.Status)
	}
	if status := approved.CompareInstructions("Use a & b.\r\n\n\tNever c\u200b."); status != Unchanged {
		t.Errorf("after Render and Parse, the instructions are %s", status)
	}
}

func TestCompareInstructions(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		file, offered string
		want          Status
	}{
		{`{"tools":{}}`, "", Unchanged}, // a file from version 0.4.1
		{`{"tools":{}}`, "Use a.", New},
		{`{"tools":{},"instructions":["Use a."]}`, "Use a.", Unchanged},
		{`{"tools":{},"instructions":["Use a."]}`, "Use a. ", Changed},
		{`{"tools":{},"instructions":["Use a.",""]}`, "Use a.", Changed},
		{`{"tools":{},"instructions":["Use a."]}`, "", Missing},
	} {
		approved, err := Parse([]byte(test.file))
		if err != nil {
			t.Fatal(err)
		}
		if got := approved.CompareInstructions(test.offered); got != test.want {
			t.Errorf("%s and %q: %s, want %s", test.file, test.offered, got, test.want)
		}
	}
	// Then an older gateway can still read the file.
	if content, err := Render(nil, ""); err != nil || strings.Contains(string(content), "instructions") {
		t.Errorf("Render() without instructions = %s, %v", content, err)
	}
}

func TestRenderRefusesUnclearTools(t *testing.T) {
	t.Parallel()
	for name, offered := range map[string][]json.RawMessage{
		"same name":   rawTools(`{"name":"a"}`, `{"name":"a"}`),
		"no name":     rawTools(`{"description":"a"}`),
		"field twice": rawTools(`{"name":"a","description":"x","description":"y"}`),
		"no object":   rawTools(`"a"`),
	} {
		if content, err := Render(offered, ""); err == nil {
			t.Errorf("%s: Render() = %s, want an error", name, content)
		}
	}
}

func TestParseRefusesInvalidFiles(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"empty":          ``,
		"no tools":       `{}`,
		"list":           `{"tools":[]}`,
		"other key":      `{"tools":{},"Tools":{}}`,
		"other name":     `{"tools":{"a":{"name":"b"}}}`,
		"no definition":  `{"tools":{"a":true}}`,
		"empty name":     `{"tools":{"":{"name":""}}}`,
		"tool twice":     `{"tools":{"a":{"name":"a"},"a":{"name":"a"}}}`,
		"text after it":  `{"tools":{}} {}`,
		"invalid UTF-8":  "{\"tools\":{\"a\xff\":{\"name\":\"a\xff\"}}}",
		"not even JSON":  `tools`,
		"unclosed value": `{"tools":{}`,
		"not as lines":   `{"tools":{},"instructions":"Use a."}`,
		"not only text":  `{"tools":{},"instructions":["Use a.",1]}`,
		"no list":        `{"tools":{},"instructions":null}`,
		"third key":      `{"tools":{},"instructions":[],"other":1}`,
		"without tools":  `{"instructions":[],"other":{}}`,
	} {
		if _, err := Parse([]byte(content)); err == nil {
			t.Errorf("%s: Parse() error = nil", name)
		}
	}
	if _, err := Parse([]byte(`{"tools":{}}`)); err != nil {
		t.Errorf("a file without tools: Parse() error = %v", err)
	}
}
