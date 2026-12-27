package guardrails

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

// firstOf decodes JSON as a parser does for which the first of two equal keys counts.
func firstOf(decoder *json.Decoder) any {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		object := map[string]any{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			value := firstOf(decoder)
			if _, twice := object[key.(string)]; !twice {
				object[key.(string)] = value
			}
		}
		_, _ = decoder.Token()
		return object
	case json.Delim('['):
		list := []any{}
		for decoder.More() {
			list = append(list, firstOf(decoder))
		}
		_, _ = decoder.Token()
		return list
	}
	return token
}

// FuzzToolCall checks that the policy decides about the call that the MCP server runs. The
// server gets the original bytes, and its parser can be another one than ours.
func FuzzToolCall(f *testing.F) {
	for _, params := range []string{
		`{"name":"read","arguments":{"id":1}}`,
		`{"name":"read","Name":"delete"}`,
		`{"name":"read","name":"delete"}`,
		`{"name":"read","arguments":{"id":1},"Arguments":{"id":2}}`,
		`{"n\u0061me":"read","argument\u017f":{"id":[1,{"id":1e400}]},"_meta":{"progressToken":"\ud800"}}`,
	} {
		f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":` + params + `}`))
	}
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping","Method":"tools/call","params":{"name":"delete"}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		request, err := ParseRPCRequest(raw)
		if err != nil {
			return
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		first, _ := firstOf(decoder).(map[string]any)

		// Many servers in Go read a request like this, which ignores letter case.
		var loose struct {
			Method string
			Params struct {
				Name      string
				Arguments map[string]any
			}
		}
		decoder = json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		looseErr := decoder.Decode(&loose)

		if first["method"] != request.Method || loose.Method != request.Method {
			t.Fatalf("the method is %q, other parsers read %q and %q", request.Method, first["method"], loose.Method)
		}
		name, arguments, err := request.ToolCall()
		if err != nil {
			return
		}
		if looseErr != nil {
			t.Fatalf("a parser that ignores letter case fails: %v", looseErr)
		}
		params, _ := first["params"].(map[string]any)
		if params["name"] != name || loose.Params.Name != name {
			t.Errorf("the tool is %q, other parsers read %q and %q", name, params["name"], loose.Params.Name)
		}
		firstArguments, _ := params["arguments"].(map[string]any)
		for _, other := range []map[string]any{firstArguments, loose.Params.Arguments} {
			if len(arguments)+len(other) > 0 && !reflect.DeepEqual(arguments, other) {
				t.Errorf("the arguments are %v, another parser reads %v", arguments, other)
			}
		}
	})
}
