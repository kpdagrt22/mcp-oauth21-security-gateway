package policy

import (
	"encoding/json"
	"testing"
)

const spellingPolicy = `{"version":"1.0",
	"agents":[{"id":"clerk","subject":"agent:clerk","scopes":["calls"],"roles":["clerk"]}],
	"tools":{
		"pay":{"requiredScopes":["calls"],"rules":[
			{"id":"small","effect":"allow","when":{"all":[
				{"attribute":"arguments.amount","operator":"lessThan","value":100},
				{"any":[{"attribute":"arguments.from.id","operator":"equals","valueFrom":"arguments.owner_id"}]}]}}]},
		"note":{"requiredScopes":["calls"],"rules":[{"id":"any","effect":"allow"}]},
		"copy":{"requiredScopes":["calls"],"rules":[{"id":"any","effect":"allow","when":{"all":[
			{"attribute":"arguments.a","operator":"equals","value":1},{"attribute":"arguments.A","operator":"equals","value":2}]}}]}
	}}`

func TestAuthorizeRefusesNamesInOtherLetterCase(t *testing.T) {
	t.Parallel()
	loaded, err := Load([]byte(spellingPolicy))
	if err != nil {
		t.Fatal(err)
	}
	const misspelled = "argument_in_other_letter_case"
	for _, test := range []struct{ tool, arguments, want string }{
		{"pay", `{"amount":1,"from":{"id":"a"},"owner_id":"a"}`, "allowed"},
		{"pay", `{"amount":1,"from":{"id":"a"},"owner_id":"a","Memo":"b","memo":"c"}`, "allowed"},
		{"pay", `{"amount":1,"from":{"id":"a"},"owner_id":"a","AMOUNTS":2,"to":{"Id":"b","ID":"c"}}`, "allowed"},
		{"pay", `{"amount":1,"Amount":9999,"from":{"id":"a"},"owner_id":"a"}`, misspelled},
		{"pay", `{"Amount":9999,"from":{"id":"a"},"owner_id":"a"}`, misspelled},
		{"pay", `{"amount":1,"from":{"id":"a","ID":"b"},"owner_id":"a"}`, misspelled},
		{"pay", `{"amount":1,"from":{"id":"a"},"From":{"id":"b"},"owner_id":"a"}`, misspelled},
		{"pay", `{"amount":1,"from":{"id":"a"},"owner_id":"a","OWNER_ID":"b"}`, misspelled},
		{"note", `{"text":"a","Text":"b"}`, "allowed"},
		{"copy", `{"a":1,"A":2}`, "allowed"}, // the policy knows both
	} {
		var arguments map[string]any
		if err := json.Unmarshal([]byte(test.arguments), &arguments); err != nil {
			t.Fatal(err)
		}
		if got := loaded.Authorize("clerk", []string{"calls"}, test.tool, arguments); got.Reason != test.want || got.Allowed != (test.want == "allowed") {
			t.Errorf("%s with %s = %+v, want %s", test.tool, test.arguments, got, test.want)
		}
	}
}

// Go's JSON package also takes these letters for an s and a k.
func TestAuthorizeRefusesLettersThatFoldToTheSame(t *testing.T) {
	t.Parallel()
	names := namesIn([]Rule{{When: &Condition{Attribute: "arguments.task"}}})
	for _, key := range []string{"ta\u017fk", "tas\u212a", "TASK"} {
		arguments := map[string]any{key: "x"}
		encoded, err := json.Marshal(arguments)
		if err != nil {
			t.Fatal(err)
		}
		var server struct {
			Task string `json:"task"`
		}
		if err := json.Unmarshal(encoded, &server); err != nil || server.Task != "x" {
			t.Errorf("a Go server reads %q as %q, %v", key, server.Task, err)
		}
		if !names.misspelled(arguments) {
			t.Errorf("%q was not noticed", key)
		}
	}
}
