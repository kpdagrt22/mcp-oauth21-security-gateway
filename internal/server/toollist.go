package server

import (
	"encoding/json"
	"fmt"
)

// filterToolList removes the tools that visible rejects from the response to
// tools/list. Everything else in the response stays as it is, except that the
// list becomes private: a shared cache must not serve it to other agents.
func filterToolList(body []byte, visible func(tool string) bool) ([]byte, error) {
	var response, result map[string]json.RawMessage
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	if raw, ok := response["result"]; ok {
		if err := json.Unmarshal(raw, &result); err != nil {
			return nil, fmt.Errorf("decode result: %w", err)
		}
	}
	raw, ok := result["tools"]
	if !ok {
		return body, nil // for example an error response
	}
	var tools []json.RawMessage
	if err := json.Unmarshal(raw, &tools); err != nil {
		return nil, fmt.Errorf("decode tools: %w", err)
	}

	kept := make([]json.RawMessage, 0, len(tools))
	for _, tool := range tools {
		var named struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(tool, &named); err != nil {
			return nil, fmt.Errorf("decode tool: %w", err)
		}
		if visible(named.Name) {
			kept = append(kept, tool)
		}
	}

	var err error
	if result["tools"], err = json.Marshal(kept); err != nil {
		return nil, fmt.Errorf("encode tools: %w", err)
	}
	if _, ok := result["cacheScope"]; ok {
		result["cacheScope"] = json.RawMessage(`"private"`)
	}
	if response["result"], err = json.Marshal(result); err != nil {
		return nil, fmt.Errorf("encode result: %w", err)
	}
	return json.Marshal(response)
}
