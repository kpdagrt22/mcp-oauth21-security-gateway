package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// filterToolList passes the tools in a response to tools/list through filter.
// Everything else in the result stays as it is, except that the list becomes
// private: a shared cache must not serve it to other agents.
func filterToolList(body []byte, filter func(tools []json.RawMessage) ([]json.RawMessage, error)) ([]byte, error) {
	return changeResult(body, func(result map[string]json.RawMessage) error {
		// Some JSON parsers ignore letter case. They must not find a second list.
		for key := range result {
			if key != "tools" && strings.EqualFold(key, "tools") {
				return errors.New("the result has two lists of tools")
			}
		}
		if raw, ok := result["tools"]; ok {
			var tools []json.RawMessage
			if err := json.Unmarshal(raw, &tools); err != nil {
				return fmt.Errorf("decode tools: %w", err)
			}
			tools, err := filter(tools)
			if err != nil {
				return err
			}
			if result["tools"], err = json.Marshal(tools); err != nil {
				return fmt.Errorf("encode tools: %w", err)
			}
		}
		for key := range result {
			if strings.EqualFold(key, "cacheScope") {
				result[key] = json.RawMessage(`"private"`)
			}
		}
		return nil
	})
}

// changeResult writes the response again, with the changed result and nothing else in
// it. An error of the MCP server stays as it is.
func changeResult(body []byte, change func(result map[string]json.RawMessage) error) ([]byte, error) {
	var response, result map[string]json.RawMessage
	if err := json.Unmarshal(body, &response); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	if _, ok := response["error"]; ok {
		return body, nil
	}
	if err := json.Unmarshal(response["result"], &result); err != nil {
		return nil, fmt.Errorf("decode result: %w", err)
	}
	if err := change(result); err != nil {
		return nil, err
	}
	changed, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("encode result: %w", err)
	}
	return json.Marshal(map[string]json.RawMessage{
		"jsonrpc": response["jsonrpc"], "id": response["id"], "result": changed,
	})
}
