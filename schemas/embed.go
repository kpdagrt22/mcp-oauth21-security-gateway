// Package schemas embeds machine-readable contracts used at runtime.
package schemas

import _ "embed"

// PolicySchema is the JSON Schema Draft 2020-12 document for MCP tool policy.
//
//go:embed mcp-tool-policy.schema.json
var PolicySchema []byte
