// Package tools compares the tools that an MCP server offers with the
// definitions that a person has approved.
package tools

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
)

// Status says how a tool relates to its approved definition.
type Status string

// Only an unchanged tool may be shown to agents and called.
const (
	Unchanged Status = "unchanged"
	Changed   Status = "changed"
	New       Status = "new"
	Missing   Status = "missing" // approved, but the server does not offer it
)

// Tool is a tool of the MCP server, compared with its approved definition.
type Tool struct {
	Name   string
	Status Status
	// Fields are the names of the changed fields. Empty for a changed tool if
	// the server offers its name twice, or if parsers can disagree about it.
	Fields []string
	// Definition is what the server sent, with sorted fields if that is
	// possible. Empty for a missing tool.
	Definition json.RawMessage
}

// Approved holds the approved definition of each tool, and the approved instructions of
// the MCP server.
type Approved struct {
	definitions  map[string]map[string]any
	instructions string
}

// LoadFile reads a file that Render wrote.
func LoadFile(path string) (*Approved, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // The operator chooses the path.
	if err != nil {
		return nil, fmt.Errorf("read approved tools: %w", err)
	}
	approved, err := Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("read approved tools from %s: %w", path, err)
	}
	return approved, nil
}

// Parse reads the content of a file that Render wrote.
func Parse(raw []byte) (*Approved, error) {
	value, err := guardrails.DecodeUnambiguousJSON(raw)
	if err != nil {
		return nil, err
	}
	file, _ := value.(map[string]any)
	definitions, ok := file["tools"].(map[string]any)
	instructions, hasInstructions := file["instructions"]
	if !ok || len(file) > 2 || len(file) == 2 && !hasInstructions {
		return nil, errors.New(`want an object with "tools", which contains an object, and optionally "instructions"`)
	}
	approved := &Approved{definitions: make(map[string]map[string]any, len(definitions))}
	if hasInstructions {
		lines, ok := instructions.([]any)
		for i, line := range lines {
			text, isText := line.(string)
			ok = ok && isText
			if i > 0 {
				approved.instructions += "\n"
			}
			approved.instructions += text
		}
		if !ok {
			return nil, errors.New("the instructions must be a list of lines")
		}
	}
	for name, value := range definitions {
		definition, _ := value.(map[string]any)
		if name == "" || definition["name"] != name {
			return nil, fmt.Errorf("tool %q: the definition must be an object with the same name", name)
		}
		approved.definitions[name] = definition
	}
	return approved, nil
}

// Names returns the names of the approved tools in alphabetical order.
func (a *Approved) Names() []string {
	return slices.Sorted(maps.Keys(a.definitions))
}

// Definition returns the approved definition as JSON.
func (a *Approved) Definition(name string) (json.RawMessage, error) {
	return json.Marshal(a.definitions[name])
}

// CompareInstructions checks the text that the server sends when a client connects.
func (a *Approved) CompareInstructions(offered string) Status {
	switch {
	case offered == a.instructions:
		return Unchanged
	case a.instructions == "":
		return New
	case offered == "":
		return Missing
	default:
		return Changed
	}
}

// Compare checks each tool of a tools/list result. The order of JSON fields and
// the whitespace do not matter, everything else does.
func (a *Approved) Compare(offered []json.RawMessage) []Tool {
	compared := make([]Tool, len(offered))
	count := make(map[string]int, len(offered))
	for i, raw := range offered {
		compared[i] = a.compare(raw)
		count[compared[i].Name]++
	}
	for i, tool := range compared {
		if tool.Status == Unchanged && count[tool.Name] > 1 {
			compared[i].Status = Changed
		}
	}
	return compared
}

func (a *Approved) compare(raw json.RawMessage) Tool {
	value, err := guardrails.DecodeUnambiguousJSON(raw)
	offered, _ := value.(map[string]any)
	tool := Tool{Definition: raw, Status: New}
	if err != nil {
		// Find the name in the way that a tolerant parser does.
		_ = json.Unmarshal(raw, &offered)
	} else if sorted, err := json.Marshal(value); err == nil {
		tool.Definition = sorted
	}
	tool.Name, _ = offered["name"].(string)
	approved, ok := a.definitions[tool.Name]
	if !ok {
		return tool
	}
	tool.Status = Changed
	if err != nil {
		return tool
	}
	for field := range maps.Keys(offered) {
		if _, ok := approved[field]; !ok {
			tool.Fields = append(tool.Fields, field)
		}
	}
	for field, want := range approved {
		if got, ok := offered[field]; !ok || !equal(got, want) {
			tool.Fields = append(tool.Fields, field)
		}
	}
	slices.Sort(tool.Fields)
	if len(tool.Fields) == 0 {
		tool.Status = Unchanged
	}
	return tool
}

// Missing returns the approved tools that a complete list does not contain.
func (a *Approved) Missing(compared []Tool) []Tool {
	offered := make(map[string]bool, len(compared))
	for _, tool := range compared {
		offered[tool.Name] = true
	}
	var missing []Tool
	for _, name := range a.Names() {
		if !offered[name] {
			missing = append(missing, Tool{Name: name, Status: Missing})
		}
	}
	return missing
}

func equal(a, b any) bool {
	left, leftErr := json.Marshal(a)
	right, rightErr := json.Marshal(b)
	return leftErr == nil && rightErr == nil && bytes.Equal(left, right)
}

// Render writes the definitions as a file for Parse: sorted and indented, so
// that a pull request shows what changed. Without instructions, version 0.4.1 can
// read the file too.
func Render(offered []json.RawMessage, instructions string) ([]byte, error) {
	definitions := make(map[string]any, len(offered))
	for _, raw := range offered {
		value, err := guardrails.DecodeUnambiguousJSON(raw)
		if err != nil {
			return nil, fmt.Errorf("tool %d: %w", len(definitions)+1, err)
		}
		definition, _ := value.(map[string]any)
		name, _ := definition["name"].(string)
		if name == "" {
			return nil, fmt.Errorf("tool %d has no name", len(definitions)+1)
		}
		if _, ok := definitions[name]; ok {
			return nil, fmt.Errorf("the server offers two tools with the name %q", name)
		}
		definitions[name] = definition
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	file := map[string]any{"tools": definitions}
	if instructions != "" {
		file["instructions"] = strings.Split(instructions, "\n") // a diff shows the changed line
	}
	if err := encoder.Encode(file); err != nil {
		return nil, fmt.Errorf("encode tools: %w", err)
	}
	return ShowHidden(out.Bytes()), nil
}

// ShowHidden replaces characters that a reader does not see, but a model does,
// with their JSON escapes. Instructions can hide in them.
func ShowHidden(document []byte) []byte {
	var out bytes.Buffer
	for _, r := range string(document) {
		switch {
		case r == '\n' || unicode.IsPrint(r) && !unicode.Is(unicode.Variation_Selector, r):
			out.WriteRune(r)
		case r > 0xFFFF:
			high, low := utf16.EncodeRune(r)
			fmt.Fprintf(&out, `\u%04x\u%04x`, high, low)
		default:
			fmt.Fprintf(&out, `\u%04x`, r)
		}
	}
	return out.Bytes()
}
