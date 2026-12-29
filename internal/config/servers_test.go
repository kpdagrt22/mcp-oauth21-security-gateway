package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeServers(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "servers.json")
	//nolint:gosec // The path is a new folder of the test.
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMCPServers(t *testing.T) {
	t.Parallel()
	absolute, err := filepath.Abs("policy.json")
	if err != nil {
		t.Fatal(err)
	}
	path := writeServers(t, `[
		{"name": "github", "url": "http://github:8080/mcp", "policy": "github/policy.json", "approvedTools": "github/tools.json", "trialMode": true, "requireDPoP": true},
		{"name": "tickets-2", "url": "https://tickets.example.com/mcp", "policy": "`+filepath.ToSlash(absolute)+`", "requireMTLS": true}
	]`)
	folder := filepath.Dir(path)
	want := []MCPServer{
		{Name: "github", URL: "http://github:8080/mcp", PolicyPath: filepath.Join(folder, "github", "policy.json"), ToolsPath: filepath.Join(folder, "github", "tools.json"), TrialMode: true, RequireDPoP: true},
		{Name: "tickets-2", URL: "https://tickets.example.com/mcp", PolicyPath: filepath.ToSlash(absolute), RequireMTLS: true},
	}
	got, err := Config{ServersPath: path}.MCPServers()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("MCPServers() = %+v, %v, want %+v", got, err, want)
	}
	// The setting for all servers cannot be weaker than what somebody expects of it.
	got, err = Config{ServersPath: path, TrialMode: true, RequireDPoP: true, RequireMTLS: true}.MCPServers()
	if err != nil || !got[0].TrialMode || !got[1].TrialMode || !got[0].RequireDPoP || !got[0].RequireMTLS || !got[1].RequireDPoP || !got[1].RequireMTLS {
		t.Errorf("with global overrides: %+v, %v", got, err)
	}

	only := Config{UpstreamMCPURL: "http://mcp:8080/mcp", PolicyPath: "p.json", ToolsPath: "t.json", TrialMode: true, RequireDPoP: true, RequireMTLS: true}
	got, err = only.MCPServers()
	if err != nil || !reflect.DeepEqual(got, []MCPServer{{URL: "http://mcp:8080/mcp", PolicyPath: "p.json", ToolsPath: "t.json", TrialMode: true, RequireDPoP: true, RequireMTLS: true}}) {
		t.Errorf("without a list: %+v, %v", got, err)
	}
}

func TestReadMCPServersRefusesMistakes(t *testing.T) {
	t.Parallel()
	const fine = `"url": "http://mcp:8080/mcp", "policy": "policy.json"`
	for name, test := range map[string]struct{ content, want string }{
		"not JSON":             {`{`, "unexpected EOF"},
		"not a list":           {`{"name": "github"}`, "cannot unmarshal"},
		"no servers":           {`[]`, "no servers"},
		"something after it":   {`[{"name": "github", ` + fine + `}] []`, "read"},
		"unknown field":        {`[{"name": "github", "approved_tools": "tools.json", ` + fine + `}]`, "approved_tools"},
		"field twice":          {`[{"name": "github", "policy": "strict.json", ` + fine + `}]`, "duplicate"},
		"no name":              {`[{` + fine + `}]`, "the name must be"},
		"capital letter":       {`[{"name": "GitHub", ` + fine + `}]`, "the name must be"},
		"path as a name":       {`[{"name": "../admin", ` + fine + `}]`, "the name must be"},
		"hyphen at the end":    {`[{"name": "github-", ` + fine + `}]`, "the name must be"},
		"name is too long":     {`[{"name": "` + strings.Repeat("a", 64) + `", ` + fine + `}]`, "the name must be"},
		"name twice":           {`[{"name": "github", ` + fine + `}, {"name": "github", ` + fine + `}]`, "server 2, \"github\": the name is there twice"},
		"no address":           {`[{"name": "github", "policy": "policy.json"}]`, "url"},
		"address without http": {`[{"name": "github", "url": "mcp:8080", "policy": "policy.json"}]`, "url"},
		"no policy":            {`[{"name": "github", "url": "http://mcp:8080/mcp"}]`, "policy must not be empty"},
	} {
		if _, err := ReadMCPServers(writeServers(t, test.content)); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: error = %v, want %q", name, err, test.want)
		}
	}
	if _, err := ReadMCPServers(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Error("a missing file is accepted")
	}
}

// Somebody could think that the other settings apply too.
func TestServersPathReplacesTheOtherSettings(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		change func(*Config)
		fine   bool
	}{
		"alone":                 {func(*Config) {}, true},
		"empty policy path":     {func(c *Config) { c.PolicyPath = "" }, true},
		"with a policy":         {func(c *Config) { c.PolicyPath = "policy.json" }, false},
		"with approved tools":   {func(c *Config) { c.ToolsPath = "tools.json" }, false},
		"with an MCP server":    {func(c *Config) { c.UpstreamMCPURL = "http://mcp:8080/mcp" }, false},
		"without a list either": {func(c *Config) { c.ServersPath, c.PolicyPath = "", "" }, false},
	} {
		cfg := Defaults()
		cfg.ServersPath = "servers.json"
		test.change(&cfg)
		if err := cfg.Validate(); (err == nil) != test.fine {
			t.Errorf("%s: Validate() = %v", name, err)
		}
	}
}
