package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/guardrails"
)

// MCPServer has the settings that apply to only one MCP server.
type MCPServer struct {
	// Name is the last part of its address at the gateway. It is empty if the gateway
	// has only one server.
	Name string `json:"name"`
	// URL is where the gateway reaches it.
	URL string `json:"url"`
	// PolicyPath and ToolsPath are files. In the list of servers, they are relative to it.
	PolicyPath  string `json:"policy"`
	ToolsPath   string `json:"approvedTools"`
	TrialMode   bool   `json:"trialMode"`
	RequireDPoP bool   `json:"requireDPoP"`
	RequireMTLS bool   `json:"requireMTLS"`
}

// A name is part of an address, a label of metrics and part of a file name.
var serverName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// MCPServers returns the servers in ServersPath, or the only one that the other settings
// describe.
func (c Config) MCPServers() ([]MCPServer, error) {
	if c.ServersPath == "" {
		return []MCPServer{{
			URL: c.UpstreamMCPURL, PolicyPath: c.PolicyPath, ToolsPath: c.ToolsPath, TrialMode: c.TrialMode,
			RequireDPoP: c.RequireDPoP, RequireMTLS: c.RequireMTLS,
		}}, nil
	}
	servers, err := ReadMCPServers(c.ServersPath)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", envServersPath, err)
	}
	for i := range servers {
		servers[i].TrialMode = servers[i].TrialMode || c.TrialMode
		servers[i].RequireDPoP = servers[i].RequireDPoP || c.RequireDPoP
		servers[i].RequireMTLS = servers[i].RequireMTLS || c.RequireMTLS
	}
	return servers, nil
}

// ReadMCPServers reads a list of servers. It does not open the files that the list names.
func ReadMCPServers(path string) ([]MCPServer, error) {
	content, err := os.ReadFile(path) //nolint:gosec // The operator chooses the path.
	if err != nil {
		return nil, err
	}
	if _, err := guardrails.DecodeUnambiguousJSON(content); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var servers []MCPServer
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&servers); err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("%s has no servers", path)
	}
	var errs []error
	known := map[string]bool{}
	for i := range servers {
		server := &servers[i]
		problem := func(text string) {
			errs = append(errs, fmt.Errorf("server %d, %q: %s", i+1, server.Name, text))
		}
		if !serverName.MatchString(server.Name) {
			problem("the name must be 1 to 63 lower-case letters, digits and hyphens, without a hyphen at the start or end")
		}
		if known[server.Name] {
			problem("the name is there twice")
		}
		known[server.Name] = true
		if err := validateAbsoluteHTTPURL(server.URL); err != nil {
			problem("url " + err.Error())
		}
		if server.PolicyPath == "" {
			problem("policy must not be empty")
		}
		for _, file := range []*string{&server.PolicyPath, &server.ToolsPath} {
			if *file != "" && !filepath.IsAbs(*file) {
				*file = filepath.Join(filepath.Dir(path), *file)
			}
		}
	}
	return servers, errors.Join(errs...)
}
