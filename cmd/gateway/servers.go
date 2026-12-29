package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/config"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/policy"
	"github.com/kpdagrt22/mcp-oauth21-security-gateway/internal/server"
)

// loadMCPServers reads the policy and the approved tools of each MCP server. If one has a
// mistake, the gateway does not start. With a rolling update, the old gateways then go on
// for all servers, so nobody finds out from a server that is missing.
func loadMCPServers(cfg config.Config, logger *slog.Logger) ([]server.MCPServer, error) {
	settings, err := cfg.MCPServers()
	if err != nil {
		return nil, err
	}
	mcpServers := make([]server.MCPServer, 0, len(settings))
	for _, setting := range settings {
		mcpServer, err := loadMCPServer(cfg.Audience, setting, logger)
		if err != nil {
			if setting.Name != "" {
				err = fmt.Errorf("MCP server %q: %w", setting.Name, err)
			}
			return nil, err
		}
		mcpServers = append(mcpServers, mcpServer)
	}
	return mcpServers, nil
}

func loadMCPServer(audience string, setting config.MCPServer, logger *slog.Logger) (server.MCPServer, error) {
	mcpServer := server.MCPServer{
		Name: setting.Name, Address: audience, TrialMode: setting.TrialMode,
		RequireDPoP: setting.RequireDPoP, RequireMTLS: setting.RequireMTLS,
	}
	if setting.Name != "" {
		mcpServer.Address = strings.TrimRight(audience, "/") + "/" + setting.Name
		logger = logger.With("server", setting.Name)
	}
	var err error
	if mcpServer.Policy, err = policy.LoadFile(setting.PolicyPath); err != nil {
		return server.MCPServer{}, fmt.Errorf("load policy: %w", err)
	}
	if mcpServer.ApprovedTools, err = loadApprovedTools(setting.ToolsPath, mcpServer.Policy, logger); err != nil {
		return server.MCPServer{}, err
	}
	if setting.URL != "" {
		if mcpServer.URL, err = url.Parse(setting.URL); err != nil {
			return server.MCPServer{}, fmt.Errorf("parse the address of the MCP server: %w", err)
		}
	}
	return mcpServer, nil
}

func hasAgent(mcpServers []server.MCPServer, agentID string) bool {
	return slices.ContainsFunc(mcpServers, func(mcpServer server.MCPServer) bool {
		_, ok := mcpServer.Policy.AgentByID(agentID)
		return ok
	})
}

// listedServers returns the servers in GATEWAY_SERVERS_PATH, or only the one with this
// name. Without the list, it returns none.
func listedServers(name string) ([]config.MCPServer, error) {
	path := os.Getenv("GATEWAY_SERVERS_PATH")
	if path == "" {
		if name != "" {
			return nil, errors.New("-server needs GATEWAY_SERVERS_PATH")
		}
		return nil, nil
	}
	servers, err := config.ReadMCPServers(path)
	if err != nil || name == "" {
		return servers, err
	}
	i := slices.IndexFunc(servers, func(server config.MCPServer) bool { return server.Name == name })
	if i < 0 {
		return nil, fmt.Errorf("%s has no server %q", path, name)
	}
	return servers[i : i+1], nil
}
