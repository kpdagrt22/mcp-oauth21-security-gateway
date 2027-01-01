package postgres

import (
	"fmt"
	"sort"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/migrations"
)

type migrationStep struct {
	version int
	name    string
}

var migrationSteps = []migrationStep{
	{version: 1, name: "0001_initial_schema"},
	{version: 2, name: "0002_audit_events_time_index"},
	{version: 3, name: "0003_audit_events_chain"},
	{version: 4, name: "0004_session_approver"},
	{version: 5, name: "0005_listed_clients"},
	{version: 6, name: "0006_rate_limits"},
	{version: 7, name: "0007_company_access"},
	{version: 8, name: "0008_token_binding"},
	{version: 9, name: "0009_agent_registry"},
}

func loadMigrationSQL(direction string, version int) (string, error) {
	for _, step := range migrationSteps {
		if step.version != version {
			continue
		}
		raw, err := migrations.FS.ReadFile(step.name + "." + direction + ".sql")
		if err != nil {
			return "", fmt.Errorf("read migration %s %s: %w", step.name, direction, err)
		}
		return string(raw), nil
	}
	return "", fmt.Errorf("unknown migration version %d", version)
}

func sortedMigrationVersions() []int {
	versions := make([]int, 0, len(migrationSteps))
	for _, step := range migrationSteps {
		versions = append(versions, step.version)
	}
	sort.Ints(versions)
	return versions
}
