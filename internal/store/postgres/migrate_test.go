package postgres

import (
	"testing"

	"github.com/kpdagrt22/mcp-oauth21-security-gateway/migrations"
)

func TestEveryMigrationFileIsUsed(t *testing.T) {
	t.Parallel()
	used := make(map[string]bool)
	for _, step := range migrationSteps {
		used[step.name+".up.sql"], used[step.name+".down.sql"] = true, true
	}
	files, err := migrations.FS.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if !used[file.Name()] {
			t.Errorf("%s is not in migrationSteps, so it never runs", file.Name())
		}
		delete(used, file.Name())
	}
	for name := range used {
		t.Errorf("migrationSteps lists %s, which does not exist", name)
	}
}
