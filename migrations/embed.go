// Package migrations embeds the PostgreSQL migration SQL files.
package migrations

import "embed"

// FS contains the up and down migration SQL files.
//
//go:embed *.sql
var FS embed.FS
