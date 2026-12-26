// Package migrations embeds the SQL migrations so the Go binaries and tests
// apply exactly the schema files checked into the repository.
package migrations

import "embed"

// Files contains every *.sql file in this directory.
//
//go:embed *.sql
var Files embed.FS
