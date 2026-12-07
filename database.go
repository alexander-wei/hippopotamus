package util

import (
	"fmt"
	"os"
)

// DefaultDatabasePath is shared by the admin and shell commands unless
// SQLITE_DB_PATH is set.
const DefaultDatabasePath = "./hippopotamus.db"

// DatabasePathFromEnv returns the configured SQLite path or the shared default.
func DatabasePathFromEnv() string {
	if path := os.Getenv("SQLITE_DB_PATH"); path != "" {
		return path
	}
	return DefaultDatabasePath
}

// Configure the database at runtime
type DatabaseOptions struct {
	DbPath string
}

func (this *DatabaseOptions) ToString() string {
	return fmt.Sprintf("%#v", this)
}
