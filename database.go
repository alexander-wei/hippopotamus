package util

import "fmt"

// Configure the database at runtime
type DatabaseOptions struct {
	DbPath string
}

func (this *DatabaseOptions) ToString() string {
	return fmt.Sprintf("%#v", this)
}
