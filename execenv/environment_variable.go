// Package execenv stores environment variables configured for exec-launched programs.
package execenv

import (
	"errors"
	"regexp"
	"strings"

	"gorm.io/gorm"
)

var environmentVariableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// EnvironmentVariable is one globally configured environment-variable pair.
type EnvironmentVariable struct {
	ID    uint   `json:"id" gorm:"primaryKey"`
	Name  string `json:"name" gorm:"not null;uniqueIndex:idx_exec_environment_variable_name"`
	Value string `json:"value" gorm:"not null;default:''"`
}

// Validate checks that a configured entry can be represented in a process environment.
func (variable EnvironmentVariable) Validate() error {
	if len(variable.Name) > 128 {
		return errors.New("name must be at most 128 characters")
	}
	if !environmentVariableName.MatchString(variable.Name) {
		return errors.New("name must be a valid environment-variable identifier")
	}
	if strings.ContainsRune(variable.Value, '\x00') {
		return errors.New("value must not contain a NUL character")
	}
	return nil
}

// List returns every configured entry in stable name order.
func List(db *gorm.DB) ([]EnvironmentVariable, error) {
	variables := make([]EnvironmentVariable, 0)
	if err := db.Order("name ASC").Find(&variables).Error; err != nil {
		return nil, err
	}
	return variables, nil
}
