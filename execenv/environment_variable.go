// Package execenv stores environment variables configured for exec-launched programs.
package execenv

import (
	"errors"
	"regexp"
	"strings"

	"gorm.io/gorm"
)

// ExecutionConfig stores the optional UID used for commands launched by the
// Hippopotamus shell. A nil UID means to keep the current SSH account.
type ExecutionConfig struct {
	ID           uint    `json:"-" gorm:"primaryKey"`
	ExecutionUID *uint32 `json:"execution_uid" gorm:"column:execution_uid"`
}

const executionConfigID = 1

// Validate rejects root execution while allowing any other numeric UID. Whether
// the runtime sudo policy permits that UID is deliberately left to sudo.
func (config ExecutionConfig) Validate() error {
	if config.ExecutionUID != nil && *config.ExecutionUID == 0 {
		return errors.New("execution UID must be a non-root numeric UID")
	}
	return nil
}

// LoadExecutionConfig returns the saved singleton configuration, or its zero
// value (direct execution as the current SSH account) when none is saved.
func LoadExecutionConfig(db *gorm.DB) (ExecutionConfig, error) {
	config := ExecutionConfig{ID: executionConfigID}
	err := db.First(&config, executionConfigID).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return config, nil
	}
	return config, err
}

// SaveExecutionConfig replaces the singleton configuration.
func SaveExecutionConfig(db *gorm.DB, config ExecutionConfig) error {
	if err := config.Validate(); err != nil {
		return err
	}
	config.ID = executionConfigID
	return db.Save(&config).Error
}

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

// Merge overlays configured entries on a runtime environment while preserving
// unrelated runtime entries and their order.
func Merge(runtime []string, configured []EnvironmentVariable) []string {
	values := make(map[string]string, len(configured))
	for _, variable := range configured {
		values[variable.Name] = variable.Value
	}

	merged := make([]string, 0, len(runtime)+len(configured))
	applied := make(map[string]bool, len(configured))
	for _, entry := range runtime {
		name, _, hasValue := strings.Cut(entry, "=")
		value, configuredName := values[name]
		if hasValue && configuredName {
			if !applied[name] {
				merged = append(merged, name+"="+value)
				applied[name] = true
			}
			continue
		}
		merged = append(merged, entry)
	}
	for _, variable := range configured {
		if !applied[variable.Name] {
			merged = append(merged, variable.Name+"="+variable.Value)
			applied[variable.Name] = true
		}
	}
	return merged
}
