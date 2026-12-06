package quarantine

import (
	"hippopotamus/common"
	"regexp"

	"gorm.io/gorm"
)

// models

type MatchModel struct {
	gorm.Model
	//Tags    []Tag
	common.Tags
	Pattern string
}

func (this MatchModel) Match(content string) bool {
	if matched, err := regexp.MatchString(this.Pattern, content); err == nil {
		return matched
	}
	return false
}
