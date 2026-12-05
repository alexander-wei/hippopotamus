package util

import (
	"regexp"

	"gorm.io/gorm"
)

// models

type Tag struct {
	key   string
	value string
}

type Tags struct {
	Tags []Tag `gorm:"serializer:json"`
}

func (tags *Tags) toMap() map[string]string {
	tagsMap := make(map[string]string, len(tags.Tags))
	for _, tag := range tags.Tags {
		tagsMap[tag.key] = tag.value
	}
	return tagsMap
}

type MatchModel struct {
	gorm.Model
	//Tags    []Tag
	Tags
	pattern string
}

func (this *MatchModel) Match(content string) bool {
	if matched, err := regexp.MatchString(this.pattern, content); err == nil {
		return matched
	}
	return false
}

// Sessions that require user authorization
type QuarantineModel struct {
	gorm.Model
	Match []MatchModel `gorm:"many2many"`
	Tags
}
