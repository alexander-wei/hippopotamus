package common

import (
	"errors"
	"fmt"
	"strings"
)

// Tag is a key/value label shared by CMS entities.
type Tag struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Validate rejects tags that cannot be used as meaningful key/value metadata.
func (tag Tag) Validate() error {
	if strings.TrimSpace(tag.Key) == "" {
		return errors.New("tag key must not be empty")
	}
	if strings.TrimSpace(tag.Value) == "" {
		return errors.New("tag value must not be empty")
	}
	return nil
}

// Tags stores key/value metadata as a JSON array in SQLite and API responses.
type Tags struct {
	Tags []Tag `json:"tags" gorm:"serializer:json"`
}

// Validate rejects empty tags and duplicate keys.
func (tags Tags) Validate() error {
	seen := make(map[string]struct{}, len(tags.Tags))
	for index, tag := range tags.Tags {
		if err := tag.Validate(); err != nil {
			return fmt.Errorf("tag %d: %w", index, err)
		}
		if _, exists := seen[tag.Key]; exists {
			return fmt.Errorf("tag %d: duplicate key %q", index, tag.Key)
		}
		seen[tag.Key] = struct{}{}
	}
	return nil
}

// Set adds a tag or updates its value without replacing unrelated tags.
func (tags *Tags) Set(key, value string) error {
	if tags == nil {
		return errors.New("tags cannot be nil")
	}
	candidate := Tag{Key: key, Value: value}
	if err := candidate.Validate(); err != nil {
		return err
	}
	if err := tags.Validate(); err != nil {
		return err
	}
	for index := range tags.Tags {
		if tags.Tags[index].Key == key {
			tags.Tags[index].Value = value
			return nil
		}
	}
	tags.Tags = append(tags.Tags, candidate)
	return nil
}

// Get returns a tag's value and whether the key exists.
func (tags Tags) Get(key string) (string, bool) {
	for _, tag := range tags.Tags {
		if tag.Key == key {
			return tag.Value, true
		}
	}
	return "", false
}

// GetName preserves the legacy convenience lookup for the "name" tag.
func (tags *Tags) GetName() string {
	if tags == nil {
		return ""
	}
	value, _ := tags.Get("name")
	return value
}
