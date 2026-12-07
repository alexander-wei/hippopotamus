package common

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

func (tags *Tags) GetName() string {
	return tags.toMap()["name"]
}
