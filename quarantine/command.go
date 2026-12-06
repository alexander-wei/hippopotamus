package quarantine

import (
	"fmt"
	"slices"
	"strings"
)

type Command struct {
	Command0    string   `gorm:"serializer:json"`
	CommandArgs []string `gorm:"serializer:json"`
}

type Matchable interface {
	Match(content string) bool
}

func (this *Command) toString() string {
	return fmt.Sprintf("%s", strings.Join(slices.Concat([]string{this.Command0}, this.CommandArgs), " "))
}

func (this *Command) Matches(matches []Matchable) []Matchable {
	matched := []Matchable{}
	thisToStr := this.toString()
	thisToStr += ""

	for _, match := range matches {
		if match.Match(this.toString()) {
			matched = append(matched, match)
		}
	}
	return matched
}

func (this *Command) AuthorizesTheCommand() {

}
