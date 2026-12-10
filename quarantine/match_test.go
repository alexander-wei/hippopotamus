package quarantine

import (
	"hippopotamus/common"
	"testing"

	"github.com/go-openapi/testify/v2/assert"
)

func TestDoesMatch(t *testing.T) {
	// Arrange.
	model := MatchModel{Tags: common.Tags{}, Pattern: "^content$"}

	// Act.
	matched := model.Match("content")

	// Assert.
	assert.True(t, matched)
}

func TestDoesNotMatch(t *testing.T) {
	// Arrange.
	model := MatchModel{Tags: common.Tags{}, Pattern: "^content$"}

	// Act.
	matched := model.Match("content ")

	// Assert.
	assert.False(t, matched)
}
