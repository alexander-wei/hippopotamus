package quarantine

import (
	"hippopotamus/common"
	"testing"

	"github.com/go-openapi/testify/v2/assert"
)

var Model MatchModel = MatchModel{
	Tags:    common.Tags{},
	Pattern: "^content$",
}

func TestDoesMatch(t *testing.T) {
	assert.True(t, Model.Match("content"))
}

func TestDoesNotMatch(t *testing.T) {
	assert.False(t, Model.Match("content "))
}
