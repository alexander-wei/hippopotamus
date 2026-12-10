package common

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestTagsJSONRoundTripUsesStableKeyValueFields(t *testing.T) {
	// Arrange.
	tags := Tags{Tags: []Tag{{Key: "team", Value: "platform"}, {Key: "priority", Value: "high"}}}

	// Act.
	encoded, err := json.Marshal(tags)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(encoded), `{"tags":[{"key":"team","value":"platform"},{"key":"priority","value":"high"}]}`; got != want {
		t.Fatalf("JSON = %s, want %s", got, want)
	}

	var decoded Tags
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	// Assert.
	if !reflect.DeepEqual(decoded, tags) {
		t.Fatalf("round-tripped tags = %#v, want %#v", decoded, tags)
	}
}

func TestTagJSONRejectsMalformedEntries(t *testing.T) {
	for _, input := range []string{
		`{"tags":[{}]}`,
		`{"tags":[{"key":" ","value":"x"}]}`,
		`{"tags":[{"key":"x","value":""}]}`,
		`{"tags":[{"key":7,"value":"x"}]}`,
	} {
		t.Run(input, func(t *testing.T) {
			// Arrange.
			var tags Tags
			// Act.
			if err := json.Unmarshal([]byte(input), &tags); err != nil {
				return // Wrong field types are malformed JSON input.
			}
			// Assert.
			if err := tags.Validate(); err == nil {
				t.Fatalf("accepted malformed tags %s", input)
			}
		})
	}
}

func TestTagsValidateAndSetPreserveUnrelatedTags(t *testing.T) {
	// Arrange.
	tags := Tags{Tags: []Tag{{Key: "team", Value: "platform"}, {Key: "priority", Value: "normal"}}}
	// Act.
	if err := tags.Set("priority", "high"); err != nil {
		t.Fatal(err)
	}
	if err := tags.Set("owner", "infra"); err != nil {
		t.Fatal(err)
	}
	// Assert.
	if want := (Tags{Tags: []Tag{{Key: "team", Value: "platform"}, {Key: "priority", Value: "high"}, {Key: "owner", Value: "infra"}}}); !reflect.DeepEqual(tags, want) {
		t.Fatalf("tags after add/update = %#v, want %#v", tags, want)
	}

	for _, invalid := range [][2]string{{"", "value"}, {"key", "  "}} {
		// Arrange.
		before := append([]Tag(nil), tags.Tags...)
		// Act.
		if err := tags.Set(invalid[0], invalid[1]); err == nil {
			t.Fatalf("accepted empty tag key/value %q/%q", invalid[0], invalid[1])
		}
		// Assert.
		if !reflect.DeepEqual(tags.Tags, before) {
			t.Fatalf("invalid update changed tags: %#v", tags.Tags)
		}
	}

	// Arrange.
	duplicate := Tags{Tags: []Tag{{Key: "same", Value: "one"}, {Key: "same", Value: "two"}}}
	// Act and assert.
	if err := duplicate.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("duplicate validation error = %v, want duplicate-key error", err)
	}
}
