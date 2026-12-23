package viewjwt

import (
	"bytes"
	"strings"
	"testing"
)

func TestSigningKeyValidation(t *testing.T) {
	if validateSigningKey([]byte("short")) == nil || validateSigningKey([]byte(strings.Repeat(" ", minimumSigningKeyBytes))) == nil || validateSigningKey(bytes.Repeat([]byte("x"), minimumSigningKeyBytes)) != nil {
		t.Fatal("signing key validation accepted an invalid key or rejected a valid key")
	}
}
