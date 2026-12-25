package viewjwt

import (
	"testing"
	"time"
)

func TestIssueValidateQuarantineReadToken(t *testing.T) {
	signed, _, _ := Issue([]byte("a-stable-signing-secret-with-at-least-32-bytes"), "alice", time.Now())
	if claims, err := Validate(signed, []byte("a-stable-signing-secret-with-at-least-32-bytes")); err != nil || claims.Subject != "alice" || claims.Scope != QuarantineScope || claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time) != TokenLifetime {
		t.Fatal("issued token failed quarantine-read validation")
	}
}
