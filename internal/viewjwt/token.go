package viewjwt

import (
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	Issuer          = "hippopotamus"
	Audience        = "hippopotamus-quarantine"
	QuarantineScope = "quarantine:read"
	CookieName      = "hippo_quarantine_view"
	TokenLifetime   = 12 * time.Hour
)

// Claims identifies the enrolled user and limits the signed token to
// quarantine-read APIs.
type Claims struct {
	Scope string `json:"scope"`
	jwt.RegisteredClaims
}

// Issue creates a short-lived HS256 quarantine-read token. Its subject is for
// attribution; all enrolled users receive the same scope.
func Issue(key []byte, subject string, now time.Time) (string, time.Time, error) {
	if len(key) < minimumSigningKeyBytes || strings.TrimSpace(string(key)) == "" {
		return "", time.Time{}, errors.New("quarantine view JWT signing secret is invalid")
	}
	if strings.TrimSpace(subject) == "" {
		return "", time.Time{}, errors.New("quarantine view JWT subject is required")
	}

	issuedAt := now.UTC().Truncate(time.Second)
	expiresAt := issuedAt.Add(TokenLifetime)
	claims := Claims{
		Scope: QuarantineScope,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    Issuer,
			Subject:   subject,
			Audience:  jwt.ClaimStrings{Audience},
			IssuedAt:  jwt.NewNumericDate(issuedAt),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(key)
	if err != nil {
		return "", time.Time{}, err
	}
	return signed, expiresAt, nil
}
