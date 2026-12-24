package viewjwt

import (
	"errors"
	"os"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// Validate verifies an issued quarantine-view token and its fixed read-only
// claims. It never consults user state, so enrollment resets and deletion do
// not revoke already-issued tokens before expiry.
func Validate(signed string, key []byte) (*Claims, error) {
	if err := validateSigningKey(key); err != nil {
		return nil, errors.New("quarantine view JWT signing secret is invalid")
	}
	if strings.TrimSpace(signed) == "" {
		return nil, errors.New("quarantine view JWT is missing")
	}

	claims := &Claims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(Issuer),
		jwt.WithAudience(Audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	)
	token, err := parser.ParseWithClaims(signed, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodHS256 {
			return nil, errors.New("quarantine view JWT uses an unexpected signing method")
		}
		return key, nil
	})
	if err != nil {
		return nil, err
	}
	if token == nil || !token.Valid {
		return nil, errors.New("quarantine view JWT is invalid")
	}
	if strings.TrimSpace(claims.Subject) == "" {
		return nil, errors.New("quarantine view JWT subject is missing")
	}
	if claims.Scope != QuarantineScope {
		return nil, errors.New("quarantine view JWT scope is invalid")
	}
	if claims.IssuedAt == nil || claims.ExpiresAt == nil || claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time) != TokenLifetime {
		return nil, errors.New("quarantine view JWT lifetime is invalid")
	}
	if len(claims.Audience) != 1 || claims.Audience[0] != Audience {
		return nil, errors.New("quarantine view JWT audience is invalid")
	}
	return claims, nil
}

// ExposeDefaultSigningKeyFile restores the Compose secret-file path in shell
// processes launched through sshd, which may filter the container environment.
// It only configures the path; it does not read or expose the key contents.
func ExposeDefaultSigningKeyFile() {
	if _, exists := os.LookupEnv(SigningKeyEnv); exists {
		return
	}
	if _, exists := os.LookupEnv(SigningKeyFileEnv); exists {
		return
	}
	if info, err := os.Stat(DefaultSigningKeyFile); err == nil && info.Mode().IsRegular() {
		_ = os.Setenv(SigningKeyFileEnv, DefaultSigningKeyFile)
	}
}

const DefaultSigningKeyFile = "/run/hippopotamus/quarantine-view-jwt-signing-key"
