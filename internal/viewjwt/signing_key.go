// Package viewjwt loads the stable signing key used for quarantine-view JWTs.
package viewjwt

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

const (
	// SigningKeyEnv configures the signing key directly for secret-injected environments.
	SigningKeyEnv = "HIPPO_QUARANTINE_VIEW_JWT_SECRET"
	// SigningKeyFileEnv points to a protected file containing the signing key.
	SigningKeyFileEnv      = "HIPPO_QUARANTINE_VIEW_JWT_SECRET_FILE"
	minimumSigningKeyBytes = 32
)

// LoadSigningKey reads a stable secret from either the direct environment
// variable or a protected file path. The two sources are mutually exclusive.
func LoadSigningKey() ([]byte, error) {
	return loadSigningKey(os.LookupEnv, os.ReadFile)
}

func loadSigningKey(lookupEnv func(string) (string, bool), readFile func(string) ([]byte, error)) ([]byte, error) {
	secret, hasSecret := lookupEnv(SigningKeyEnv)
	secretFile, hasSecretFile := lookupEnv(SigningKeyFileEnv)
	if hasSecret && hasSecretFile {
		return nil, fmt.Errorf("configure only one of %s and %s", SigningKeyEnv, SigningKeyFileEnv)
	}

	var key []byte
	switch {
	case hasSecret:
		key = []byte(secret)
	case hasSecretFile:
		if strings.TrimSpace(secretFile) == "" {
			return nil, fmt.Errorf("%s must name a readable file containing a stable signing secret", SigningKeyFileEnv)
		}
		contents, err := readFile(secretFile)
		if err != nil {
			return nil, fmt.Errorf("read quarantine view JWT signing secret file: %w", err)
		}
		key = contents
	default:
		return nil, fmt.Errorf("quarantine view JWT signing secret is required; set %s or %s to a stable secret shared by all replicas (do not put it in hippo.conf)", SigningKeyEnv, SigningKeyFileEnv)
	}

	if err := validateSigningKey(key); err != nil {
		return nil, err
	}
	return append([]byte(nil), key...), nil
}

func validateSigningKey(key []byte) error {
	if len(key) < minimumSigningKeyBytes || strings.TrimSpace(string(key)) == "" {
		return errors.New("quarantine view JWT signing secret must contain at least 32 non-whitespace bytes")
	}
	return nil
}
