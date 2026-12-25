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
	SigningKeyFileEnv = "HIPPO_QUARANTINE_VIEW_JWT_SECRET_FILE"
	// SigningKeyConfigKey names a path-only setting in hippo.conf.
	SigningKeyConfigKey    = "quarantine_view_jwt_secret_file"
	HippoConfigFile        = "/etc/hippo/hippo.conf"
	minimumSigningKeyBytes = 32
)

// LoadSigningKey reads the stable secret from mutually exclusive environment
// sources, falling back to the path-only setting in hippo.conf.
func LoadSigningKey() ([]byte, error) {
	return loadSigningKey(os.LookupEnv, os.ReadFile, HippoConfigFile)
}

func loadSigningKey(lookupEnv func(string) (string, bool), readFile func(string) ([]byte, error), configFile string) ([]byte, error) {
	secret, hasSecret := lookupEnv(SigningKeyEnv)
	secretFile, hasSecretFile := lookupEnv(SigningKeyFileEnv)
	if hasSecret && hasSecretFile {
		return nil, fmt.Errorf("configure only one of %s and %s", SigningKeyEnv, SigningKeyFileEnv)
	}

	var key []byte
	if hasSecret {
		key = []byte(secret)
	} else {
		if !hasSecretFile {
			configContents, err := readFile(configFile)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					return nil, fmt.Errorf("read quarantine view config %s: %w", configFile, err)
				}
				return nil, missingSigningKeyError(configFile)
			}
			secretFile, err = signingKeyFileFromConfig(configContents)
			if err != nil {
				return nil, fmt.Errorf("parse quarantine view config %s: %w", configFile, err)
			}
			if secretFile == "" {
				return nil, missingSigningKeyError(configFile)
			}
		}
		if strings.TrimSpace(secretFile) == "" {
			return nil, fmt.Errorf("%s must name a readable file containing a stable signing secret", SigningKeyFileEnv)
		}
		contents, err := readFile(secretFile)
		if err != nil {
			return nil, errors.New("read quarantine view JWT signing secret file: check the configured path and permissions")
		}
		key = contents
	}

	if err := validateSigningKey(key); err != nil {
		return nil, err
	}
	return append([]byte(nil), key...), nil
}

func missingSigningKeyError(configFile string) error {
	return fmt.Errorf("quarantine view JWT signing secret is required; set %s or %s, or add %s=<protected-file-path> to %s (never put secret bytes in hippo.conf)", SigningKeyEnv, SigningKeyFileEnv, SigningKeyConfigKey, configFile)
}

func signingKeyFileFromConfig(contents []byte) (string, error) {
	var secretFile string
	for lineNumber, line := range strings.Split(string(contents), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return "", fmt.Errorf("line %d: expected key=value", lineNumber+1)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if key != SigningKeyConfigKey {
			continue
		}
		if value == "" {
			return "", fmt.Errorf("line %d: %s must name a protected file", lineNumber+1, SigningKeyConfigKey)
		}
		if secretFile != "" {
			return "", fmt.Errorf("line %d: duplicate %s", lineNumber+1, SigningKeyConfigKey)
		}
		secretFile = value
	}
	return secretFile, nil
}

func validateSigningKey(key []byte) error {
	if len(key) < minimumSigningKeyBytes || strings.TrimSpace(string(key)) == "" {
		return errors.New("quarantine view JWT signing secret must contain at least 32 non-whitespace bytes")
	}
	return nil
}
