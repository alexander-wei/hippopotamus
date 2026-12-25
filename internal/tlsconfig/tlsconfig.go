// Package tlsconfig loads the optional certificate pair shared by HTTP services.
package tlsconfig

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
)

const (
	CertFileEnv     = "HIPPO_TLS_CERT_FILE"
	KeyFileEnv      = "HIPPO_TLS_KEY_FILE"
	ConfigFile      = "/etc/hippo/hippo.conf"
	DefaultCertFile = "/run/hippopotamus/tls/tls.crt"
	DefaultKeyFile  = "/run/hippopotamus/tls/tls.key"
)

// Load returns nil when TLS is not configured. When configured, it loads and
// validates the certificate and private key before the HTTP listener starts.
func Load() (*tls.Config, error) {
	return load(ConfigFile, DefaultCertFile, DefaultKeyFile, os.Getenv)
}

type filePaths struct {
	certFile string
	keyFile  string
}

func load(configFile, defaultCertFile, defaultKeyFile string, getenv func(string) string) (*tls.Config, error) {
	paths, err := resolvePaths(configFile, defaultCertFile, defaultKeyFile, getenv)
	if err != nil {
		return nil, err
	}
	if paths.certFile == "" {
		return nil, nil
	}

	certificate, err := tls.LoadX509KeyPair(paths.certFile, paths.keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate and key: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}, nil
}

// resolvePaths applies pair-level precedence: a complete environment pair,
// then a complete pair in the config file, then the existing default files.
func resolvePaths(configFile, defaultCertFile, defaultKeyFile string, getenv func(string) string) (filePaths, error) {
	configPaths, err := readConfig(configFile)
	if err != nil {
		return filePaths{}, err
	}

	certFile, keyFile := getenv(CertFileEnv), getenv(KeyFileEnv)
	if certFile != "" || keyFile != "" {
		if certFile == "" || keyFile == "" {
			return filePaths{}, fmt.Errorf("both %s and %s must be configured", CertFileEnv, KeyFileEnv)
		}
		return filePaths{certFile: certFile, keyFile: keyFile}, nil
	}
	if configPaths.certFile != "" {
		return configPaths, nil
	}

	certExists, err := fileExists(defaultCertFile)
	if err != nil {
		return filePaths{}, fmt.Errorf("check default TLS certificate: %w", err)
	}
	keyExists, err := fileExists(defaultKeyFile)
	if err != nil {
		return filePaths{}, fmt.Errorf("check default TLS key: %w", err)
	}
	if !certExists && !keyExists {
		return filePaths{}, nil
	}
	if !certExists || !keyExists {
		return filePaths{}, errors.New("both default TLS certificate and key files must exist")
	}
	return filePaths{certFile: defaultCertFile, keyFile: defaultKeyFile}, nil
}

func readConfig(path string) (filePaths, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return filePaths{}, nil
		}
		return filePaths{}, fmt.Errorf("read TLS config %s: %w", path, err)
	}
	defer file.Close()

	paths, err := parseConfig(file)
	if err != nil {
		return filePaths{}, fmt.Errorf("parse TLS config %s: %w", path, err)
	}
	return paths, nil
}

func parseConfig(reader io.Reader) (filePaths, error) {
	var paths filePaths
	scanner := bufio.NewScanner(reader)
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return filePaths{}, fmt.Errorf("line %d: expected key=value", lineNumber)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		// The JWT loader consumes this path-only setting when its environment
		// sources are absent; it does not affect TLS path resolution.
		if key == "quarantine_view_jwt_secret_file" {
			continue
		}
		if value == "" {
			return filePaths{}, fmt.Errorf("line %d: %s must not be empty", lineNumber, key)
		}
		switch key {
		case "tls_cert_file":
			if paths.certFile != "" {
				return filePaths{}, fmt.Errorf("line %d: duplicate tls_cert_file", lineNumber)
			}
			paths.certFile = value
		case "tls_key_file":
			if paths.keyFile != "" {
				return filePaths{}, fmt.Errorf("line %d: duplicate tls_key_file", lineNumber)
			}
			paths.keyFile = value
		default:
			return filePaths{}, fmt.Errorf("line %d: unsupported setting %q (supported: tls_cert_file, tls_key_file, quarantine_view_jwt_secret_file)", lineNumber, key)
		}
	}
	if err := scanner.Err(); err != nil {
		return filePaths{}, fmt.Errorf("read config: %w", err)
	}
	if (paths.certFile == "") != (paths.keyFile == "") {
		return filePaths{}, errors.New("tls_cert_file and tls_key_file must be configured together")
	}
	return paths, nil
}

// ExposeDefaultPaths makes the selected certificate paths available to
// commands launched by the shell wrapper, even when sshd filters its environment.
func ExposeDefaultPaths(config *tls.Config) {
	if config == nil {
		return
	}
	paths, err := resolvePaths(ConfigFile, DefaultCertFile, DefaultKeyFile, os.Getenv)
	if err != nil {
		return
	}
	if os.Getenv(CertFileEnv) == "" {
		_ = os.Setenv(CertFileEnv, paths.certFile)
	}
	if os.Getenv(KeyFileEnv) == "" {
		_ = os.Setenv(KeyFileEnv, paths.keyFile)
	}
}

// Serve uses HTTPS when config is non-nil and otherwise keeps the existing HTTP behavior.
func Serve(server *http.Server, listener net.Listener, config *tls.Config) error {
	if config == nil {
		return server.Serve(listener)
	}
	server.TLSConfig = config
	return server.ServeTLS(listener, "", "")
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}
