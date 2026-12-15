// Package tlsconfig loads the optional certificate pair shared by HTTP services.
package tlsconfig

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
)

const (
	CertFileEnv     = "HIPPO_TLS_CERT_FILE"
	KeyFileEnv      = "HIPPO_TLS_KEY_FILE"
	DefaultCertFile = "/run/hippopotamus/tls/tls.crt"
	DefaultKeyFile  = "/run/hippopotamus/tls/tls.key"
)

// Load returns nil when TLS is not configured. When configured, it loads and
// validates the certificate and private key before the HTTP listener starts.
func Load() (*tls.Config, error) {
	certFile, keyFile := os.Getenv(CertFileEnv), os.Getenv(KeyFileEnv)
	if certFile == "" && keyFile == "" {
		certExists, err := fileExists(DefaultCertFile)
		if err != nil {
			return nil, fmt.Errorf("check default TLS certificate: %w", err)
		}
		keyExists, err := fileExists(DefaultKeyFile)
		if err != nil {
			return nil, fmt.Errorf("check default TLS key: %w", err)
		}
		if !certExists && !keyExists {
			return nil, nil
		}
		if !certExists || !keyExists {
			return nil, errors.New("both default TLS certificate and key files must exist")
		}
		certFile, keyFile = DefaultCertFile, DefaultKeyFile
	}
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("both %s and %s must be configured", CertFileEnv, KeyFileEnv)
	}

	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate and key: %w", err)
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}}, nil
}

// ExposeDefaultPaths makes entrypoint-provisioned files available to commands
// launched by the shell wrapper, even when sshd filters its environment.
func ExposeDefaultPaths(config *tls.Config) {
	if config == nil {
		return
	}
	if os.Getenv(CertFileEnv) == "" {
		_ = os.Setenv(CertFileEnv, DefaultCertFile)
	}
	if os.Getenv(KeyFileEnv) == "" {
		_ = os.Setenv(KeyFileEnv, DefaultKeyFile)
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
