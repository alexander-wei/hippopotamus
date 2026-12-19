package tlsconfig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseConfig(t *testing.T) {
	got, err := parseConfig(strings.NewReader("# TLS file paths\n\ntls_cert_file = /etc/hippo/cert.pem\ntls_key_file=/etc/hippo/key.pem\n"))
	if err != nil {
		t.Fatalf("parseConfig() error = %v", err)
	}
	if got.certFile != "/etc/hippo/cert.pem" || got.keyFile != "/etc/hippo/key.pem" {
		t.Fatalf("parseConfig() = %#v", got)
	}
}

func TestParseConfigRejectsMalformedEntries(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{name: "missing equals", text: "tls_cert_file /cert.pem", want: "expected key=value"},
		{name: "empty path", text: "tls_cert_file=\ntls_key_file=/key.pem", want: "must not be empty"},
		{name: "partial pair", text: "tls_cert_file=/cert.pem", want: "must be configured together"},
		{name: "duplicate", text: "tls_cert_file=/cert.pem\ntls_cert_file=/other.pem\ntls_key_file=/key.pem", want: "duplicate tls_cert_file"},
		{name: "unknown setting", text: "database_path=/var/lib/hippo.db", want: "unsupported setting"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseConfig(strings.NewReader(tc.text))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parseConfig() error = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestLoadAbsentConfigPreservesDefaultBehavior(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "missing.conf")
	certFile, keyFile := filepath.Join(dir, "default.crt"), filepath.Join(dir, "default.key")

	got, err := load(configFile, certFile, keyFile, noEnv)
	if err != nil || got != nil {
		t.Fatalf("load() without config/default pair = (%v, %v), want (nil, nil)", got, err)
	}

	writeKeyPair(t, certFile, keyFile)
	got, err = load(configFile, certFile, keyFile, noEnv)
	if err != nil || got == nil {
		t.Fatalf("load() with default pair = (%v, %v), want configured TLS", got, err)
	}
	if got.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %d, want TLS 1.2", got.MinVersion)
	}

	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	if _, err := load(configFile, certFile, keyFile, noEnv); err == nil || !strings.Contains(err.Error(), "both default TLS certificate and key files must exist") {
		t.Fatalf("load() with partial defaults error = %v", err)
	}
}

func TestLoadConfigAndEnvironmentPrecedence(t *testing.T) {
	dir := t.TempDir()
	configCert, configKey := filepath.Join(dir, "config.crt"), filepath.Join(dir, "config.key")
	envCert, envKey := filepath.Join(dir, "env.crt"), filepath.Join(dir, "env.key")
	writeKeyPair(t, configCert, configKey)
	writeKeyPair(t, envCert, envKey)
	configFile := filepath.Join(dir, "hippo.conf")
	writeConfig(t, configFile, configCert, configKey)
	getenv := func(name string) string { return "" }

	got, err := load(configFile, filepath.Join(dir, "default.crt"), filepath.Join(dir, "default.key"), getenv)
	if err != nil || got == nil {
		t.Fatalf("load() with config pair = (%v, %v)", got, err)
	}

	// A valid environment pair must win even when the config pair points at
	// files that do not exist.
	writeConfig(t, configFile, filepath.Join(dir, "missing.crt"), filepath.Join(dir, "missing.key"))
	getenv = func(name string) string {
		if name == CertFileEnv {
			return envCert
		}
		if name == KeyFileEnv {
			return envKey
		}
		return ""
	}
	got, err = load(configFile, filepath.Join(dir, "default.crt"), filepath.Join(dir, "default.key"), getenv)
	if err != nil || got == nil {
		t.Fatalf("load() with environment pair = (%v, %v)", got, err)
	}
}

func TestLoadRejectsPartialEnvironmentPairEvenWithConfig(t *testing.T) {
	dir := t.TempDir()
	configCert, configKey := filepath.Join(dir, "config.crt"), filepath.Join(dir, "config.key")
	writeKeyPair(t, configCert, configKey)
	configFile := filepath.Join(dir, "hippo.conf")
	writeConfig(t, configFile, configCert, configKey)
	getenv := func(name string) string {
		if name == CertFileEnv {
			return filepath.Join(dir, "override.crt")
		}
		return ""
	}
	if _, err := load(configFile, filepath.Join(dir, "default.crt"), filepath.Join(dir, "default.key"), getenv); err == nil || !strings.Contains(err.Error(), "both "+CertFileEnv+" and "+KeyFileEnv) {
		t.Fatalf("load() with partial environment pair error = %v", err)
	}
}

func TestLoadRejectsMalformedConfigBeforeUsingEnvironment(t *testing.T) {
	dir := t.TempDir()
	configFile := filepath.Join(dir, "hippo.conf")
	if err := os.WriteFile(configFile, []byte("tls_cert_file=/cert.pem\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	getenv := func(name string) string { return "/override/" + name }
	if _, err := load(configFile, filepath.Join(dir, "default.crt"), filepath.Join(dir, "default.key"), getenv); err == nil || !strings.Contains(err.Error(), "must be configured together") {
		t.Fatalf("load() with malformed config error = %v", err)
	}
}

func TestLoadRejectsMismatchedConfigPair(t *testing.T) {
	dir := t.TempDir()
	certFile, certKeyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "cert.key")
	otherCertFile, otherKeyFile := filepath.Join(dir, "other.crt"), filepath.Join(dir, "other.key")
	writeKeyPair(t, certFile, certKeyFile)
	writeKeyPair(t, otherCertFile, otherKeyFile)
	configFile := filepath.Join(dir, "hippo.conf")
	writeConfig(t, configFile, certFile, otherKeyFile)
	if _, err := load(configFile, filepath.Join(dir, "default.crt"), filepath.Join(dir, "default.key"), noEnv); err == nil || !strings.Contains(err.Error(), "private key does not match public key") {
		t.Fatalf("load() with mismatched selected pair error = %v", err)
	}
}

func TestLoadDoesNotExposePrivateKeyContentsInErrors(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	writeKeyPair(t, certFile, keyFile)
	const keyMarker = "PRIVATE_KEY_CONTENT_MUST_NOT_APPEAR"
	if err := os.WriteFile(keyFile, []byte(keyMarker), 0o600); err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(dir, "hippo.conf")
	writeConfig(t, configFile, certFile, keyFile)
	_, err := load(configFile, filepath.Join(dir, "default.crt"), filepath.Join(dir, "default.key"), noEnv)
	if err == nil {
		t.Fatal("load() with malformed key returned no error")
	}
	if strings.Contains(err.Error(), keyMarker) {
		t.Fatalf("load() error exposes private-key contents: %v", err)
	}
}

func noEnv(string) string { return "" }

func writeConfig(t *testing.T, path, certFile, keyFile string) {
	t.Helper()
	contents := fmt.Sprintf("tls_cert_file=%s\ntls_key_file=%s\n", certFile, keyFile)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeKeyPair(t *testing.T, certFile, keyFile string) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serialNumber,
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0o600); err != nil {
		t.Fatal(err)
	}
}
