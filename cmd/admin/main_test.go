package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const testSecret = "JBSWY3DPEHPK3PXP"

func TestRunCreatesUserAndCompletesTOTPEnrollment(t *testing.T) {
	var created, verified bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users":
			created = true
			if r.Method != http.MethodPost {
				t.Errorf("create method = %s, want POST", r.Method)
			}
			var request map[string]string
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode create body: %v", err)
			}
			if request["name"] != "alice" {
				t.Errorf("create name = %q, want alice", request["name"])
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"name": "alice", "secret": testSecret, "otpauth_url": "otpauth://totp/hippo:alice?secret=" + testSecret,
			})
		case "/users/alice/totp/verify":
			verified = true
			var request map[string]string
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode verification body: %v", err)
			}
			if request["code"] != "123456" {
				t.Errorf("submitted code = %q, want 123456", request["code"])
			}
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"name": "alice", "enrolled": true})
		default:
			t.Errorf("unexpected request path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	var output strings.Builder
	err := run([]string{"--server", server.URL, "--name", "alice"}, strings.NewReader("123456\n"), &output, server.Client())
	if err != nil {
		t.Fatalf("run returned error: %v", err)
	}
	if !created || !verified {
		t.Fatalf("requests: created=%v verified=%v", created, verified)
	}
	for _, want := range []string{testSecret, "otpauth://totp/hippo:alice", "TOTP enrollment complete for alice"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("output %q does not include %q", output.String(), want)
		}
	}
	if strings.Contains(output.String(), "123456") {
		t.Fatal("CLI echoed the authenticator code")
	}
}

func TestRunReportsUserCreationFailureWithoutResponseBody(t *testing.T) {
	const sensitive = "do-not-show-this-secret"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, "{\"error\":\"duplicate, "+sensitive+"\"}")
	}))
	defer server.Close()

	var output strings.Builder
	err := run([]string{"--server", server.URL, "--name", "alice"}, strings.NewReader(""), &output, server.Client())
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected actionable duplicate error, got %v", err)
	}
	if strings.Contains(err.Error(), sensitive) || strings.Contains(output.String(), sensitive) {
		t.Fatal("creation error leaked server response data")
	}
}

func TestRunRejectsInvalidTOTPWithoutLeakingResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/users" {
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"name": "alice", "secret": testSecret, "otpauth_url": "otpauth://totp/hippo:alice?secret=" + testSecret,
			})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "{\"error\":\"invalid code; "+testSecret+"\"}")
	}))
	defer server.Close()

	var output strings.Builder
	err := run([]string{"--server", server.URL, "--name", "alice"}, strings.NewReader("000000\n"), &output, server.Client())
	if err == nil || !strings.Contains(err.Error(), "code was rejected") {
		t.Fatalf("expected invalid-code error, got %v", err)
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Fatalf("verification error leaked TOTP setup secret: %v", err)
	}
}
