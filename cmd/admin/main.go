// Admin provisions a user and completes TOTP enrollment through the application API.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, &http.Client{Timeout: 15 * time.Second}); err != nil {
		fmt.Fprintln(os.Stderr, "admin:", err)
		os.Exit(1)
	}
}

func run(args []string, stdin io.Reader, stdout io.Writer, client *http.Client) error {
	flags := flag.NewFlagSet("admin", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	server := flags.String("server", envOrDefault("HIPPO_URL", "http://localhost:8080"), "application base URL")
	name := flags.String("name", "", "name for the new user")
	if err := flags.Parse(args); err != nil {
		return fmt.Errorf("parse arguments: %w", err)
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if strings.TrimSpace(*name) == "" {
		return errors.New("provide --name for the new user")
	}
	baseURL, err := url.Parse(strings.TrimRight(*server, "/"))
	if err != nil || (baseURL.Scheme != "http" && baseURL.Scheme != "https") || baseURL.Host == "" {
		return errors.New("--server must be an absolute http or https URL")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	setupBody, err := json.Marshal(map[string]string{"name": strings.TrimSpace(*name)})
	if err != nil {
		return errors.New("could not prepare user request")
	}
	setupURL := *baseURL
	setupURL.Path = strings.TrimRight(setupURL.Path, "/") + "/users"
	setupRequest, err := http.NewRequestWithContext(context.Background(), http.MethodPost, setupURL.String(), bytes.NewReader(setupBody))
	if err != nil {
		return errors.New("could not prepare user request")
	}
	setupRequest.Header.Set("Content-Type", "application/json")
	setupHTTPResponse, err := client.Do(setupRequest)
	if err != nil {
		return fmt.Errorf("could not reach application to create user: %w", err)
	}
	defer setupHTTPResponse.Body.Close()
	if setupHTTPResponse.StatusCode != http.StatusCreated {
		switch setupHTTPResponse.StatusCode {
		case http.StatusConflict:
			return errors.New("user creation failed: a user with that name already exists")
		case http.StatusBadRequest:
			return errors.New("user creation failed: provide a valid user name")
		default:
			return fmt.Errorf("user creation failed (HTTP %d)", setupHTTPResponse.StatusCode)
		}
	}
	var setup map[string]string
	if err := json.NewDecoder(io.LimitReader(setupHTTPResponse.Body, 1<<20)).Decode(&setup); err != nil {
		return errors.New("application returned an invalid TOTP setup response")
	}
	setupName, secret, setupURI := setup["name"], setup["secret"], setup["otpauth_url"]
	if setupName == "" || secret == "" || setupURI == "" {
		return errors.New("application returned incomplete TOTP setup material")
	}

	// This is the only point at which the setup secret is shown to the operator.
	if _, err := fmt.Fprintf(stdout, "User: %s\nAuthenticator URI: %s\nTOTP secret: %s\n", setupName, setupURI, secret); err != nil {
		return errors.New("could not display TOTP setup material")
	}
	if _, err := fmt.Fprint(stdout, "Enter the current authenticator code: "); err != nil {
		return errors.New("could not display enrollment prompt")
	}
	code, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return errors.New("could not read authenticator code")
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return errors.New("no authenticator code supplied; enrollment was not completed")
	}

	verifyURL := *baseURL
	verifyURL.Path = strings.TrimRight(verifyURL.Path, "/") + "/users/" + url.PathEscape(setupName) + "/totp/verify"
	verifyBody, err := json.Marshal(map[string]string{"code": code})
	if err != nil {
		return errors.New("could not prepare TOTP verification")
	}
	verifyRequest, err := http.NewRequestWithContext(context.Background(), http.MethodPost, verifyURL.String(), bytes.NewReader(verifyBody))
	if err != nil {
		return errors.New("could not prepare TOTP verification")
	}
	verifyRequest.Header.Set("Content-Type", "application/json")
	verifyHTTPResponse, err := client.Do(verifyRequest)
	if err != nil {
		return fmt.Errorf("could not reach application to verify TOTP: %w", err)
	}
	defer verifyHTTPResponse.Body.Close()
	if verifyHTTPResponse.StatusCode == http.StatusUnauthorized {
		return errors.New("TOTP code was rejected; enter a current code and run the command again")
	}
	if verifyHTTPResponse.StatusCode != http.StatusOK {
		return fmt.Errorf("TOTP enrollment failed (HTTP %d)", verifyHTTPResponse.StatusCode)
	}
	var result map[string]interface{}
	if err := json.NewDecoder(io.LimitReader(verifyHTTPResponse.Body, 1<<20)).Decode(&result); err != nil ||
		result["enrolled"] != true || result["name"] != setupName {
		return errors.New("application did not confirm TOTP enrollment")
	}
	_, err = fmt.Fprintf(stdout, "TOTP enrollment complete for %s.\n", setupName)
	return err
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
