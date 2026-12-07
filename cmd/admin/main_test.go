package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

const testSecret = "JBSWY3DPEHPK3PXP"

func TestAdminRouterServesHTML(t *testing.T) {
	router := (&adminServer{}).router()
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want %d", response.Code, http.StatusOK)
	}
	if got := response.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
		t.Fatalf("content type = %q, want HTML", got)
	}
	if response.Body.Len() == 0 {
		t.Fatal("GET / returned an empty page")
	}
	if got := response.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
}

func TestAdminEnrollmentFlowUsesApplicationAPI(t *testing.T) {
	var created, verified bool
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/users":
			created = true
			if r.Method != http.MethodPost {
				t.Errorf("create method = %s, want POST", r.Method)
			}
			var request map[string]string
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode create request: %v", err)
			}
			if request["name"] != "alice" {
				t.Errorf("create name = %q, want alice", request["name"])
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(setupResponse{
				Name: "alice", Secret: testSecret, OTPAuthURL: "otpauth://totp/hippo:alice?secret=" + testSecret,
			})
		case "/v1/users/alice/totp/verify":
			verified = true
			if r.Method != http.MethodPost {
				t.Errorf("verify method = %s, want POST", r.Method)
			}
			var request map[string]string
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode verify request: %v", err)
			}
			if request["code"] != "123456" {
				t.Errorf("verify code = %q, want 123456", request["code"])
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"name": "alice", "enrolled": true})
		default:
			t.Errorf("unexpected API path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer api.Close()

	base, err := parseAPIBase(api.URL + "/v1")
	if err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	router := (&adminServer{apiBase: base, client: api.Client()}).router()

	create := httptest.NewRecorder()
	router.ServeHTTP(create, httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":" alice "}`)))
	if create.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", create.Code, create.Body.String())
	}
	if create.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("setup response was not marked no-store")
	}
	var setup setupResponse
	if err := json.Unmarshal(create.Body.Bytes(), &setup); err != nil {
		t.Fatal(err)
	}
	if setup.Name != "alice" || setup.Secret != testSecret || setup.OTPAuthURL == "" || setup.QRCodePNG == "" {
		t.Fatalf("unexpected setup response: %+v", setup)
	}
	qrBytes, err := base64.StdEncoding.DecodeString(setup.QRCodePNG)
	if err != nil {
		t.Fatalf("decode QR PNG: %v", err)
	}
	qrImage, err := png.DecodeConfig(bytes.NewReader(qrBytes))
	if err != nil {
		t.Fatalf("decode QR PNG image: %v", err)
	}
	if qrImage.Width != 200 || qrImage.Height != 200 {
		t.Fatalf("QR image dimensions = %dx%d, want 200x200", qrImage.Width, qrImage.Height)
	}

	verify := httptest.NewRecorder()
	router.ServeHTTP(verify, httptest.NewRequest(http.MethodPost, "/api/users/alice/totp/verify", strings.NewReader(`{"code":"123456"}`)))
	if verify.Code != http.StatusOK {
		t.Fatalf("verify status = %d, body = %s", verify.Code, verify.Body.String())
	}
	if strings.Contains(verify.Body.String(), testSecret) || strings.Contains(verify.Body.String(), "123456") {
		t.Fatalf("verification response leaked enrollment material: %s", verify.Body.String())
	}
	if !created || !verified {
		t.Fatalf("API calls: created=%v verified=%v", created, verified)
	}
}

func TestAdminCreationFailureIsActionableAndDoesNotLeakAPIResponse(t *testing.T) {
	const sensitive = "api-secret-must-not-leak"
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":"duplicate; `+sensitive+`"}`)
	}))
	defer api.Close()
	base, err := parseAPIBase(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	router := (&adminServer{apiBase: base, client: api.Client()}).router()

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":"alice"}`)))
	if response.Code != http.StatusConflict || !strings.Contains(response.Body.String(), "already exists") {
		t.Fatalf("duplicate response = %d, %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), sensitive) {
		t.Fatal("creation error leaked API response data")
	}
}

func TestAdminUnavailableAPIIsActionable(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	apiURL := api.URL
	api.Close()
	base, err := parseAPIBase(apiURL)
	if err != nil {
		t.Fatal(err)
	}
	router := (&adminServer{apiBase: base, client: &http.Client{}}).router()

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":"alice"}`)))
	if response.Code != http.StatusBadGateway || !strings.Contains(response.Body.String(), "Check its address and availability") {
		t.Fatalf("unavailable API response = %d, %s", response.Code, response.Body.String())
	}
}

func TestAdminVerificationRejectsInvalidCodeWithoutLeakingSetupSecret(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"invalid code; `+testSecret+`"}`)
	}))
	defer api.Close()
	base, err := parseAPIBase(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	router := (&adminServer{apiBase: base, client: api.Client()}).router()

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/users/alice/totp/verify", strings.NewReader(`{"code":"000000"}`)))
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "device time") {
		t.Fatalf("invalid-code response = %d, %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), testSecret) || strings.Contains(response.Body.String(), "000000") {
		t.Fatalf("verification error leaked sensitive data: %s", response.Body.String())
	}
}

func TestAdminRejectsMalformedSetupResponse(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"name":"alice","secret":"secret-only"}`)
	}))
	defer api.Close()
	base, err := parseAPIBase(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	router := (&adminServer{apiBase: base, client: api.Client()}).router()

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":"alice"}`)))
	if response.Code != http.StatusBadGateway || !strings.Contains(response.Body.String(), "incomplete") {
		t.Fatalf("malformed setup response = %d, %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "secret-only") {
		t.Fatal("malformed setup error leaked secret")
	}
}

func TestParseAPIBaseRequiresAbsoluteHTTPURL(t *testing.T) {
	for _, value := range []string{"", "/relative", "ftp://example.com", "http://example.com/path?token=secret"} {
		if _, err := parseAPIBase(value); err == nil {
			t.Errorf("parseAPIBase(%q) succeeded, want an error", value)
		}
	}
}
