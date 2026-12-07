package quarantine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	util "hippopotamus"
	"hippopotamus/users"

	"github.com/pquerna/otp/totp"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestUserRoutesProvisionAndVerifyTOTP(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "users.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&users.UserModel{}, &MatchModel{}, &SessionModel{}, &QuarantineModel{}); err != nil {
		t.Fatal(err)
	}
	session := util.Session{Db: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	router := NewPoller(Controller{Session: session}, session).App

	request := httptest.NewRequest(http.MethodPost, "/users", bytes.NewBufferString("{\"name\":\"alice\"}"))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated {
		t.Fatalf("create user status = %d, body = %s", response.Code, response.Body.String())
	}
	var setup map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &setup); err != nil {
		t.Fatal(err)
	}
	name, secret, setupURL := setup["name"], setup["secret"], setup["otpauth_url"]
	if name != "alice" || secret == "" || setupURL == "" {
		t.Fatalf("incomplete setup response: %+v", setup)
	}

	// An unverified enrollment must not authenticate against the secure route.
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	secureRequest := httptest.NewRequest(http.MethodGet, "/secure", nil)
	secureRequest.Header.Set("X-TOTP-Username", "alice")
	secureRequest.Header.Set("X-TOTP-Passcode", code)
	secureResponse := httptest.NewRecorder()
	router.ServeHTTP(secureResponse, secureRequest)
	if secureResponse.Code != http.StatusUnauthorized {
		t.Fatalf("secure route before enrollment status = %d, want %d", secureResponse.Code, http.StatusUnauthorized)
	}

	verify := func(code string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/users/alice/totp/verify", bytes.NewBufferString(fmt.Sprintf("{\"code\":%q}", code)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	invalidResponse := verify("000000")
	if invalidResponse.Code != http.StatusUnauthorized {
		t.Fatalf("invalid code status = %d, body = %s", invalidResponse.Code, invalidResponse.Body.String())
	}
	if bytes.Contains(invalidResponse.Body.Bytes(), []byte(secret)) {
		t.Fatal("invalid-code response leaked TOTP secret")
	}

	code, err = totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verifyResponse := verify(code)
	if verifyResponse.Code != http.StatusOK {
		t.Fatalf("valid code status = %d, body = %s", verifyResponse.Code, verifyResponse.Body.String())
	}
	if bytes.Contains(verifyResponse.Body.Bytes(), []byte(secret)) {
		t.Fatal("verification response leaked TOTP secret")
	}

	secureRequest = httptest.NewRequest(http.MethodGet, "/secure", nil)
	secureRequest.Header.Set("X-TOTP-Username", "alice")
	secureRequest.Header.Set("X-TOTP-Passcode", code)
	secureResponse = httptest.NewRecorder()
	router.ServeHTTP(secureResponse, secureRequest)
	if secureResponse.Code != http.StatusOK {
		t.Fatalf("secure route after enrollment status = %d, body = %s", secureResponse.Code, secureResponse.Body.String())
	}

	duplicate := httptest.NewRequest(http.MethodPost, "/users", bytes.NewBufferString("{\"name\":\"alice\"}"))
	duplicate.Header.Set("Content-Type", "application/json")
	duplicateResponse := httptest.NewRecorder()
	router.ServeHTTP(duplicateResponse, duplicate)
	if duplicateResponse.Code != http.StatusConflict {
		t.Fatalf("duplicate user status = %d, body = %s", duplicateResponse.Code, duplicateResponse.Body.String())
	}
}
