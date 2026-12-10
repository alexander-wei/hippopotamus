package quarantine

import (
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
)

func TestSessionReleaseFlowRequiresTOTPAndReleasesQuarantine(t *testing.T) {
	db, err := openTestDB(filepath.Join(t.TempDir(), "release.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&users.UserModel{}, &MatchModel{}, &SessionModel{}, &QuarantineModel{}); err != nil {
		t.Fatal(err)
	}

	const (
		sessionUUID = "550e8400-e29b-41d4-a716-446655440000"
		totpSecret  = "JBSWY3DPEHPK3PXP"
	)
	user := users.UserModel{
		Name:         "alice",
		Key:          users.Key{Secret: totpSecret},
		TOTPEnrolled: true,
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	sessionModel := SessionModel{Uuid: sessionUUID}
	if err := db.Create(&sessionModel).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&QuarantineModel{SessionID: sessionModel.ID}).Error; err != nil {
		t.Fatal(err)
	}

	session := util.Session{Db: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	router := NewApplicationRouter(session)

	flowResponse := httptest.NewRecorder()
	router.ServeHTTP(flowResponse, httptest.NewRequest(http.MethodGet, "/sessions/"+sessionUUID+"/release", nil))
	if flowResponse.Code != http.StatusOK {
		t.Fatalf("release flow status = %d, want %d", flowResponse.Code, http.StatusOK)
	}
	if flowResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("release flow Cache-Control = %q, want no-store", flowResponse.Header().Get("Cache-Control"))
	}
	if flowResponse.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("release flow is missing its content security policy")
	}

	allowURL := "/secure/sessions/" + sessionUUID + "/allow"
	requestAllow := func(code string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, allowURL, nil)
		if code != "" {
			request.Header.Set("X-TOTP-Passcode", code)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	for _, code := range []string{"", "000000"} {
		response := requestAllow(code)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("allow status with code %q = %d, want %d", code, response.Code, http.StatusUnauthorized)
		}
		var quarantines []QuarantineModel
		if err := db.Where("session_id = ?", sessionModel.ID).Find(&quarantines).Error; err != nil {
			t.Fatal(err)
		}
		if len(quarantines) != 1 {
			t.Fatalf("invalid code changed quarantine state: found %d rows, want 1", len(quarantines))
		}
	}

	code, err := totp.GenerateCode(totpSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	response := requestAllow(code)
	if response.Code != http.StatusOK {
		t.Fatalf("allow status with valid code = %d, want %d; body=%s", response.Code, http.StatusOK, response.Body.String())
	}

	var quarantines []QuarantineModel
	if err := db.Where("session_id = ?", sessionModel.ID).Find(&quarantines).Error; err != nil {
		t.Fatal(err)
	}
	if len(quarantines) != 0 {
		t.Fatalf("valid code left %d quarantine rows, want 0", len(quarantines))
	}
}
