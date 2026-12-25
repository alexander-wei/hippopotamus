package quarantine

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	util "hippopotamus"
	"hippopotamus/users"

	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
)

type releaseFixture struct {
	db        *gorm.DB
	router    http.Handler
	sessionID uint
	session   string
	secret    string
}

type deniedReleaseResponses struct {
	page    *httptest.ResponseRecorder
	missing *httptest.ResponseRecorder
	invalid *httptest.ResponseRecorder
}

func TestReleasePageCommandViewerIsResponsiveAndAccessible(t *testing.T) {
	for _, feature := range []string{
		`name="viewport" content="width=device-width, initial-scale=1"`,
		`overflow-wrap: anywhere;`,
		`aria-haspopup="dialog"`,
		`<dialog id="command-dialog" aria-labelledby="command-dialog-title">`,
		`commandDialog.showModal();`,
		`commandDialog.addEventListener("close", () => enlargeCommand.focus());`,
		`details.value = command;`,
		`checkExistingViewCookie();`,
	} {
		if !strings.Contains(releaseSessionPage, feature) {
			t.Errorf("release page is missing command-viewer feature %q", feature)
		}
	}
}

func TestSessionReleaseFlowRequiresTOTPAndReleasesQuarantine(t *testing.T) {
	// Arrange.
	fixture := arrangeReleaseFixture(t)
	// Act: request the page and attempt release without valid codes.
	denied := runDeniedReleaseAttempts(t, fixture)
	// Assert rejected attempts do not change the quarantine.
	assertDeniedRelease(t, fixture, denied)
	// Act: retry with a valid TOTP code.
	allowed := runValidRelease(t, fixture)
	// Assert the session is released.
	assertSessionReleased(t, fixture, allowed)
}

func arrangeReleaseFixture(t *testing.T) releaseFixture {
	t.Helper()
	db, err := openTestDB(filepath.Join(t.TempDir(), "release.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&users.UserModel{}, &MatchModel{}, &SessionModel{}, &QuarantineModel{}); err != nil {
		t.Fatal(err)
	}

	const sessionUUID = "550e8400-e29b-41d4-a716-446655440000"
	const totpSecret = "JBSWY3DPEHPK3PXP"
	user := users.UserModel{Name: "alice", Key: users.Key{Secret: totpSecret}, TOTPEnrolled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	session := SessionModel{Uuid: sessionUUID}
	if err := db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&QuarantineModel{SessionID: session.ID}).Error; err != nil {
		t.Fatal(err)
	}

	router := NewApplicationRouter(util.Session{Db: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, []byte("a-stable-signing-secret-with-at-least-32-bytes"))
	return releaseFixture{db: db, router: router, sessionID: session.ID, session: sessionUUID, secret: totpSecret}
}

func runDeniedReleaseAttempts(t *testing.T, fixture releaseFixture) deniedReleaseResponses {
	t.Helper()
	// Act.
	page := fixture.request("/sessions/"+fixture.session+"/release", "")
	missing := fixture.request("/secure/sessions/"+fixture.session+"/allow", "")
	invalid := fixture.request("/secure/sessions/"+fixture.session+"/allow", "000000")
	return deniedReleaseResponses{page: page, missing: missing, invalid: invalid}
}

func runValidRelease(t *testing.T, fixture releaseFixture) *httptest.ResponseRecorder {
	t.Helper()
	// Act.
	code, err := totp.GenerateCode(fixture.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return fixture.request("/secure/sessions/"+fixture.session+"/allow", code)
}

func (fixture releaseFixture) request(path, code string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, path, nil)
	if code != "" {
		request.Header.Set("X-TOTP-Passcode", code)
	}
	response := httptest.NewRecorder()
	fixture.router.ServeHTTP(response, request)
	return response
}

func assertDeniedRelease(t *testing.T, fixture releaseFixture, responses deniedReleaseResponses) {
	t.Helper()
	// Assert page availability and rejection of missing/invalid codes.
	if responses.page.Code != http.StatusOK ||
		responses.page.Header().Get("Cache-Control") != "no-store" ||
		responses.page.Header().Get("Content-Security-Policy") != releaseSessionPageContentSecurityPolicy() {
		t.Fatalf("release page status/headers = %d, %v", responses.page.Code, responses.page.Header())
	}
	if responses.missing.Code != http.StatusUnauthorized || responses.invalid.Code != http.StatusUnauthorized {
		t.Fatalf("rejected-code statuses = %d/%d, want unauthorized", responses.missing.Code, responses.invalid.Code)
	}
	if got := quarantinesForSession(t, fixture); got != 1 {
		t.Fatalf("rejected codes left %d quarantine rows, want 1", got)
	}
}

func assertSessionReleased(t *testing.T, fixture releaseFixture, response *httptest.ResponseRecorder) {
	t.Helper()
	// Assert success and the resulting state.
	if response.Code != http.StatusOK {
		t.Fatalf("valid-code status = %d, want %d; body=%s", response.Code, http.StatusOK, response.Body.String())
	}
	if got := quarantinesForSession(t, fixture); got != 0 {
		t.Fatalf("valid code left %d quarantine rows, want 0", got)
	}
}

func quarantinesForSession(t *testing.T, fixture releaseFixture) int {
	t.Helper()
	var quarantines []QuarantineModel
	if err := fixture.db.Where("session_id = ?", fixture.sessionID).Find(&quarantines).Error; err != nil {
		t.Fatal(err)
	}
	return len(quarantines)
}
