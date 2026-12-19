package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	util "hippopotamus"
	"hippopotamus/quarantine"
	"hippopotamus/users"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp/totp"
)

func TestAdminOptionsUseLoopbackAndConfiguredDatabaseDefaults(t *testing.T) {
	// Arrange.
	t.Setenv("HIPPO_ADMIN_ADDR", "")
	t.Setenv("SQLITE_DB_PATH", "")
	// Act.
	options, err := parseOptions([]string{"--admin-password", "test-password"})
	// Assert.
	if err != nil || options.listenAddr != "127.0.0.1:8081" || options.dbPath != util.DefaultDatabasePath {
		t.Fatalf("default options = %+v, err = %v", options, err)
	}
}

func TestExpiredAdminSessionIsRejected(t *testing.T) {
	assertExpiredAdminSessionRejected(t)
}

func TestAdminRouterSeparatesDashboardPagesFromQuarantineAPIRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := openDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	const adminToken = "active-admin-session"
	server := &adminServer{
		application: newAdminApplicationRouter(util.Session{Db: db}),
		db:          db,
		password:    "test-password",
		sessions:    map[string]time.Time{adminToken: time.Now().Add(time.Hour)},
	}
	router := server.router()

	for _, pagePath := range []string{"/secure/matches/", "/secure/quarantines/"} {
		unauthenticated := httptest.NewRecorder()
		router.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, pagePath, nil))
		if unauthenticated.Code != http.StatusFound {
			t.Errorf("GET %s without admin session status = %d, want redirect", pagePath, unauthenticated.Code)
		}

		request := httptest.NewRequest(http.MethodGet, pagePath, nil)
		request.AddCookie(&http.Cookie{Name: adminCookieName, Value: adminToken})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Errorf("GET %s with admin session status = %d, want %d", pagePath, response.Code, http.StatusOK)
		}
		if got := response.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/html") {
			t.Errorf("GET %s content type = %q, want HTML", pagePath, got)
		}
	}

	const totpSecret = "JBSWY3DPEHPK3PXP"
	if err := db.Create(&users.UserModel{Name: "alice", Key: users.Key{Secret: totpSecret}, TOTPEnrolled: true}).Error; err != nil {
		t.Fatal(err)
	}
	code, err := totp.GenerateCode(totpSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, apiPath := range []string{"/secure/matches", "/secure/quarantines"} {
		unauthenticated := httptest.NewRecorder()
		router.ServeHTTP(unauthenticated, httptest.NewRequest(http.MethodGet, apiPath, nil))
		if unauthenticated.Code != http.StatusUnauthorized {
			t.Errorf("GET %s without TOTP status = %d, want %d", apiPath, unauthenticated.Code, http.StatusUnauthorized)
		}
		if apiPath == "/secure/matches" {
			adminOnly := httptest.NewRequest(http.MethodGet, apiPath, nil)
			adminOnly.AddCookie(&http.Cookie{Name: adminCookieName, Value: adminToken})
			adminOnlyResponse := httptest.NewRecorder()
			router.ServeHTTP(adminOnlyResponse, adminOnly)
			if adminOnlyResponse.Code != http.StatusUnauthorized {
				t.Errorf("GET %s with admin session but no TOTP status = %d, want %d", apiPath, adminOnlyResponse.Code, http.StatusUnauthorized)
			}
		}

		request := httptest.NewRequest(http.MethodGet, apiPath, nil)
		request.Header.Set("X-TOTP-Passcode", code)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Errorf("GET %s with TOTP status = %d, want %d; body=%s", apiPath, response.Code, http.StatusOK, response.Body.String())
		}
	}
}

func assertExpiredAdminSessionRejected(t *testing.T) {
	t.Helper()
	// Arrange.
	const token = "expired-session-token"
	server := &adminServer{application: gin.New(), password: "test-password", sessions: map[string]time.Time{token: time.Now().Add(-time.Second)}}
	// Act.
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(&http.Cookie{Name: adminCookieName, Value: token})
	response := httptest.NewRecorder()
	server.router().ServeHTTP(response, request)
	// Assert.
	if response.Code != http.StatusFound {
		t.Fatalf("expired admin session status = %d, want redirect", response.Code)
	}
	if _, exists := server.sessions[token]; exists {
		t.Fatal("expired admin session remained in the server-side store")
	}
}

func TestOpenDatabasePreservesEnrolledUserAcrossReopen(t *testing.T) {
	assertEnrolledUserPersistsAcrossReopen(t)
}

func assertEnrolledUserPersistsAcrossReopen(t *testing.T) {
	t.Helper()
	// Arrange.
	path := filepath.Join(t.TempDir(), "application.db")
	db, err := openDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	user := users.UserModel{Name: "alice", Key: users.Key{Secret: "existing-totp-secret"}, TOTPEnrolled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create enrolled user: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	// Act: close and reopen the database.
	if err := sqlDB.Close(); err != nil {
		t.Fatalf("close initial database: %v", err)
	}
	reopened, err := openDatabase(path)
	if err != nil {
		t.Fatalf("reopen database: %v", err)
	}
	reopenedSQLDB, err := reopened.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopenedSQLDB.Close() })
	// Act: load the enrollment after reopening.
	var persisted users.UserModel
	if err := reopened.Where("name = ?", "alice").First(&persisted).Error; err != nil {
		t.Fatalf("read enrolled user after reopening: %v", err)
	}
	// Assert the persisted enrollment.
	if persisted.Key.Secret != "existing-totp-secret" || !persisted.TOTPEnrolled {
		t.Fatalf("reopened enrollment = secret %q, enrolled %t; want original secret and enrollment", persisted.Key.Secret, persisted.TOTPEnrolled)
	}
}

func TestEnrollmentURLUsesActualAddressAndLoopbackForWildcards(t *testing.T) {
	assertWildcardEnrollmentURL(t)
}

func assertWildcardEnrollmentURL(t *testing.T) {
	t.Helper()
	// Arrange.
	addr := &net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 8081}
	// Act.
	got := enrollmentURL(addr)
	// Assert.
	if want := "http://localhost:8081/"; got != want {
		t.Errorf("enrollmentURL(%s) = %q, want %q", addr, got, want)
	}
}

func TestAdminStartupLogIncludesListenerAndEnrollmentURL(t *testing.T) {
	assertAdminStartupLog(t)
}

func assertAdminStartupLog(t *testing.T) {
	t.Helper()
	// Arrange.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var output bytes.Buffer
	// Act.
	logAdminStartup(slog.New(slog.NewTextHandler(&output, nil)), listener.Addr())
	// Assert.
	if !strings.Contains(output.String(), "address="+listener.Addr().String()) || !strings.Contains(output.String(), "enrollment_url="+enrollmentURL(listener.Addr())) {
		t.Fatalf("startup log = %q; want listener and enrollment URL", output.String())
	}
}

func TestOpenDatabaseMigratesApplicationModels(t *testing.T) {
	assertApplicationModelsMigrated(t)
}

func assertApplicationModelsMigrated(t *testing.T) {
	t.Helper()
	// Arrange.
	path := filepath.Join(t.TempDir(), "migrated.db")
	// Act.
	db, err := openDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	// Assert.
	for _, model := range []any{&quarantine.MatchModel{}, &quarantine.SessionModel{}, &quarantine.QuarantineModel{}, &users.UserModel{}} {
		if !db.Migrator().HasTable(model) {
			t.Errorf("database is missing table for %T", model)
		}
	}
}

func TestRenderVersionedPageEscapesVersionAndReplacesPlaceholders(t *testing.T) {
	got := renderVersionedPage("<footer>{{VERSION}}</footer><span>{{VERSION}}</span>", `v1&<2`)
	if want := `<footer>v1&amp;&lt;2</footer><span>v1&amp;&lt;2</span>`; got != want {
		t.Fatalf("renderVersionedPage() = %q, want %q", got, want)
	}
}

func TestExecutionConfigAPIValidatesAndPersistsUID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	db, err := openDatabase(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	const token = "exec-config-admin-session"
	server := &adminServer{
		application: newAdminApplicationRouter(util.Session{Db: db}),
		db:          db,
		password:    "test-password",
		sessions:    map[string]time.Time{token: time.Now().Add(time.Hour)},
	}
	router := server.router()
	request := func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/secure/api/exec-config", strings.NewReader(body))
		req.AddCookie(&http.Cookie{Name: adminCookieName, Value: token})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}

	response := request(http.MethodGet, "")
	if response.Code != http.StatusOK {
		t.Fatalf("initial GET status = %d, body %s", response.Code, response.Body.String())
	}
	var config struct {
		ExecutionUID *uint32 `json:"execution_uid"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &config); err != nil {
		t.Fatal(err)
	}
	if config.ExecutionUID != nil {
		t.Fatalf("initial execution UID = %v, want unset", *config.ExecutionUID)
	}

	response = request(http.MethodPut, `{"execution_uid":123456}`)
	if response.Code != http.StatusOK {
		t.Fatalf("set UID status = %d, body %s", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &config); err != nil {
		t.Fatal(err)
	}
	if config.ExecutionUID == nil || *config.ExecutionUID != 123456 {
		t.Fatalf("saved execution UID = %v, want 123456", config.ExecutionUID)
	}

	response = request(http.MethodPut, `{"execution_uid":0}`)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("UID 0 status = %d, want %d; body %s", response.Code, http.StatusBadRequest, response.Body.String())
	}
	response = request(http.MethodPut, `{"execution_uid":null}`)
	if response.Code != http.StatusOK {
		t.Fatalf("clear UID status = %d, body %s", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &config); err != nil {
		t.Fatal(err)
	}
	if config.ExecutionUID != nil {
		t.Fatalf("cleared execution UID = %v, want unset", *config.ExecutionUID)
	}
}
