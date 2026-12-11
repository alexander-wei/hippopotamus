package main

import (
	"bytes"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	util "hippopotamus"
	"hippopotamus/quarantine"
	"hippopotamus/users"

	"github.com/gin-gonic/gin"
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

func TestAdminOptionsReadPasswordFromSecretFile(t *testing.T) {
	// Arrange.
	t.Setenv("HIPPO_ADMIN_ADDR", "")
	t.Setenv("SQLITE_DB_PATH", "")
	path := filepath.Join(t.TempDir(), "admin-password")
	if err := os.WriteFile(path, []byte("test-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Act.
	options, err := parseOptions([]string{"--admin-password-file", path})

	// Assert.
	if err != nil || options.adminPassword != "test-secret" {
		t.Fatalf("options = %+v, err = %v; want password loaded from file", options, err)
	}
}

func TestAdminOptionsRejectBlankPasswordFile(t *testing.T) {
	// Arrange.
	path := filepath.Join(t.TempDir(), "admin-password")
	if err := os.WriteFile(path, []byte("  \n"), 0600); err != nil {
		t.Fatal(err)
	}

	// Act.
	_, err := parseOptions([]string{"--admin-password-file", path})

	// Assert.
	if err == nil || !strings.Contains(err.Error(), "must not be blank") {
		t.Fatalf("parseOptions error = %v; want blank password rejected", err)
	}
}

func TestAdminOptionsRejectMultiplePasswordSources(t *testing.T) {
	// Arrange.
	path := filepath.Join(t.TempDir(), "admin-password")
	if err := os.WriteFile(path, []byte("file-secret"), 0600); err != nil {
		t.Fatal(err)
	}

	// Act.
	_, err := parseOptions([]string{"--admin-password", "argument-secret", "--admin-password-file", path})

	// Assert.
	if err == nil || !strings.Contains(err.Error(), "use only one") {
		t.Fatalf("parseOptions error = %v; want conflicting sources rejected", err)
	}
}

func TestExpiredAdminSessionIsRejected(t *testing.T) {
	assertExpiredAdminSessionRejected(t)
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
