package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"io"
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
	"gorm.io/gorm"
)

func newTestAdminRouter(t *testing.T) (*gin.Engine, *gorm.DB) {
	t.Helper()
	db, err := openDatabase(filepath.Join(t.TempDir(), "application.db"))
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	gin.SetMode(gin.TestMode)
	session := util.Session{Db: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	application := newAdminApplicationRouter(session)
	return (&adminServer{application: application}).router(), db
}

func TestAdminRunsFullApplicationAndEnrollmentInProcess(t *testing.T) {
	router, db := newTestAdminRouter(t)

	for _, path := range []string{"/health", "/matches", "/quarantines"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, body = %s; want %d", path, response.Code, response.Body.String(), http.StatusOK)
		}
	}
	page := httptest.NewRecorder()
	router.ServeHTTP(page, httptest.NewRequest(http.MethodGet, "/", nil))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Admin · Enroll a user") {
		t.Fatalf("GET / status/body = %d, %s", page.Code, page.Body.String())
	}
	if policy := page.Header().Get("Content-Security-Policy"); !strings.Contains(policy, "img-src 'self' data:") {
		t.Fatalf("admin page Content-Security-Policy = %q; want data: images allowed for the enrollment QR code", policy)
	}

	create := httptest.NewRecorder()
	router.ServeHTTP(create, httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":"alice"}`)))
	if create.Code != http.StatusCreated {
		t.Fatalf("create user status = %d, body = %s", create.Code, create.Body.String())
	}
	if got := create.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("setup Cache-Control = %q, want no-store", got)
	}
	var setup setupResponse
	if err := json.Unmarshal(create.Body.Bytes(), &setup); err != nil {
		t.Fatal(err)
	}
	if setup.Name != "alice" || setup.Secret == "" || setup.OTPAuthURL == "" || setup.QRCodePNG == "" {
		t.Fatalf("incomplete enrollment setup response: %+v", setup)
	}
	qrBytes, err := base64.StdEncoding.DecodeString(setup.QRCodePNG)
	if err != nil {
		t.Fatalf("decode QR PNG: %v", err)
	}
	qrImage, err := png.DecodeConfig(bytes.NewReader(qrBytes))
	if err != nil || qrImage.Width != 200 || qrImage.Height != 200 {
		t.Fatalf("QR PNG config = %+v, err = %v; want 200x200", qrImage, err)
	}

	invalid := httptest.NewRecorder()
	router.ServeHTTP(invalid, httptest.NewRequest(http.MethodPost, "/api/users/alice/totp/verify", strings.NewReader(`{"code":"000000"}`)))
	if invalid.Code != http.StatusUnauthorized || strings.Contains(invalid.Body.String(), setup.Secret) || strings.Contains(invalid.Body.String(), "000000") {
		t.Fatalf("invalid-code response = %d, %s", invalid.Code, invalid.Body.String())
	}
	unverifiedSecure := httptest.NewRequest(http.MethodGet, "/secure", nil)
	unverifiedSecure.Header.Set("X-TOTP-Username", "alice")
	unverifiedSecure.Header.Set("X-TOTP-Passcode", "000000")
	unverifiedResponse := httptest.NewRecorder()
	router.ServeHTTP(unverifiedResponse, unverifiedSecure)
	if unverifiedResponse.Code != http.StatusUnauthorized {
		t.Fatalf("unverified secure route status = %d, want %d", unverifiedResponse.Code, http.StatusUnauthorized)
	}

	code, err := totp.GenerateCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verify := httptest.NewRecorder()
	router.ServeHTTP(verify, httptest.NewRequest(http.MethodPost, "/api/users/alice/totp/verify", strings.NewReader(`{"code":"`+code+`"}`)))
	if verify.Code != http.StatusOK {
		t.Fatalf("verify TOTP status = %d, body = %s", verify.Code, verify.Body.String())
	}
	if strings.Contains(verify.Body.String(), setup.Secret) || strings.Contains(verify.Body.String(), code) {
		t.Fatalf("verification response leaked enrollment material: %s", verify.Body.String())
	}

	secure := httptest.NewRequest(http.MethodGet, "/secure", nil)
	secure.Header.Set("X-TOTP-Username", "alice")
	secure.Header.Set("X-TOTP-Passcode", code)
	secureResponse := httptest.NewRecorder()
	router.ServeHTTP(secureResponse, secure)
	if secureResponse.Code != http.StatusOK {
		t.Fatalf("authenticated secure route status = %d, body = %s", secureResponse.Code, secureResponse.Body.String())
	}

	duplicate := httptest.NewRecorder()
	router.ServeHTTP(duplicate, httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(`{"name":"alice"}`)))
	if duplicate.Code != http.StatusConflict || !strings.Contains(duplicate.Body.String(), "already exists") {
		t.Fatalf("duplicate-user response = %d, %s", duplicate.Code, duplicate.Body.String())
	}

	var user users.UserModel
	if err := db.Where("name = ?", "alice").First(&user).Error; err != nil || !user.TOTPEnrolled {
		t.Fatalf("persisted enrollment = %+v, err = %v", user, err)
	}
}

func TestAdminOptionsUseLoopbackAndConfiguredDatabaseDefaults(t *testing.T) {
	t.Setenv("HIPPO_ADMIN_ADDR", "")
	t.Setenv("SQLITE_DB_PATH", "")
	options, err := parseOptions(nil)
	if err != nil {
		t.Fatal(err)
	}
	if options.listenAddr != "127.0.0.1:8081" || options.dbPath != util.DefaultDatabasePath {
		t.Fatalf("default options = %+v, want loopback listener and shared persistent SQLite", options)
	}

	t.Setenv("HIPPO_ADMIN_ADDR", "127.0.0.1:9091")
	t.Setenv("SQLITE_DB_PATH", "/tmp/hippo.db")
	options, err = parseOptions(nil)
	if err != nil {
		t.Fatal(err)
	}
	if options.listenAddr != "127.0.0.1:9091" || options.dbPath != "/tmp/hippo.db" {
		t.Fatalf("configured options = %+v", options)
	}
	options, err = parseOptions([]string{"--listen", "127.0.0.1:8181", "--db", "override.db"})
	if err != nil {
		t.Fatal(err)
	}
	if options.listenAddr != "127.0.0.1:8181" || options.dbPath != "override.db" {
		t.Fatalf("flag options = %+v", options)
	}
	if _, err := parseOptions([]string{"--listen", "localhost"}); err == nil {
		t.Fatal("malformed listener accepted; want a host:port validation error")
	}
	if _, err := parseOptions([]string{"--server", "http://localhost:8080"}); err == nil {
		t.Fatal("obsolete --server flag accepted")
	}
}

func TestOpenDatabasePreservesEnrolledUserAcrossReopen(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "application.db")
	db, err := openDatabase(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	user := users.UserModel{
		Name:         "alice",
		Key:          users.Key{Secret: "existing-totp-secret"},
		TOTPEnrolled: true,
	}
	if err := db.Create(&user).Error; err != nil {
		t.Fatalf("create enrolled user: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	if err := sqlDB.Close(); err != nil {
		t.Fatalf("close initial database: %v", err)
	}

	reopened, err := openDatabase(databasePath)
	if err != nil {
		t.Fatalf("reopen database: %v", err)
	}
	reopenedSQLDB, err := reopened.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer reopenedSQLDB.Close()

	var persisted users.UserModel
	if err := reopened.Where("name = ?", "alice").First(&persisted).Error; err != nil {
		t.Fatalf("read enrolled user after reopening: %v", err)
	}
	if persisted.Key.Secret != "existing-totp-secret" || !persisted.TOTPEnrolled {
		t.Fatalf("reopened enrollment = secret %q, enrolled %t; want original secret and enrollment", persisted.Key.Secret, persisted.TOTPEnrolled)
	}
}

func TestEnrollmentURLUsesActualAddressAndLoopbackForWildcards(t *testing.T) {
	tests := []struct {
		name string
		addr *net.TCPAddr
		want string
	}{
		{
			name: "loopback",
			addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8081},
			want: "http://127.0.0.1:8081/",
		},
		{
			name: "IPv4 wildcard",
			addr: &net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: 8081},
			want: "http://localhost:8081/",
		},
		{
			name: "empty host",
			addr: &net.TCPAddr{Port: 8081},
			want: "http://localhost:8081/",
		},
		{
			name: "IPv6 wildcard",
			addr: &net.TCPAddr{IP: net.ParseIP("::"), Port: 8081},
			want: "http://localhost:8081/",
		},
		{
			name: "IPv6 loopback",
			addr: &net.TCPAddr{IP: net.ParseIP("::1"), Port: 8081},
			want: "http://[::1]:8081/",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := enrollmentURL(tt.addr); got != tt.want {
				t.Errorf("enrollmentURL(%s) = %q, want %q", tt.addr, got, tt.want)
			}
		})
	}
}

func TestAdminStartupLogIncludesListenerAndEnrollmentURL(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var output bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&output, nil))
	logAdminStartup(logger, listener.Addr())

	address := listener.Addr().String()
	if !strings.Contains(output.String(), "admin server is running") || !strings.Contains(output.String(), "address="+address) {
		t.Fatalf("startup log = %q; want running message and address %q", output.String(), address)
	}
	wantURL := "enrollment_url=" + enrollmentURL(listener.Addr())
	if !strings.Contains(output.String(), wantURL) {
		t.Errorf("startup log = %q; want enrollment URL %q", output.String(), wantURL)
	}
}

func TestOpenDatabaseMigratesApplicationModels(t *testing.T) {
	db, err := openDatabase(filepath.Join(t.TempDir(), "migrated.db"))
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()
	for _, model := range []any{
		&quarantine.MatchModel{}, &quarantine.SessionModel{}, &quarantine.QuarantineModel{}, &users.UserModel{},
	} {
		if !db.Migrator().HasTable(model) {
			t.Errorf("database is missing table for %T", model)
		}
	}
}

func TestServeShutsDownOnContextCancellation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, listener, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	}()

	client := &http.Client{Timeout: time.Second}
	var response *http.Response
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		response, err = client.Get("http://" + listener.Addr().String())
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		cancel()
		t.Fatalf("server did not start: %v", err)
	}
	_ = response.Body.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve returned error after shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not shut down after context cancellation")
	}
	if _, err := client.Get("http://" + listener.Addr().String()); err == nil {
		t.Fatal("server still accepted requests after shutdown")
	}
}
