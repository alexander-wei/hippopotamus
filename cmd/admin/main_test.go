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
	"hippopotamus/common"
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
	server := &adminServer{application: application, enrollment: newEnrollmentRouter(session), password: "correct horse battery staple"}
	return server.router(), db
}

func testAdminCookie(t *testing.T, router http.Handler) *http.Cookie {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"password":"correct horse battery staple"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("admin login status = %d, body = %s", response.Code, response.Body.String())
	}
	cookies := response.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("admin login set %d cookies; want one", len(cookies))
	}
	return cookies[0]
}

func requestWithCookie(method, target string, body io.Reader, cookie *http.Cookie) *http.Request {
	request := httptest.NewRequest(method, target, body)
	request.AddCookie(cookie)
	return request
}

func TestAdminRunsFullApplicationAndEnrollmentInProcess(t *testing.T) {
	router, db := newTestAdminRouter(t)
	cookie := testAdminCookie(t, router)

	for _, path := range []string{"/health", "/matches", "/quarantines"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, body = %s; want %d", path, response.Code, response.Body.String(), http.StatusOK)
		}
	}
	page := httptest.NewRecorder()
	router.ServeHTTP(page, requestWithCookie(http.MethodGet, "/", nil, cookie))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "Admin · Enroll a user") {
		t.Fatalf("GET / status/body = %d, %s", page.Code, page.Body.String())
	}
	if policy := page.Header().Get("Content-Security-Policy"); !strings.Contains(policy, "img-src 'self' data:") {
		t.Fatalf("admin page Content-Security-Policy = %q; want data: images allowed for the enrollment QR code", policy)
	}

	create := httptest.NewRecorder()
	router.ServeHTTP(create, requestWithCookie(http.MethodPost, "/api/users", strings.NewReader(`{"name":"alice","tags":[{"key":"team","value":"platform"}]}`), cookie))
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
	if setup.Name != "alice" || setup.Secret == "" || setup.OTPAuthURL == "" || setup.QRCodePNG == "" || len(setup.Tags) != 1 || setup.Tags[0] != (common.Tag{Key: "team", Value: "platform"}) {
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
	router.ServeHTTP(invalid, requestWithCookie(http.MethodPost, "/api/users/alice/totp/verify", strings.NewReader(`{"code":"000000"}`), cookie))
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
	router.ServeHTTP(verify, requestWithCookie(http.MethodPost, "/api/users/alice/totp/verify", strings.NewReader(`{"code":"`+code+`"}`), cookie))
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
	router.ServeHTTP(duplicate, requestWithCookie(http.MethodPost, "/api/users", strings.NewReader(`{"name":"alice"}`), cookie))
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
	if _, err := parseOptions(nil); err == nil || !strings.Contains(err.Error(), "--admin-password is required") {
		t.Fatalf("missing admin password error = %v; want clear required-option error", err)
	}
	if _, err := parseOptions([]string{"--admin-password", "   "}); err == nil {
		t.Fatal("blank admin password accepted")
	}
	options, err := parseOptions([]string{"--admin-password", "test-password"})
	if err != nil {
		t.Fatal(err)
	}
	if options.listenAddr != "127.0.0.1:8081" || options.dbPath != util.DefaultDatabasePath {
		t.Fatalf("default options = %+v, want loopback listener and shared persistent SQLite", options)
	}

	t.Setenv("HIPPO_ADMIN_ADDR", "127.0.0.1:9091")
	t.Setenv("SQLITE_DB_PATH", "/tmp/hippo.db")
	options, err = parseOptions([]string{"--admin-password", "test-password"})
	if err != nil {
		t.Fatal(err)
	}
	if options.listenAddr != "127.0.0.1:9091" || options.dbPath != "/tmp/hippo.db" {
		t.Fatalf("configured options = %+v", options)
	}
	options, err = parseOptions([]string{"--listen", "127.0.0.1:8181", "--db", "override.db", "--admin-password", "cli-password"})
	if err != nil {
		t.Fatal(err)
	}
	if options.listenAddr != "127.0.0.1:8181" || options.dbPath != "override.db" || options.adminPassword != "cli-password" {
		t.Fatalf("flag options = %+v", options)
	}
	if _, err := parseOptions([]string{"--listen", "localhost", "--admin-password", "test-password"}); err == nil {
		t.Fatal("malformed listener accepted; want a host:port validation error")
	}
	if _, err := parseOptions([]string{"--server", "http://localhost:8080", "--admin-password", "test-password"}); err == nil {
		t.Fatal("obsolete --server flag accepted")
	}
}

func TestAdminLoginRejectsWrongPasswordAndIssuesSecureSessionCookie(t *testing.T) {
	router, _ := newTestAdminRouter(t)

	loginPage := httptest.NewRecorder()
	router.ServeHTTP(loginPage, httptest.NewRequest(http.MethodGet, "/login", nil))
	if loginPage.Code != http.StatusOK || !strings.Contains(loginPage.Body.String(), `type="password"`) {
		t.Fatalf("login form status/body = %d, %s", loginPage.Code, loginPage.Body.String())
	}
	if got := loginPage.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("login form Cache-Control = %q, want no-store", got)
	}

	failed := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"password":"incorrect"}`))
	request.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(failed, request)
	if failed.Code != http.StatusUnauthorized || strings.Contains(failed.Body.String(), "incorrect") {
		t.Fatalf("wrong-password response = %d, %s", failed.Code, failed.Body.String())
	}
	if got := failed.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("failed login Cache-Control = %q, want no-store", got)
	}
	if len(failed.Result().Cookies()) != 0 {
		t.Fatal("failed login issued a cookie")
	}

	secureLogin := httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"password":"correct horse battery staple"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Forwarded-Proto", "https")
	router.ServeHTTP(secureLogin, request)
	if secureLogin.Code != http.StatusNoContent {
		t.Fatalf("successful login status = %d, body = %s", secureLogin.Code, secureLogin.Body.String())
	}
	cookies := secureLogin.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("successful login issued %d cookies; want one", len(cookies))
	}
	cookie := cookies[0]
	if cookie.Name != adminCookieName || len(cookie.Value) < 40 || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie attributes = %+v; want unpredictable HttpOnly Secure SameSite=Strict cookie", cookie)
	}
	if cookie.MaxAge != int(adminSessionTTL/time.Second) || !cookie.Expires.After(time.Now()) || cookie.Expires.After(time.Now().Add(adminSessionTTL+time.Minute)) {
		t.Fatalf("session cookie lifetime = MaxAge %d, Expires %v; want bounded %v", cookie.MaxAge, cookie.Expires, adminSessionTTL)
	}

	protected := httptest.NewRecorder()
	router.ServeHTTP(protected, requestWithCookie(http.MethodGet, "/", nil, cookie))
	if protected.Code != http.StatusOK {
		t.Fatalf("authenticated dashboard status = %d, body = %s", protected.Code, protected.Body.String())
	}
}

func TestAdminRoutesRequireSessionAndLogoutRevokesIt(t *testing.T) {
	router, _ := newTestAdminRouter(t)

	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/", http.StatusFound},
		{http.MethodGet, "/api/users", http.StatusUnauthorized},
		{http.MethodGet, "/api/users/alice", http.StatusUnauthorized},
		{http.MethodDelete, "/api/users/alice", http.StatusUnauthorized},
		{http.MethodGet, "/api/users/alice/totp", http.StatusUnauthorized},
		{http.MethodPost, "/api/users/alice/totp/reset", http.StatusUnauthorized},
		{http.MethodDelete, "/api/users/alice/totp", http.StatusUnauthorized},
		{http.MethodPost, "/api/users", http.StatusUnauthorized},
		{http.MethodPost, "/api/users/alice/totp/verify", http.StatusUnauthorized},
		{http.MethodPost, "/users", http.StatusUnauthorized},
		{http.MethodPost, "/users/alice/totp/verify", http.StatusUnauthorized},
		{http.MethodPost, "/totp", http.StatusUnauthorized},
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"name":"alice"}`)))
		if response.Code != tc.want {
			t.Errorf("%s %s unauthenticated status = %d, body = %s; want %d", tc.method, tc.path, response.Code, response.Body.String(), tc.want)
		}
		if got := response.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s %s Cache-Control = %q, want no-store", tc.method, tc.path, got)
		}
	}

	cookie := testAdminCookie(t, router)
	logout := httptest.NewRecorder()
	router.ServeHTTP(logout, requestWithCookie(http.MethodPost, "/api/logout", nil, cookie))
	if logout.Code != http.StatusNoContent {
		t.Fatalf("logout status = %d, body = %s", logout.Code, logout.Body.String())
	}
	cleared := logout.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != adminCookieName || cleared[0].MaxAge >= 0 {
		t.Fatalf("logout cookie = %+v; want expired session cookie", cleared)
	}
	afterLogout := httptest.NewRecorder()
	router.ServeHTTP(afterLogout, requestWithCookie(http.MethodGet, "/", nil, cookie))
	if afterLogout.Code != http.StatusFound {
		t.Fatalf("dashboard after logout status = %d, want redirect", afterLogout.Code)
	}
}

func TestAdminUserManagementAndTOTPResetAPIs(t *testing.T) {
	router, db := newTestAdminRouter(t)
	cookie := testAdminCookie(t, router)
	originalSecret := "JBSWY3DPEHPK3PXP"
	for _, user := range []users.UserModel{
		{Name: "alice", Tags: common.Tags{Tags: []common.Tag{{Key: "team", Value: "platform"}}}, Key: users.Key{Secret: originalSecret}, TOTPEnrolled: true},
		{Name: "bob", Key: users.Key{Secret: "ANOTHERSECRET"}},
	} {
		if err := db.Create(&user).Error; err != nil {
			t.Fatalf("seed user %q: %v", user.Name, err)
		}
	}
	request := func(method, path string, body io.Reader) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, requestWithCookie(method, path, body, cookie))
		return response
	}

	list := request(http.MethodGet, "/api/users", nil)
	if list.Code != http.StatusOK || strings.Contains(list.Body.String(), originalSecret) || strings.Contains(list.Body.String(), "ANOTHERSECRET") {
		t.Fatalf("user list status/body = %d, %s; TOTP keys must not be exposed", list.Code, list.Body.String())
	}
	var usersList []users.UserResponse
	if err := json.Unmarshal(list.Body.Bytes(), &usersList); err != nil {
		t.Fatal(err)
	}
	if len(usersList) != 2 || usersList[0].Name != "alice" || !usersList[0].Enrolled || len(usersList[0].Tags) != 1 || usersList[0].Tags[0].Value != "platform" {
		t.Fatalf("user list = %+v; want sorted safe users with tags and enrollment state", usersList)
	}
	if got := list.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("user list Cache-Control = %q, want no-store", got)
	}

	search := request(http.MethodGet, "/api/users?search=lic", nil)
	if search.Code != http.StatusOK || !strings.Contains(search.Body.String(), `"name":"alice"`) || strings.Contains(search.Body.String(), `"name":"bob"`) {
		t.Fatalf("user search status/body = %d, %s", search.Code, search.Body.String())
	}
	detail := request(http.MethodGet, "/api/users/alice", nil)
	if detail.Code != http.StatusOK || strings.Contains(detail.Body.String(), originalSecret) || !strings.Contains(detail.Body.String(), `"enrolled":true`) {
		t.Fatalf("user detail status/body = %d, %s", detail.Code, detail.Body.String())
	}
	missing := request(http.MethodGet, "/api/users/missing", nil)
	if missing.Code != http.StatusNotFound {
		t.Fatalf("missing user detail status/body = %d, %s; want 404", missing.Code, missing.Body.String())
	}

	oldCode, err := totp.GenerateCode(originalSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	status := request(http.MethodGet, "/api/users/alice/totp", nil)
	if status.Code != http.StatusOK || strings.Contains(status.Body.String(), originalSecret) || !strings.Contains(status.Body.String(), `"enrolled":true`) {
		t.Fatalf("TOTP status = %d, %s", status.Code, status.Body.String())
	}

	reset := request(http.MethodPost, "/api/users/alice/totp/reset", nil)
	if reset.Code != http.StatusOK || reset.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("TOTP reset status/headers = %d, %v; body %s", reset.Code, reset.Header(), reset.Body.String())
	}
	var setup struct {
		Name       string `json:"name"`
		Enrolled   bool   `json:"enrolled"`
		Secret     string `json:"secret"`
		OTPAuthURL string `json:"otpauth_url"`
	}
	if err := json.Unmarshal(reset.Body.Bytes(), &setup); err != nil {
		t.Fatal(err)
	}
	if setup.Name != "alice" || setup.Enrolled || setup.Secret == "" || setup.Secret == originalSecret || setup.OTPAuthURL == "" {
		t.Fatalf("reset response = %+v; want new setup and pending enrollment", setup)
	}
	var persisted users.UserModel
	if err := db.Where("name = ?", "alice").First(&persisted).Error; err != nil {
		t.Fatal(err)
	}
	if persisted.TOTPEnrolled || persisted.Key.Secret != setup.Secret {
		t.Fatalf("persisted reset state enrolled=%t secret matches=%t", persisted.TOTPEnrolled, persisted.Key.Secret == setup.Secret)
	}
	oldVerify := request(http.MethodPost, "/api/users/alice/totp/verify", strings.NewReader(`{"code":"`+oldCode+`"}`))
	if oldVerify.Code != http.StatusUnauthorized {
		t.Fatalf("verification with revoked code = %d, %s; want 401", oldVerify.Code, oldVerify.Body.String())
	}
	newCode, err := totp.GenerateCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	verify := request(http.MethodPost, "/api/users/alice/totp/verify", strings.NewReader(`{"code":"`+newCode+`"}`))
	if verify.Code != http.StatusOK || strings.Contains(verify.Body.String(), setup.Secret) {
		t.Fatalf("new TOTP verification = %d, %s", verify.Code, verify.Body.String())
	}
	status = request(http.MethodGet, "/api/users/alice/totp", nil)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"enrolled":true`) || strings.Contains(status.Body.String(), setup.Secret) {
		t.Fatalf("verified TOTP status = %d, %s", status.Code, status.Body.String())
	}

	revoke := request(http.MethodDelete, "/api/users/alice/totp", nil)
	if revoke.Code != http.StatusOK || strings.Contains(revoke.Body.String(), setup.Secret) || !strings.Contains(revoke.Body.String(), `"enrolled":false`) {
		t.Fatalf("TOTP revoke = %d, %s", revoke.Code, revoke.Body.String())
	}
	if err := db.Where("name = ?", "alice").First(&persisted).Error; err != nil {
		t.Fatal(err)
	}
	if persisted.TOTPEnrolled || persisted.Key.Secret != "" {
		t.Fatalf("revoked TOTP state enrolled=%t secret=%q", persisted.TOTPEnrolled, persisted.Key.Secret)
	}

	deleted := request(http.MethodDelete, "/api/users/bob", nil)
	if deleted.Code != http.StatusNoContent {
		t.Fatalf("delete user status/body = %d, %s; want 204", deleted.Code, deleted.Body.String())
	}
	deletedAgain := request(http.MethodDelete, "/api/users/bob", nil)
	if deletedAgain.Code != http.StatusNotFound {
		t.Fatalf("delete missing user status/body = %d, %s; want 404", deletedAgain.Code, deletedAgain.Body.String())
	}
	if got := request(http.MethodGet, "/api/users", nil).Body.String(); strings.Contains(got, `"name":"bob"`) {
		t.Fatalf("deleted user remains in list: %s", got)
	}
}

func TestExpiredAdminSessionIsRejected(t *testing.T) {
	const token = "expired-session-token"
	server := &adminServer{
		application: gin.New(),
		password:    "test-password",
		sessions:    map[string]time.Time{token: time.Now().Add(-time.Second)},
	}
	router := server.router()
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(&http.Cookie{Name: adminCookieName, Value: token})
	router.ServeHTTP(response, request)
	if response.Code != http.StatusFound {
		t.Fatalf("expired admin session status = %d, want redirect", response.Code)
	}
	if _, exists := server.sessions[token]; exists {
		t.Fatal("expired admin session remained in the server-side store")
	}
}

func TestAdminOnlyRoutesAreNotRegisteredOnShellApplicationRouter(t *testing.T) {
	router, _ := newTestAdminRouter(t)
	// A separate public router is what the shell/quarantine process uses.
	db, err := openDatabase(filepath.Join(t.TempDir(), "shell.db"))
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	application := quarantine.NewApplicationRouter(util.Session{Db: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	for _, path := range []string{"/login", "/api/login", "/api/logout", "/api/users", "/users", "/totp"} {
		response := httptest.NewRecorder()
		method := http.MethodPost
		if path == "/login" {
			method = http.MethodGet
		}
		application.ServeHTTP(response, httptest.NewRequest(method, path, strings.NewReader(`{"name":"alice"}`)))
		if response.Code != http.StatusNotFound && response.Code != http.StatusMethodNotAllowed {
			t.Errorf("shell %s %s status = %d; admin-only route should not be registered", method, path, response.Code)
		}
	}
	for _, path := range []string{"/health", "/matches", "/quarantines"} {
		response := httptest.NewRecorder()
		application.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK {
			t.Errorf("shell public GET %s status = %d; want %d", path, response.Code, http.StatusOK)
		}
	}
	// The admin service has its own login-protected dashboard route.
	adminRoot := httptest.NewRecorder()
	router.ServeHTTP(adminRoot, httptest.NewRequest(http.MethodGet, "/", nil))
	if adminRoot.Code != http.StatusFound {
		t.Fatalf("admin dashboard unauthenticated status = %d; want redirect", adminRoot.Code)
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
