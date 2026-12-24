// Admin runs the full application API and user-provisioning interface.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"image/png"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	util "hippopotamus"
	"hippopotamus/common"
	"hippopotamus/execenv"
	"hippopotamus/internal/tlsconfig"
	"hippopotamus/internal/viewjwt"
	"hippopotamus/quarantine"
	"hippopotamus/security"
	"hippopotamus/users"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
	_ "modernc.org/sqlite"
)

const (
	maxRequestBody  = 1 << 20
	maxResponseBody = 64 << 10
	adminCookieName = "hippo_admin_session"
	adminSessionTTL = 12 * time.Hour
)

type adminOptions struct {
	listenAddr              string
	dbPath                  string
	adminPassword           string
	sessionExportBufferSize int
}

type adminServer struct {
	application             *gin.Engine
	enrollment              *gin.Engine
	db                      *gorm.DB
	listenerAddr            net.Addr
	password                string
	viewJWTSigningKey       []byte
	sessionExportBufferSize int
	sessionsMu              sync.Mutex
	sessions                map[string]time.Time
}

type setupResponse struct {
	Name       string       `json:"name"`
	Tags       []common.Tag `json:"tags"`
	Secret     string       `json:"secret"`
	OTPAuthURL string       `json:"otpauth_url"`
	QRCodePNG  string       `json:"qr_code_png"`
}

type errorResponse struct {
	Error string `json:"error"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "admin:", err)
		os.Exit(1)
	}
}

func parseOptions(args []string) (adminOptions, error) {
	flags := flag.NewFlagSet("admin", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	listenAddr := flags.String("listen", envOrDefault("HIPPO_ADMIN_ADDR", "127.0.0.1:8081"), "application and admin service listen address")
	dbPath := flags.String("db", util.DatabasePathFromEnv(), "SQLite database path")
	adminPassword := flags.String("admin-password", "", "required password for the admin UI")
	sessionExportBufferSize := flags.Int("session-export-buffer-size", defaultSessionCSVBufferSize, "session CSV output buffer size in bytes")
	if err := flags.Parse(args); err != nil {
		return adminOptions{}, fmt.Errorf("parse arguments: %w", err)
	}
	if flags.NArg() != 0 {
		return adminOptions{}, errors.New("unexpected positional arguments")
	}
	if _, _, err := net.SplitHostPort(*listenAddr); err != nil {
		return adminOptions{}, errors.New("--listen must be a host:port address (default: 127.0.0.1:8081)")
	}
	if strings.TrimSpace(*dbPath) == "" {
		return adminOptions{}, errors.New("--db must be a non-empty SQLite database path")
	}
	if strings.TrimSpace(*adminPassword) == "" {
		return adminOptions{}, errors.New("--admin-password is required and must not be blank")
	}
	if *sessionExportBufferSize <= 0 {
		return adminOptions{}, errors.New("--session-export-buffer-size must be greater than zero")
	}
	return adminOptions{listenAddr: *listenAddr, dbPath: *dbPath, adminPassword: *adminPassword, sessionExportBufferSize: *sessionExportBufferSize}, nil
}

func run(args []string) error {
	options, err := parseOptions(args)
	if err != nil {
		return err
	}
	viewJWTSigningKey, err := viewjwt.LoadSigningKey()
	if err != nil {
		return fmt.Errorf("configure quarantine view JWT signing key: %w", err)
	}
	tlsConfig, err := tlsconfig.Load()
	if err != nil {
		return fmt.Errorf("configure HTTPS: %w", err)
	}
	db, err := openDatabase(options.dbPath)
	if err != nil {
		return fmt.Errorf("initialize application database: %w", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		return fmt.Errorf("get application database connection: %w", err)
	}
	defer sqlDB.Close()

	listener, err := net.Listen("tcp", options.listenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", options.listenAddr, err)
	}

	gin.SetMode(gin.ReleaseMode)
	slog.Default().Debug("Hippopotamus version", "version", util.Version)
	session := util.Session{Db: db, Logger: slog.Default()}
	application := newAdminApplicationRouter(session)
	server := &adminServer{application: application, enrollment: newEnrollmentRouter(session), db: db, listenerAddr: listener.Addr(), password: options.adminPassword, viewJWTSigningKey: viewJWTSigningKey, sessionExportBufferSize: options.sessionExportBufferSize}
	router := server.router()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logAdminStartup(slog.Default(), listener.Addr(), tlsConfig != nil)
	return serve(ctx, listener, router, tlsConfig)
}

func enrollmentURL(addr net.Addr, secure ...bool) string {
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return ""
	}
	if host == "" {
		host = "localhost"
	} else if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host = "localhost"
	}
	scheme := "http"
	if len(secure) > 0 && secure[0] {
		scheme = "https"
	}
	return (&url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port), Path: "/"}).String()
}

func logAdminStartup(logger *slog.Logger, addr net.Addr, secure ...bool) {
	logger.Info("admin server is running", "address", addr.String(), "enrollment_url", enrollmentURL(addr, secure...))
}

func openDatabase(path string) (*gorm.DB, error) {
	db, err := gorm.Open(sqlite.New(sqlite.Config{DriverName: "sqlite", DSN: path}), &gorm.Config{Logger: gormlogger.New(log.New(os.Stderr, "\r\n", log.LstdFlags), gormlogger.Config{SlowThreshold: 200 * time.Millisecond, LogLevel: gormlogger.Warn, IgnoreRecordNotFoundError: true, ParameterizedQueries: true})})
	if err != nil {
		return nil, err
	}
	if path == ":memory:" {
		sqlDB, err := db.DB()
		if err != nil {
			return nil, err
		}
		// SQLite's in-memory database is connection-local unless shared-cache is
		// enabled; keep the application's default database on one connection.
		sqlDB.SetMaxOpenConns(1)
		sqlDB.SetMaxIdleConns(1)
	}
	if err := db.AutoMigrate(&quarantine.MatchModel{}, &quarantine.SessionModel{}, &quarantine.QuarantineModel{}, &quarantine.QuarantineWebhookConfigModel{}, &users.UserModel{}, &execenv.EnvironmentVariable{}, &execenv.ExecutionConfig{}); err != nil {
		if sqlDB, dbErr := db.DB(); dbErr == nil {
			_ = sqlDB.Close()
		}
		return nil, err
	}
	return db, nil
}

func serve(ctx context.Context, listener net.Listener, handler http.Handler, tlsConfig *tls.Config) error {
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- tlsconfig.Serve(server, listener, tlsConfig)
	}()

	select {
	case err := <-serverErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("application server stopped: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return fmt.Errorf("shut down application server: %w", err)
		}
		err := <-serverErr
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("application server stopped: %w", err)
		}
		return nil
	}
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func newAdminApplicationRouter(session util.Session) *gin.Engine {
	return quarantine.NewApplicationRouter(session)
}

func newEnrollmentRouter(session util.Session) *gin.Engine {
	router := gin.New()
	userC := users.Controller{Session: session}
	router.GET("/users", userC.ListUsers)
	router.GET("/users/:name", userC.GetUser)
	router.PUT("/users/:name/tags", userC.UpdateUserTags)
	router.DELETE("/users/:name", userC.DeleteUser)
	router.GET("/users/:name/totp", userC.GetTOTPStatus)
	router.POST("/users/:name/totp/reset", userC.ResetTOTP)
	router.DELETE("/users/:name/totp", userC.RevokeTOTP)
	router.POST("/users", userC.NewUser)
	router.POST("/users/:name/totp/verify", userC.VerifyTOTP)
	router.POST("/totp", userC.NewUser)
	return router
}

func (s *adminServer) router() *gin.Engine {
	router := s.application
	protection := security.NewProtection(security.DefaultConfig())
	router.GET("/login", s.loginPage)
	router.POST("/api/login", protection.Middleware(), s.login)
	viewTokenProtection := security.NewProtection(security.DefaultConfig())
	viewTokenNoStore := func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Next()
	}
	router.POST("/api/quarantine-view/token", viewTokenNoStore, viewTokenProtection.Middleware(), s.issueQuarantineViewToken)
	router.GET("/", s.requireAdminSession(), func(c *gin.Context) { c.Redirect(http.StatusFound, "/secure/") })
	secure := router.Group("/secure", s.requireAdminSession())
	secure.POST("/api/logout", s.logout)
	serveDashboard := func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' https://cdn.jsdelivr.net; script-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(renderVersionedPage(adminPage, util.Version)))
	}
	secure.GET("/", serveDashboard)
	// Keep these UI pages distinct from the TOTP-protected quarantine API collection paths.
	for _, page := range []string{"users", "matches/", "exec-env-vars", "sessions", "quarantines/", "webhook"} {
		secure.GET("/"+page, serveDashboard)
	}
	secure.GET("/api/users", s.forwardManagement)
	secure.GET("/api/users/:name", s.forwardManagement)
	secure.PUT("/api/users/:name/tags", s.forwardManagement)
	secure.DELETE("/api/users/:name", s.forwardManagement)
	secure.GET("/api/users/:name/totp", s.forwardManagement)
	secure.POST("/api/users/:name/totp/reset", s.resetTOTP)
	secure.DELETE("/api/users/:name/totp", s.forwardManagement)
	secure.GET("/api/matches", s.listMatchRules)
	secure.GET("/api/matches/:id", s.getMatchRule)
	secure.POST("/api/matches", s.createMatchRule)
	secure.PUT("/api/matches/:id", s.updateMatchRule)
	secure.DELETE("/api/matches/:id", s.deleteMatchRule)
	secure.GET("/api/sessions", s.listSessions)
	secure.GET("/api/sessions/export", s.exportSessions)
	secure.GET("/api/sessions/:uuid", s.getSession)
	secure.PUT("/api/sessions/:uuid/tags", s.updateSessionTags)
	secure.POST("/api/sessions/:uuid/release", s.releaseSession)
	secure.POST("/api/sessions/:uuid/reject", s.rejectSession)
	secure.GET("/api/quarantines", s.listQuarantines)
	secure.GET("/api/quarantines/:id", s.getQuarantine)
	secure.PUT("/api/quarantines/:id/tags", s.updateQuarantineTags)
	secure.GET("/api/quarantine-webhooks", s.listQuarantineWebhookConfigs)
	secure.POST("/api/quarantine-webhooks/preview", s.previewQuarantineWebhook)
	secure.POST("/api/quarantine-webhooks", s.createQuarantineWebhookConfig)
	secure.PUT("/api/quarantine-webhooks/:id", s.updateQuarantineWebhookConfig)
	secure.DELETE("/api/quarantine-webhooks/:id", s.deleteQuarantineWebhookConfig)
	secure.GET("/api/exec-env-vars", s.listExecEnvVars)
	secure.POST("/api/exec-env-vars", s.createExecEnvVar)
	secure.PUT("/api/exec-env-vars/:id", s.updateExecEnvVar)
	secure.DELETE("/api/exec-env-vars/:id", s.deleteExecEnvVar)
	secure.GET("/api/exec-config", s.getExecConfig)
	secure.PUT("/api/exec-config", s.updateExecConfig)
	secure.POST("/api/users", s.createUser)
	secure.POST("/api/users/:name/totp/verify", protection.Middleware(), s.verifyTOTP)
	// Preserve the original enrollment API for authenticated admin clients.
	secure.POST("/users", s.forwardEnrollment)
	secure.POST("/users/:name/totp/verify", protection.Middleware(), s.forwardEnrollment)
	secure.POST("/totp", s.forwardEnrollment)
	return router
}

func (s *adminServer) loginPage(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Security-Policy", "default-src 'self'; style-src 'self' https://cdn.jsdelivr.net; script-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(renderVersionedPage(loginPage, util.Version)))
}

func renderVersionedPage(page, version string) string {
	return strings.ReplaceAll(page, "{{VERSION}}", html.EscapeString(version))
}

func (s *adminServer) login(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(c.Request.Body).Decode(&request); err != nil || !s.passwordMatches(request.Password) {
		writeError(c, http.StatusUnauthorized, "Invalid admin password.")
		return
	}
	token, expiresAt, err := s.newAdminSession()
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not start an admin session.")
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: adminCookieName, Value: token, Path: "/", Expires: expiresAt,
		MaxAge: int(adminSessionTTL / time.Second), HttpOnly: true, Secure: requestIsSecure(c.Request), SameSite: http.SameSiteStrictMode,
	})
	c.Status(http.StatusNoContent)
}

func (s *adminServer) logout(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if cookie, err := c.Request.Cookie(adminCookieName); err == nil {
		s.sessionsMu.Lock()
		delete(s.sessions, cookie.Value)
		s.sessionsMu.Unlock()
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: adminCookieName, Value: "", Path: "/", Expires: time.Unix(1, 0), MaxAge: -1,
		HttpOnly: true, Secure: requestIsSecure(c.Request), SameSite: http.SameSiteStrictMode,
	})
	c.Status(http.StatusNoContent)
}

func (s *adminServer) passwordMatches(password string) bool {
	configured := sha256.Sum256([]byte(s.password))
	provided := sha256.Sum256([]byte(password))
	return subtle.ConstantTimeCompare(configured[:], provided[:]) == 1
}

func (s *adminServer) newAdminSession() (string, time.Time, error) {
	var randomToken [32]byte
	if _, err := rand.Read(randomToken[:]); err != nil {
		return "", time.Time{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(randomToken[:])
	expiresAt := time.Now().Add(adminSessionTTL)
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	if s.sessions == nil {
		s.sessions = make(map[string]time.Time)
	}
	now := time.Now()
	for existing, expiry := range s.sessions {
		if !expiry.After(now) {
			delete(s.sessions, existing)
		}
	}
	s.sessions[token] = expiresAt
	return token, expiresAt, nil
}

func (s *adminServer) hasAdminSession(request *http.Request) bool {
	cookie, err := request.Cookie(adminCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	now := time.Now()
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	expiresAt, ok := s.sessions[cookie.Value]
	if !ok {
		return false
	}
	if !expiresAt.After(now) {
		delete(s.sessions, cookie.Value)
		return false
	}
	return true
}

func (s *adminServer) requireAdminSession() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		if !s.hasAdminSession(c.Request) {
			if strings.HasPrefix(c.Request.URL.Path, "/secure/api/") || (c.Request.URL.Path == "/secure/users" && c.Request.Method != http.MethodGet) || strings.HasPrefix(c.Request.URL.Path, "/secure/users/") || c.Request.URL.Path == "/secure/totp" {
				writeError(c, http.StatusUnauthorized, "Admin login required.")
			} else {
				c.Redirect(http.StatusFound, "/login")
			}
			c.Abort()
			return
		}
		c.Next()
	}
}

func requestIsSecure(request *http.Request) bool {
	return request.TLS != nil || strings.EqualFold(request.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *adminServer) forwardEnrollment(c *gin.Context) {
	request := c.Request.Clone(c.Request.Context())
	request.RequestURI = ""
	request.URL = new(url.URL)
	*request.URL = *c.Request.URL
	request.URL.Path = strings.TrimPrefix(request.URL.Path, "/secure")
	request.URL.RawPath = strings.TrimPrefix(request.URL.RawPath, "/secure")
	response := httptest.NewRecorder()
	s.enrollment.ServeHTTP(response, request)
	for name, values := range response.Header() {
		for _, value := range values {
			c.Writer.Header().Add(name, value)
		}
	}
	c.Data(response.Code, response.Header().Get("Content-Type"), response.Body.Bytes())
}

// forwardManagement maps authenticated /secure/api paths onto the admin-only
// user router while preserving the method, query, body, and response headers.
func (s *adminServer) forwardManagement(c *gin.Context) {
	request := c.Request.Clone(c.Request.Context())
	request.RequestURI = ""
	request.URL = new(url.URL)
	*request.URL = *c.Request.URL
	request.URL.Path = strings.TrimPrefix(request.URL.Path, "/secure/api")
	request.URL.RawPath = strings.TrimPrefix(request.URL.RawPath, "/secure/api")
	response := httptest.NewRecorder()
	s.enrollment.ServeHTTP(response, request)
	for name, values := range response.Header() {
		for _, value := range values {
			c.Writer.Header().Add(name, value)
		}
	}
	c.Data(response.Code, response.Header().Get("Content-Type"), response.Body.Bytes())
}

func (s *adminServer) callEnrollment(c *gin.Context, method, path string, body []byte) *httptest.ResponseRecorder {
	request := c.Request.Clone(c.Request.Context())
	request.Method = method
	request.URL = &url.URL{Path: path}
	request.RequestURI = ""
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	request.Header = c.Request.Header.Clone()
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.enrollment.ServeHTTP(response, request)
	return response
}

func setupResponseWithQRCode(body io.Reader) (setupResponse, error) {
	var setup setupResponse
	if err := json.NewDecoder(io.LimitReader(body, maxResponseBody)).Decode(&setup); err != nil ||
		strings.TrimSpace(setup.Name) == "" || setup.Secret == "" || setup.OTPAuthURL == "" {
		return setup, errors.New("The application API returned incomplete authenticator setup material.")
	}
	qrCodePNG, err := makeQRCodePNG(setup.OTPAuthURL)
	if err != nil {
		return setup, errors.New("The application API returned an invalid authenticator setup URI.")
	}
	setup.QRCodePNG = qrCodePNG
	return setup, nil
}

func (s *adminServer) resetTOTP(c *gin.Context) {
	request := c.Request.Clone(c.Request.Context())
	request.RequestURI = ""
	request.URL = new(url.URL)
	*request.URL = *c.Request.URL
	request.URL.Path = strings.TrimPrefix(request.URL.Path, "/secure/api")
	request.URL.RawPath = strings.TrimPrefix(request.URL.RawPath, "/secure/api")
	response := httptest.NewRecorder()
	s.enrollment.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		for name, values := range response.Header() {
			for _, value := range values {
				c.Writer.Header().Add(name, value)
			}
		}
		c.Data(response.Code, response.Header().Get("Content-Type"), response.Body.Bytes())
		return
	}
	setup, err := setupResponseWithQRCode(response.Body)
	if err != nil {
		writeError(c, http.StatusBadGateway, err.Error())
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(response.Code, setup)
}

func (s *adminServer) createUser(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request struct {
		Name string `json:"name" binding:"required"`
		common.Tags
	}
	if err := c.ShouldBindJSON(&request); err != nil || strings.TrimSpace(request.Name) == "" {
		writeError(c, http.StatusBadRequest, "Enter a valid username.")
		return
	}
	request.Name = strings.TrimSpace(request.Name)
	if err := request.Tags.Validate(); err != nil {
		writeError(c, http.StatusBadRequest, "Enter valid user tags.")
		return
	}
	body, err := json.Marshal(map[string]any{"name": request.Name, "tags": request.Tags.Tags})
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not prepare the user request.")
		return
	}
	response := s.callEnrollment(c, http.MethodPost, "/users", body)
	if response.Code != http.StatusCreated {
		switch response.Code {
		case http.StatusBadRequest:
			writeError(c, http.StatusBadRequest, "Enter a valid username.")
		case http.StatusConflict:
			writeError(c, http.StatusConflict, "A user with that username already exists.")
		default:
			writeError(c, http.StatusBadGateway, fmt.Sprintf("The application API could not create the user (HTTP %d).", response.Code))
		}
		return
	}

	setup, err := setupResponseWithQRCode(response.Body)
	if err != nil {
		writeError(c, http.StatusBadGateway, err.Error())
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusCreated, setup)
}

func makeQRCodePNG(otpAuthURL string) (string, error) {
	key, err := otp.NewKeyFromURL(otpAuthURL)
	if err != nil {
		return "", err
	}
	qrImage, err := key.Image(200, 200)
	if err != nil {
		return "", err
	}
	var pngData bytes.Buffer
	if err := png.Encode(&pngData, qrImage); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pngData.Bytes()), nil
}

func (s *adminServer) verifyTOTP(c *gin.Context) {
	name := c.Param("name")
	if name == "" {
		writeError(c, http.StatusBadRequest, "The username is required.")
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request struct {
		Code string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&request); err != nil || strings.TrimSpace(request.Code) == "" {
		writeError(c, http.StatusBadRequest, "Enter the current authenticator code.")
		return
	}
	body, err := json.Marshal(map[string]string{"code": strings.TrimSpace(request.Code)})
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not prepare TOTP verification.")
		return
	}
	path := "/users/" + url.PathEscape(name) + "/totp/verify"
	response := s.callEnrollment(c, http.MethodPost, path, body)
	switch response.Code {
	case http.StatusOK:
		var result struct {
			Name     string `json:"name"`
			Enrolled bool   `json:"enrolled"`
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, maxResponseBody)).Decode(&result); err != nil ||
			!result.Enrolled || result.Name != name {
			writeError(c, http.StatusBadGateway, "The application API did not confirm TOTP enrollment.")
			return
		}
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusOK, result)
	case http.StatusUnauthorized:
		writeError(c, http.StatusUnauthorized, "The authenticator code was not accepted. Check the device time and enter the current code.")
	case http.StatusBadRequest:
		writeError(c, http.StatusBadRequest, "Enter the current authenticator code.")
	case http.StatusNotFound:
		writeError(c, http.StatusNotFound, "The user was not found. Start enrollment again with a valid username.")
	default:
		writeError(c, http.StatusBadGateway, fmt.Sprintf("The application API could not verify enrollment (HTTP %d).", response.Code))
	}
}

func writeError(c *gin.Context, status int, message string) {
	c.Header("Cache-Control", "no-store")
	c.JSON(status, errorResponse{Error: message})
}

const loginPage = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Hippopotamus · Admin login</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <script>
    document.addEventListener("DOMContentLoaded", () => {
      const form = document.getElementById("login-form");
      const error = document.getElementById("error");
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        error.classList.add("d-none");
        const button = form.querySelector("button");
        button.disabled = true;
        try {
          const response = await fetch("/api/login", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({password: document.getElementById("password").value})
          });
          if (!response.ok) throw new Error("The password was not accepted.");
          window.location.assign("/secure/");
        } catch (err) {
          error.textContent = err.message;
          error.classList.remove("d-none");
        } finally {
          button.disabled = false;
        }
      });
    });
  </script>
</head>
<body>
  <main class="container py-5" style="max-width: 32rem">
    <h1 class="h2 mb-4">Admin login</h1>
    <div id="error" class="alert alert-danger d-none" role="alert"></div>
    <form id="login-form" class="card card-body">
      <label for="password" class="form-label">Admin password</label>
      <input id="password" name="password" type="password" class="form-control mb-3" autocomplete="current-password" required>
      <button class="btn btn-primary" type="submit">Log in</button>
    </form>
    <footer class="small text-secondary mt-3 text-end">{{VERSION}}</footer>
  </main>
</body>
</html>`

//go:embed dashboard.html
var adminPage string
