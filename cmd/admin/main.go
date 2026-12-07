// Admin runs the full application API and user-provisioning interface.
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"image/png"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	util "hippopotamus"
	"hippopotamus/quarantine"
	"hippopotamus/users"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	_ "modernc.org/sqlite"
)

const (
	maxRequestBody  = 1 << 20
	maxResponseBody = 64 << 10
)

type adminOptions struct {
	listenAddr string
	dbPath     string
}

type adminServer struct {
	application *gin.Engine
}

type setupResponse struct {
	Name       string `json:"name"`
	Secret     string `json:"secret"`
	OTPAuthURL string `json:"otpauth_url"`
	QRCodePNG  string `json:"qr_code_png"`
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
	return adminOptions{listenAddr: *listenAddr, dbPath: *dbPath}, nil
}

func run(args []string) error {
	options, err := parseOptions(args)
	if err != nil {
		return err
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
	session := util.Session{Db: db, Logger: slog.Default()}
	application := newAdminApplicationRouter(session)
	server := &adminServer{application: application}
	router := server.router()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logAdminStartup(slog.Default(), listener.Addr())
	return serve(ctx, listener, router)
}

func enrollmentURL(addr net.Addr) string {
	host, port, err := net.SplitHostPort(addr.String())
	if err != nil {
		return ""
	}
	if host == "" {
		host = "localhost"
	} else if ip := net.ParseIP(host); ip != nil && ip.IsUnspecified() {
		host = "localhost"
	}
	return (&url.URL{Scheme: "http", Host: net.JoinHostPort(host, port), Path: "/"}).String()
}

func logAdminStartup(logger *slog.Logger, addr net.Addr) {
	logger.Info("admin server is running", "address", addr.String(), "enrollment_url", enrollmentURL(addr))
}

func openDatabase(path string) (*gorm.DB, error) {
	db, err := gorm.Open(sqlite.New(sqlite.Config{DriverName: "sqlite", DSN: path}), &gorm.Config{})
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
	if err := db.AutoMigrate(&quarantine.MatchModel{}, &quarantine.SessionModel{}, &quarantine.QuarantineModel{}, &users.UserModel{}); err != nil {
		if sqlDB, dbErr := db.DB(); dbErr == nil {
			_ = sqlDB.Close()
		}
		return nil, err
	}
	return db, nil
}

func serve(ctx context.Context, listener net.Listener, handler http.Handler) error {
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- server.Serve(listener)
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
	router := quarantine.NewApplicationRouter(session)
	userC := users.Controller{Session: session}
	router.POST("/users", userC.NewUser)
	router.POST("/users/:name/totp/verify", userC.VerifyTOTP)
	// Keep the original enrollment path available for existing admin clients.
	router.POST("/totp", userC.NewUser)
	return router
}

func (s *adminServer) router() *gin.Engine {
	router := s.application
	router.GET("/", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' https://cdn.jsdelivr.net; script-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(adminPage))
	})
	router.POST("/api/users", s.createUser)
	router.POST("/api/users/:name/totp/verify", s.verifyTOTP)
	return router
}

func (s *adminServer) callApplication(c *gin.Context, method, path string, body []byte) *httptest.ResponseRecorder {
	request := c.Request.Clone(c.Request.Context())
	request.Method = method
	request.URL = &url.URL{Path: path}
	request.RequestURI = ""
	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	request.Header = c.Request.Header.Clone()
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.application.ServeHTTP(response, request)
	return response
}

func (s *adminServer) createUser(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxRequestBody)
	var request struct {
		Name string `json:"name" binding:"required"`
	}
	if err := c.ShouldBindJSON(&request); err != nil || strings.TrimSpace(request.Name) == "" {
		writeError(c, http.StatusBadRequest, "Enter a valid username.")
		return
	}
	request.Name = strings.TrimSpace(request.Name)
	body, err := json.Marshal(map[string]string{"name": request.Name})
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not prepare the user request.")
		return
	}
	response := s.callApplication(c, http.MethodPost, "/users", body)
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

	var setup setupResponse
	if err := json.NewDecoder(io.LimitReader(response.Body, maxResponseBody)).Decode(&setup); err != nil ||
		strings.TrimSpace(setup.Name) == "" || setup.Secret == "" || setup.OTPAuthURL == "" {
		writeError(c, http.StatusBadGateway, "The application API returned incomplete authenticator setup material.")
		return
	}
	qrCodePNG, err := makeQRCodePNG(setup.OTPAuthURL)
	if err != nil {
		writeError(c, http.StatusBadGateway, "The application API returned an invalid authenticator setup URI.")
		return
	}
	setup.QRCodePNG = qrCodePNG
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
	response := s.callApplication(c, http.MethodPost, path, body)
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

const adminPage = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Hippopotamus · Admin</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
  <script>
    async function api(path, body) {
      const response = await fetch(path, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify(body)
      });
      let data;
      try { data = await response.json(); } catch (_) { data = {}; }
      if (!response.ok) throw new Error(data.error || "The request failed. Please try again.");
      return data;
    }

    function showError(element, message) {
      element.textContent = message;
      element.classList.remove("d-none");
    }

    document.addEventListener("DOMContentLoaded", () => {
      const createForm = document.getElementById("create-form");
      const verifyForm = document.getElementById("verify-form");
      const error = document.getElementById("error");
      const setup = document.getElementById("setup");
      const complete = document.getElementById("complete");
      const nameInput = document.getElementById("name");
      const codeInput = document.getElementById("code");
      let enrolledName = "";

      createForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        error.classList.add("d-none");
        const button = createForm.querySelector("button");
        button.disabled = true;
        try {
          const result = await api("/api/users", {name: nameInput.value});
          enrolledName = result.name;
          document.getElementById("setup-name").textContent = result.name;
          document.getElementById("setup-secret").textContent = result.secret;
          document.getElementById("setup-uri").textContent = result.otpauth_url;
          document.getElementById("setup-qr").src = "data:image/png;base64," + result.qr_code_png;
          setup.classList.remove("d-none");
          createForm.classList.add("d-none");
          codeInput.focus();
        } catch (err) {
          showError(error, err.message);
        } finally {
          button.disabled = false;
        }
      });

      verifyForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        error.classList.add("d-none");
        const button = verifyForm.querySelector("button");
        button.disabled = true;
        try {
          await api("/api/users/" + encodeURIComponent(enrolledName) + "/totp/verify", {code: codeInput.value});
          setup.classList.add("d-none");
          document.getElementById("setup-secret").textContent = "";
          document.getElementById("setup-uri").textContent = "";
          document.getElementById("setup-qr").removeAttribute("src");
          complete.textContent = "TOTP enrollment is complete for " + enrolledName + ".";
          complete.classList.remove("d-none");
        } catch (err) {
          showError(error, err.message);
        } finally {
          button.disabled = false;
        }
      });
    });
  </script>
</head>
<body>
  <main class="container py-5" style="max-width: 42rem">
    <h1 class="h2 mb-4">Admin · Enroll a user</h1>
    <div id="error" class="alert alert-danger d-none" role="alert"></div>
    <div id="complete" class="alert alert-success d-none" role="status"></div>
    <form id="create-form" class="card card-body">
      <label for="name" class="form-label">Username</label>
      <input id="name" name="name" class="form-control mb-3" required autocomplete="off">
      <button class="btn btn-primary" type="submit">Create user</button>
    </form>
    <section id="setup" class="card card-body mt-4 d-none" aria-live="polite">
      <h2 class="h5">Set up an authenticator for <span id="setup-name"></span></h2>
      <p>Scan this QR code with your authenticator, or enter the secret manually. Keep this setup material private.</p>
      <img id="setup-qr" class="img-fluid mb-3" width="200" height="200" alt="Authenticator setup QR code">
      <dl>
        <dt>Authenticator URI</dt>
        <dd id="setup-uri" class="font-monospace text-break"></dd>
        <dt>Secret</dt>
        <dd id="setup-secret" class="font-monospace"></dd>
      </dl>
      <form id="verify-form">
        <label for="code" class="form-label">Current authenticator code</label>
        <input id="code" name="code" class="form-control mb-3" inputmode="numeric" autocomplete="one-time-code" required>
        <button class="btn btn-success" type="submit">Verify and finish</button>
      </form>
    </section>
  </main>
</body>
</html>`
