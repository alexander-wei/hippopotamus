package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hippopotamus/quarantine"

	"github.com/gin-gonic/gin"
)

const webhookPreviewSessionToken = "preview-session-token"

func newWebhookPreviewTestServer(t *testing.T) *adminServer {
	t.Helper()
	db, err := openDatabase(filepath.Join(t.TempDir(), "webhook-preview.db"))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get SQL database: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	return &adminServer{
		application: gin.New(),
		db:          db,
		sessions: map[string]time.Time{
			webhookPreviewSessionToken: time.Now().Add(time.Hour),
		},
	}
}

func postWebhookPreview(t *testing.T, server *adminServer, messageTemplate string, authenticated bool) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(quarantineWebhookPreviewRequest{MessageTemplate: messageTemplate})
	if err != nil {
		t.Fatalf("encode preview request: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/secure/api/quarantine-webhooks/preview", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if authenticated {
		request.AddCookie(&http.Cookie{Name: adminCookieName, Value: webhookPreviewSessionToken})
	}
	response := httptest.NewRecorder()
	server.router().ServeHTTP(response, request)
	return response
}

func decodeWebhookPreview(t *testing.T, response *httptest.ResponseRecorder) (string, []string, quarantineWebhookPreviewEvent) {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(response.Body.Bytes(), &fields); err != nil {
		t.Fatalf("decode preview response: %v; body=%s", err, response.Body.String())
	}
	var source string
	if err := json.Unmarshal(fields["source"], &source); err != nil {
		t.Fatalf("decode preview source: %v", err)
	}
	var unavailable []string
	if err := json.Unmarshal(fields["unavailable_values"], &unavailable); err != nil {
		t.Fatalf("decode unavailable values: %v", err)
	}
	var event quarantineWebhookPreviewEvent
	if err := json.Unmarshal(fields["body"], &event); err != nil {
		t.Fatalf("decode preview event: %v; body=%s", err, string(fields["body"]))
	}
	return source, unavailable, event
}

func containsPreviewValue(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestWebhookPreviewWithoutQuarantineMarksSessionValuesUnavailable(t *testing.T) {
	server := newWebhookPreviewTestServer(t)
	response := postWebhookPreview(t, server, "Session={{.Session}} Release={{.ReleaseURL}}", true)
	if response.Code != http.StatusOK {
		t.Fatalf("preview status = %d, body=%s; want %d", response.Code, response.Body.String(), http.StatusOK)
	}

	source, unavailable, event := decodeWebhookPreview(t, response)
	if event.SessionID != "" || event.Msg != "Session= Release=" {
		t.Fatalf("preview event = %+v, want blank session values", event)
	}
	if !strings.Contains(source, "No quarantined session is available") {
		t.Fatalf("preview source = %q, want no-session notice", source)
	}
	for _, value := range []string{"Session", "ReleaseURL", "ServerDetails", "ServerAddress", "IPAddress", "UserIPAddress"} {
		if !containsPreviewValue(unavailable, value) {
			t.Errorf("unavailable values %v omit %q", unavailable, value)
		}
	}
}

func TestWebhookPreviewUsesMostRecentQuarantineSession(t *testing.T) {
	server := newWebhookPreviewTestServer(t)
	const sessionID = "550e8400-e29b-41d4-a716-446655440000"
	session := quarantine.SessionModel{Uuid: sessionID}
	if err := server.db.Create(&session).Error; err != nil {
		t.Fatalf("create session fixture: %v", err)
	}
	record := quarantine.QuarantineModel{SessionID: session.ID}
	if err := server.db.Create(&record).Error; err != nil {
		t.Fatalf("create quarantine fixture: %v", err)
	}

	response := postWebhookPreview(t, server, "{{.Session}} {{.ReleaseURL}}", true)
	if response.Code != http.StatusOK {
		t.Fatalf("preview status = %d, body=%s; want %d", response.Code, response.Body.String(), http.StatusOK)
	}
	source, unavailable, event := decodeWebhookPreview(t, response)
	wantMessage := sessionID + " /sessions/" + sessionID + "/release"
	if event.SessionID != sessionID || event.Msg != wantMessage {
		t.Fatalf("preview event = %+v, want session %q and msg %q", event, sessionID, wantMessage)
	}
	if !strings.Contains(source, sessionID) {
		t.Fatalf("preview source = %q, want session ID %q", source, sessionID)
	}
	if containsPreviewValue(unavailable, "Session") || containsPreviewValue(unavailable, "ReleaseURL") {
		t.Fatalf("session-backed values marked unavailable: %v", unavailable)
	}
}

func TestWebhookPreviewRejectsTemplateExecutionErrors(t *testing.T) {
	server := newWebhookPreviewTestServer(t)
	response := postWebhookPreview(t, server, "{{range .Session}}x{{end}}", true)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("preview status = %d, body=%s; want %d", response.Code, response.Body.String(), http.StatusBadRequest)
	}
}

func TestWebhookPreviewRequiresAdminSession(t *testing.T) {
	server := newWebhookPreviewTestServer(t)
	response := postWebhookPreview(t, server, "ok", false)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated preview status = %d, body=%s; want %d", response.Code, response.Body.String(), http.StatusUnauthorized)
	}
}
