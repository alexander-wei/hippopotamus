package quarantine

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	util "hippopotamus"
)

func TestSendQuarantineWebhookAttemptsAndLogsEveryConfiguredDestination(t *testing.T) {
	var firstCalls atomic.Int32
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		firstCalls.Add(1)
		assertQuarantineWebhookRequest(t, r)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer first.Close()

	var secondCalls atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondCalls.Add(1)
		assertQuarantineWebhookRequest(t, r)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer second.Close()

	db, err := openTestDB(filepath.Join(t.TempDir(), "webhooks.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&QuarantineWebhookConfigModel{}); err != nil {
		t.Fatal(err)
	}
	firstConfig, err := CreateQuarantineWebhookConfig(db, QuarantineWebhookConfig{EndpointURL: first.URL + "/?token=private", Headers: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	secondConfig, err := CreateQuarantineWebhookConfig(db, QuarantineWebhookConfig{EndpointURL: second.URL, Headers: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	sendQuarantineWebhook(util.Session{Db: db, Logger: logger}, &SessionModel{Uuid: "test-session"})

	if got := firstCalls.Load(); got != 1 {
		t.Errorf("first destination received %d requests, want 1", got)
	}
	if got := secondCalls.Load(); got != 1 {
		t.Errorf("second destination received %d requests, want 1", got)
	}
	logOutput := logs.String()
	for _, want := range []string{
		"Quarantine webhook returned an unsuccessful status",
		"Quarantine webhook delivered",
		"webhook_id=" + strconv.FormatUint(uint64(firstConfig.ID), 10),
		"webhook_id=" + strconv.FormatUint(uint64(secondConfig.ID), 10),
		"status=503",
		"status=202",
		"duration_ms=",
	} {
		if !strings.Contains(logOutput, want) {
			t.Errorf("delivery logs do not contain %q:\n%s", want, logOutput)
		}
	}
	if strings.Contains(logOutput, "private") || strings.Contains(logOutput, "token=") || strings.Contains(logOutput, "test-session") {
		t.Errorf("delivery logs contain endpoint/query or webhook-body data:\n%s", logOutput)
	}
}

func assertQuarantineWebhookRequest(t *testing.T, r *http.Request) {
	t.Helper()
	if r.Method != http.MethodPost {
		t.Errorf("request method = %q, want POST", r.Method)
	}
	if got := r.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Errorf("read request body: %v", err)
		return
	}
	if !strings.Contains(string(body), `"event":"session.quarantined"`) || !strings.Contains(string(body), `"session_id":"test-session"`) {
		t.Errorf("unexpected webhook body: %s", body)
	}
}


func TestQuarantineWebhookRequestTimeoutExceedsLambdaTimeout(t *testing.T) {
	if quarantineWebhookRequestTimeout <= 30*time.Second {
		t.Fatalf("webhook client timeout = %s, want more than the 30s receiver Lambda timeout", quarantineWebhookRequestTimeout)
	}
	if quarantineWebhookRequestTimeout > 40*time.Second {
		t.Fatalf("webhook client timeout = %s, want no more than a 10s margin over the receiver Lambda timeout", quarantineWebhookRequestTimeout)
	}
}
