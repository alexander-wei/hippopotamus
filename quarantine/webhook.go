package quarantine

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	util "hippopotamus"
)

const quarantineWebhookRequestTimeout = 5 * time.Second

type quarantineWebhookEvent struct {
	Event      string    `json:"event"`
	OccurredAt time.Time `json:"occurred_at"`
	SessionID  string    `json:"session_id"`
}

func sendQuarantineWebhook(session util.Session, record *SessionModel) {
	logger := session.Logger
	if logger == nil {
		logger = slog.Default()
	}

	config, configured, err := LoadQuarantineWebhookConfig(session.Db)
	if err != nil {
		logger.Error("Could not load quarantine webhook configuration", "error", err)
		return
	}
	if !configured {
		return
	}

	body, err := json.Marshal(quarantineWebhookEvent{
		Event:      "session.quarantined",
		OccurredAt: time.Now().UTC(),
		SessionID:  record.Uuid,
	})
	if err != nil {
		logger.Error("Could not encode quarantine webhook event", "error", err)
		return
	}

	request, err := http.NewRequest(http.MethodPost, config.EndpointURL, bytes.NewReader(body))
	if err != nil {
		logger.Error("Could not create quarantine webhook request", "error", err)
		return
	}
	for name, value := range config.Headers {
		request.Header.Set(name, value)
	}
	request.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: quarantineWebhookRequestTimeout}
	response, err := client.Do(request)
	if err != nil {
		logger.Error("Quarantine webhook delivery failed", "error", err)
		return
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		logger.Error("Quarantine webhook returned an unsuccessful status", "status", response.StatusCode)
	}
}
