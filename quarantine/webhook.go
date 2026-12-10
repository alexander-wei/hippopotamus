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

	configs, err := LoadQuarantineWebhookConfigs(session.Db)
	if err != nil {
		logger.Error("Could not load quarantine webhook configurations", "error", err)
		return
	}
	if len(configs) == 0 {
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

	client := &http.Client{Timeout: quarantineWebhookRequestTimeout}
	for _, config := range configs {
		request, err := http.NewRequest(http.MethodPost, config.EndpointURL, bytes.NewReader(body))
		if err != nil {
			logger.Error("Could not create quarantine webhook request", "webhook_id", config.ID, "error", err)
			continue
		}
		for name, value := range config.Headers {
			request.Header.Set(name, value)
		}
		request.Header.Set("Content-Type", "application/json")

		response, err := client.Do(request)
		if err != nil {
			logger.Error("Quarantine webhook delivery failed", "webhook_id", config.ID, "error", err)
			continue
		}
		response.Body.Close()
		if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
			logger.Error("Quarantine webhook returned an unsuccessful status", "webhook_id", config.ID, "status", response.StatusCode)
		}
	}
}
