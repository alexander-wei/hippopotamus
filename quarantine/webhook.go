package quarantine

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"text/template"
	"time"

	util "hippopotamus"
)

const (
	quarantineWebhookRequestTimeout = 5 * time.Second
	quarantineWebhookSkipTLSVerify  = "HIPPO_WEBHOOK_SKIP_TLS_VERIFY"
)

var pendingQuarantineWebhookDeliveries sync.WaitGroup

func startQuarantineWebhookDelivery(session util.Session, record *SessionModel) {
	pendingQuarantineWebhookDeliveries.Add(1)
	go func() {
		defer pendingQuarantineWebhookDeliveries.Done()
		sendQuarantineWebhook(session, record)
	}()
}

// WaitForQuarantineWebhookDeliveries lets short-lived shell sessions keep
// pending deliveries alive until their bounded HTTP attempts have completed.
func WaitForQuarantineWebhookDeliveries() {
	pendingQuarantineWebhookDeliveries.Wait()
}

type quarantineWebhookEvent struct {
	Event         string    `json:"event"`
	OccurredAt    time.Time `json:"occurred_at"`
	SessionID     string    `json:"session_id"`
	Msg           string    `json:"msg"`
	ServerDetails string    `json:"server_details"`
	ServerAddress string    `json:"server_address"`
	IPAddress     string    `json:"ip_address"`
	UserIPAddress string    `json:"user_ip_address"`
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

	event := quarantineWebhookEvent{
		Event:      "session.quarantined",
		OccurredAt: time.Now().UTC(),
		SessionID:  record.Uuid,
	}
	client, err := quarantineWebhookHTTPClient()
	if err != nil {
		logger.Error("Could not configure quarantine webhook TLS", "error", err)
		return
	}
	for _, config := range configs {
		message, err := RenderQuarantineWebhookMessage(config.MessageTemplate, record.Uuid)
		if err != nil {
			logger.Error("Could not render quarantine webhook message", "webhook_id", config.ID, "error", err)
			continue
		}
		event.Msg = message
		body, err := json.Marshal(event)
		if err != nil {
			logger.Error("Could not encode quarantine webhook event", "webhook_id", config.ID, "error", err)
			continue
		}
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

func quarantineWebhookHTTPClient() (*http.Client, error) {
	skipTLSVerify := true
	if value := os.Getenv(quarantineWebhookSkipTLSVerify); value != "" {
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return nil, fmt.Errorf("%s must be a boolean: %w", quarantineWebhookSkipTLSVerify, err)
		}
		skipTLSVerify = parsed
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{ // #nosec G402 -- webhook TLS verification is intentionally configurable.
		InsecureSkipVerify: skipTLSVerify,
	}
	return &http.Client{Timeout: quarantineWebhookRequestTimeout, Transport: transport}, nil
}

// RenderQuarantineWebhookMessage renders a configured template with the values
// available to quarantine webhook delivery.
func RenderQuarantineWebhookMessage(messageTemplate, sessionUUID string) (string, error) {
	tmpl, err := template.New("quarantine message").Option("missingkey=zero").Parse(messageTemplate)
	if err != nil {
		return "", err
	}
	values := map[string]string{
		"ReleaseURL":    "",
		"Session":       sessionUUID,
		"ServerDetails": "",
		"ServerAddress": "",
		"IPAddress":     "",
		"UserIPAddress": "",
	}
	if sessionUUID != "" {
		values["ReleaseURL"] = "/sessions/" + url.PathEscape(sessionUUID) + "/release"
	}
	var message bytes.Buffer
	if err := tmpl.Execute(&message, values); err != nil {
		return "", err
	}
	return message.String(), nil
}

func renderQuarantineWebhookMessage(messageTemplate string, record *SessionModel) (string, error) {
	return RenderQuarantineWebhookMessage(messageTemplate, record.Uuid)
}
