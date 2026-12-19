package quarantine

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"time"

	util "hippopotamus"
)

const (
	quarantineWebhookRequestTimeout = 35 * time.Second
	quarantineWebhookSkipTLSVerify  = "HIPPO_WEBHOOK_SKIP_TLS_VERIFY"
)

var pendingQuarantineWebhookDeliveries sync.WaitGroup

func startQuarantineWebhookDelivery(session util.Session, record *SessionModel, releasePort int) {
	pendingQuarantineWebhookDeliveries.Add(1)
	go func() {
		defer pendingQuarantineWebhookDeliveries.Done()
		sendQuarantineWebhookWithReleasePort(session, record, releasePort)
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
	sendQuarantineWebhookWithReleasePort(session, record, 0)
}

func sendQuarantineWebhookWithReleasePort(session util.Session, record *SessionModel, releasePort int) {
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
		started := time.Now()
		commandLine := strings.Join(append([]string{record.Command0}, record.CommandArgs...), " ")
		message, err := renderQuarantineWebhookMessageWithReleasePort(config.MessageTemplate, record.Uuid, commandLine, releasePort)
		if err != nil {
			logger.Error("Could not render quarantine webhook message", "webhook_id", config.ID, "outcome", "template_error", "duration_ms", time.Since(started).Milliseconds())
			continue
		}
		event.Msg = message
		body, err := json.Marshal(event)
		if err != nil {
			logger.Error("Could not encode quarantine webhook event", "webhook_id", config.ID, "outcome", "encoding_error", "duration_ms", time.Since(started).Milliseconds())
			continue
		}
		request, err := http.NewRequest(http.MethodPost, config.EndpointURL, bytes.NewReader(body))
		if err != nil {
			logger.Error("Could not create quarantine webhook request", "webhook_id", config.ID, "outcome", "request_error", "error_type", fmt.Sprintf("%T", err), "duration_ms", time.Since(started).Milliseconds())
			continue
		}
		for name, value := range config.Headers {
			request.Header.Set(name, value)
		}
		request.Header.Set("Content-Type", "application/json")

		response, err := client.Do(request)
		if err != nil {
			logger.Error("Quarantine webhook delivery failed", "webhook_id", config.ID, "outcome", webhookDeliveryErrorCategory(err), "duration_ms", time.Since(started).Milliseconds())
			continue
		}
		response.Body.Close()
		duration := time.Since(started).Milliseconds()
		if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
			logger.Error("Quarantine webhook returned an unsuccessful status", "webhook_id", config.ID, "outcome", "http_error", "status", response.StatusCode, "duration_ms", duration)
			continue
		}
		logger.Info("Quarantine webhook delivered", "webhook_id", config.ID, "outcome", "success", "status", response.StatusCode, "duration_ms", duration)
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

// RenderQuarantineWebhookMessage renders a configured template with the session
// values available outside a quarantined application's release-listener context.
func RenderQuarantineWebhookMessage(messageTemplate, sessionUUID string) (string, error) {
	return renderQuarantineWebhookMessageWithValues(messageTemplate, sessionUUID, "", "", "")
}

// RenderQuarantineWebhookMessageForPreview renders a webhook message with the
// command line and admin application's IP address as the preview context. A
// preview has no quarantined application's release listener, so ReleasePort is
// unavailable.
func RenderQuarantineWebhookMessageForPreview(messageTemplate, sessionUUID, commandLine, adminIPAddress string) (string, error) {
	return renderQuarantineWebhookMessageWithValues(messageTemplate, sessionUUID, commandLine, "", adminIPAddress)
}

func renderQuarantineWebhookMessageWithReleasePort(messageTemplate, sessionUUID, commandLine string, releasePort int) (string, error) {
	return renderQuarantineWebhookMessageWithValues(messageTemplate, sessionUUID, commandLine, releasePort, "")
}

func renderQuarantineWebhookMessageWithValues(messageTemplate, sessionUUID, commandLine string, releasePort any, ipAddress string) (string, error) {
	tmpl, err := template.New("quarantine message").Option("missingkey=zero").Parse(messageTemplate)
	if err != nil {
		return "", err
	}
	values := map[string]any{
		"ReleaseURL":    "",
		"Session":       sessionUUID,
		"ServerDetails": "",
		"ServerAddress": "",
		"IPAddress":     ipAddress,
		"UserIPAddress": "",
		"ReleasePort":   releasePort,
		"Cmd":           commandLine,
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
	commandLine := strings.Join(append([]string{record.Command0}, record.CommandArgs...), " ")
	return renderQuarantineWebhookMessageWithReleasePort(messageTemplate, record.Uuid, commandLine, 0)
}

// webhookDeliveryErrorCategory returns a useful, non-sensitive error category.
// Logging raw HTTP client errors can include the configured endpoint URL and
// query string, so delivery logs record only the failure category.
func webhookDeliveryErrorCategory(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return "timeout"
	}
	var urlError *url.Error
	if errors.As(err, &urlError) {
		return "transport_error"
	}
	return "request_error"
}
