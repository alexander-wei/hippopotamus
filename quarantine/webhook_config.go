package quarantine

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"gorm.io/gorm"
)

const (
	quarantineWebhookConfigID = 1
	maxWebhookEndpointLength  = 2048
	maxWebhookHeaderCount     = 100
	maxWebhookHeaderNameSize  = 256
	maxWebhookHeaderValueSize = 8192
)

// QuarantineWebhookConfig is the single configured destination for quarantine
// notifications. Header values are returned only from the authenticated admin
// API and are never included in validation errors.
type QuarantineWebhookConfig struct {
	EndpointURL string            `json:"endpoint_url"`
	Headers     map[string]string `json:"headers"`
}

// QuarantineWebhookConfigModel stores the webhook configuration in the same
// SQLite database used by the admin and shell commands.
type QuarantineWebhookConfigModel struct {
	ID          uint              `gorm:"primaryKey"`
	EndpointURL string            `gorm:"not null"`
	Headers     map[string]string `gorm:"serializer:json;not null;type:text"`
}

// Validate rejects destinations and headers that cannot safely form an HTTP request.
func (config QuarantineWebhookConfig) Validate() error {
	if strings.TrimSpace(config.EndpointURL) == "" {
		return errors.New("endpoint_url is required")
	}
	if config.EndpointURL != strings.TrimSpace(config.EndpointURL) {
		return errors.New("endpoint_url must not contain leading or trailing whitespace")
	}
	if len(config.EndpointURL) > maxWebhookEndpointLength {
		return fmt.Errorf("endpoint_url must be at most %d characters", maxWebhookEndpointLength)
	}
	endpoint, err := url.Parse(config.EndpointURL)
	if err != nil || !endpoint.IsAbs() || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Opaque != "" {
		return errors.New("endpoint_url must be an absolute HTTP or HTTPS URL with a hostname and no credentials")
	}
	if !strings.EqualFold(endpoint.Scheme, "http") && !strings.EqualFold(endpoint.Scheme, "https") {
		return errors.New("endpoint_url scheme must be http or https")
	}
	if endpoint.Fragment != "" {
		return errors.New("endpoint_url must not include a fragment")
	}
	if len(config.Headers) > maxWebhookHeaderCount {
		return fmt.Errorf("headers must contain no more than %d entries", maxWebhookHeaderCount)
	}

	seen := make(map[string]struct{}, len(config.Headers))
	for name, value := range config.Headers {
		if len(name) == 0 || len(name) > maxWebhookHeaderNameSize || !validWebhookHeaderName(name) {
			return errors.New("each header name must be a valid HTTP token of at most 256 characters")
		}
		canonicalName := strings.ToLower(name)
		if _, exists := seen[canonicalName]; exists {
			return errors.New("header names must be unique regardless of letter case")
		}
		seen[canonicalName] = struct{}{}
		if len(value) > maxWebhookHeaderValueSize {
			return fmt.Errorf("header values must be at most %d bytes", maxWebhookHeaderValueSize)
		}
		for _, character := range []byte(value) {
			if (character < 0x20 && character != '\t') || character == 0x7f {
				return errors.New("header values must not contain HTTP control characters")
			}
		}
	}
	return nil
}

func validWebhookHeaderName(name string) bool {
	for _, character := range []byte(name) {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') {
			continue
		}
		switch character {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		default:
			return false
		}
	}
	return true
}

// LoadQuarantineWebhookConfig reads the singleton destination for the delivery
// path. The bool is false when no endpoint has been configured.
func LoadQuarantineWebhookConfig(db *gorm.DB) (QuarantineWebhookConfig, bool, error) {
	var model QuarantineWebhookConfigModel
	if err := db.First(&model, quarantineWebhookConfigID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return QuarantineWebhookConfig{Headers: map[string]string{}}, false, nil
		}
		return QuarantineWebhookConfig{}, false, err
	}
	return configFromModel(model), true, nil
}

// SaveQuarantineWebhookConfig persists or replaces the singleton destination.
func SaveQuarantineWebhookConfig(db *gorm.DB, config QuarantineWebhookConfig) error {
	if err := config.Validate(); err != nil {
		return err
	}
	return db.Save(&QuarantineWebhookConfigModel{
		ID:          quarantineWebhookConfigID,
		EndpointURL: config.EndpointURL,
		Headers:     copyWebhookHeaders(config.Headers),
	}).Error
}

// CreateQuarantineWebhookConfig creates the singleton destination if it does not exist.
func CreateQuarantineWebhookConfig(db *gorm.DB, config QuarantineWebhookConfig) error {
	if err := config.Validate(); err != nil {
		return err
	}
	return db.Create(&QuarantineWebhookConfigModel{
		ID:          quarantineWebhookConfigID,
		EndpointURL: config.EndpointURL,
		Headers:     copyWebhookHeaders(config.Headers),
	}).Error
}

func configFromModel(model QuarantineWebhookConfigModel) QuarantineWebhookConfig {
	return QuarantineWebhookConfig{EndpointURL: model.EndpointURL, Headers: copyWebhookHeaders(model.Headers)}
}

func copyWebhookHeaders(headers map[string]string) map[string]string {
	copy := make(map[string]string, len(headers))
	for name, value := range headers {
		copy[name] = value
	}
	return copy
}
