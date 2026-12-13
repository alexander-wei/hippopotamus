package quarantine

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"gorm.io/gorm"
)

const (
	maxWebhookEndpointLength  = 2048
	maxWebhookHeaderCount     = 100
	maxWebhookHeaderNameSize  = 256
	maxWebhookHeaderValueSize = 8192
	maxWebhookTemplateSize    = 8192
)

// QuarantineWebhookConfig is a configured destination for quarantine
// notifications. Header values are returned only from the authenticated admin
// API and are never included in validation errors.
type QuarantineWebhookConfig struct {
	ID              uint              `json:"id"`
	EndpointURL     string            `json:"endpoint_url"`
	Headers         map[string]string `json:"headers"`
	MessageTemplate string            `json:"message_template"`
}

// QuarantineWebhookConfigModel stores the webhook configuration in the same
// SQLite database used by the admin and shell commands.
type QuarantineWebhookConfigModel struct {
	ID              uint              `gorm:"primaryKey"`
	EndpointURL     string            `gorm:"not null"`
	Headers         map[string]string `gorm:"serializer:json;not null;type:text"`
	MessageTemplate string            `gorm:"not null;default:''"`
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
	if len(config.MessageTemplate) > maxWebhookTemplateSize {
		return fmt.Errorf("message_template must be at most %d bytes", maxWebhookTemplateSize)
	}
	if _, err := renderQuarantineWebhookMessage(config.MessageTemplate, &SessionModel{Uuid: "550e8400-e29b-41d4-a716-446655440000"}); err != nil {
		return errors.New("message_template must render with webhook values")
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

// LoadQuarantineWebhookConfigs reads all configured destinations. An empty
// slice means webhook delivery is disabled.
func LoadQuarantineWebhookConfigs(db *gorm.DB) ([]QuarantineWebhookConfig, error) {
	var models []QuarantineWebhookConfigModel
	if err := db.Order("id").Find(&models).Error; err != nil {
		return nil, err
	}
	configs := make([]QuarantineWebhookConfig, 0, len(models))
	for _, model := range models {
		configs = append(configs, configFromModel(model))
	}
	return configs, nil
}

// SaveQuarantineWebhookConfig updates an existing destination.
func SaveQuarantineWebhookConfig(db *gorm.DB, config QuarantineWebhookConfig) error {
	if err := config.Validate(); err != nil {
		return err
	}
	model := QuarantineWebhookConfigModel{
		ID:              config.ID,
		EndpointURL:     config.EndpointURL,
		Headers:         copyWebhookHeaders(config.Headers),
		MessageTemplate: config.MessageTemplate,
	}
	result := db.Model(&model).Where("id = ?", config.ID).Select("EndpointURL", "Headers", "MessageTemplate").Updates(&model)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

// CreateQuarantineWebhookConfig persists a new destination and returns its ID.
func CreateQuarantineWebhookConfig(db *gorm.DB, config QuarantineWebhookConfig) (QuarantineWebhookConfig, error) {
	if err := config.Validate(); err != nil {
		return QuarantineWebhookConfig{}, err
	}
	model := QuarantineWebhookConfigModel{
		EndpointURL:     config.EndpointURL,
		Headers:         copyWebhookHeaders(config.Headers),
		MessageTemplate: config.MessageTemplate,
	}
	if err := db.Create(&model).Error; err != nil {
		return QuarantineWebhookConfig{}, err
	}
	return configFromModel(model), nil
}

// DeleteQuarantineWebhookConfig removes one destination.
func DeleteQuarantineWebhookConfig(db *gorm.DB, id uint) error {
	result := db.Delete(&QuarantineWebhookConfigModel{}, id)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return nil
}

func configFromModel(model QuarantineWebhookConfigModel) QuarantineWebhookConfig {
	return QuarantineWebhookConfig{
		ID:              model.ID,
		EndpointURL:     model.EndpointURL,
		Headers:         copyWebhookHeaders(model.Headers),
		MessageTemplate: model.MessageTemplate,
	}
}

func copyWebhookHeaders(headers map[string]string) map[string]string {
	copy := make(map[string]string, len(headers))
	for name, value := range headers {
		copy[name] = value
	}
	return copy
}
