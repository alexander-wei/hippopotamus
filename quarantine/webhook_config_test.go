package quarantine

import (
	"path/filepath"
	"testing"
)

func validWebhookConfigForTest() QuarantineWebhookConfig {
	return QuarantineWebhookConfig{
		EndpointURL:     "https://example.com/webhook",
		Headers:         map[string]string{},
		MessageTemplate: "Session {{.Session}}",
	}
}

func TestWebhookConfigRejectsTemplateExecutionErrors(t *testing.T) {
	config := validWebhookConfigForTest()
	config.MessageTemplate = "{{range .Session}}x{{end}}"

	if err := config.Validate(); err == nil {
		t.Fatal("Validate() accepted a template that cannot execute with string values")
	}
}

func TestRenderQuarantineWebhookMessageUsesSessionValues(t *testing.T) {
	const sessionID = "550e8400-e29b-41d4-a716-446655440000"
	got, err := renderQuarantineWebhookMessage("{{.Session}} {{.ReleaseURL}}", &SessionModel{Uuid: sessionID})
	if err != nil {
		t.Fatalf("renderQuarantineWebhookMessage() error = %v", err)
	}
	want := sessionID + " /sessions/" + sessionID + "/release"
	if got != want {
		t.Fatalf("rendered message = %q, want %q", got, want)
	}
}

func TestWebhookConfigPersistsAndClearsMessageTemplate(t *testing.T) {
	db, err := openTestDB(filepath.Join(t.TempDir(), "webhook-config.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&QuarantineWebhookConfigModel{}); err != nil {
		t.Fatal(err)
	}

	config := validWebhookConfigForTest()
	created, err := CreateQuarantineWebhookConfig(db, config)
	if err != nil {
		t.Fatalf("CreateQuarantineWebhookConfig() error = %v", err)
	}
	if created.MessageTemplate != config.MessageTemplate {
		t.Fatalf("created template = %q, want %q", created.MessageTemplate, config.MessageTemplate)
	}

	created.MessageTemplate = ""
	if err := SaveQuarantineWebhookConfig(db, created); err != nil {
		t.Fatalf("SaveQuarantineWebhookConfig() error = %v", err)
	}
	loaded, err := LoadQuarantineWebhookConfigs(db)
	if err != nil {
		t.Fatalf("LoadQuarantineWebhookConfigs() error = %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("loaded %d configurations, want 1", len(loaded))
	}
	if loaded[0].MessageTemplate != "" {
		t.Fatalf("loaded template = %q, want empty after clearing", loaded[0].MessageTemplate)
	}
}
