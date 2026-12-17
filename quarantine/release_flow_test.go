package quarantine

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	util "hippopotamus"
	"hippopotamus/common"
	"hippopotamus/users"

	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
)

type releaseFixture struct {
	db        *gorm.DB
	router    http.Handler
	sessionID uint
	session   string
	secret    string
}

type deniedReleaseResponses struct {
	page    *httptest.ResponseRecorder
	missing *httptest.ResponseRecorder
	invalid *httptest.ResponseRecorder
}

func TestReleasePageCommandViewerIsResponsiveAndAccessible(t *testing.T) {
	for _, feature := range []string{
		`name="viewport" content="width=device-width, initial-scale=1"`,
		`overflow-wrap: anywhere;`,
		`aria-haspopup="dialog"`,
		`<dialog id="command-dialog" aria-labelledby="command-dialog-title">`,
		`commandDialog.showModal();`,
		`commandDialog.addEventListener("close", () => enlargeCommand.focus());`,
		`details.value = command;`,
		`renderMatchRules(session.matched_rules);`,
		`pattern.textContent = typeof rule.pattern === "string" ? rule.pattern : "";`,
		`tagItem.textContent = tag.key + ": " + tag.value;`,
		`<section class="card card-body mb-3" aria-labelledby="match-rule-title">`,
	} {
		if !strings.Contains(releaseSessionPage, feature) {
			t.Errorf("release page is missing command-viewer feature %q", feature)
		}
	}
}

func TestReleaseSessionDetailsReturnsTOTPProtectedRuleSnapshots(t *testing.T) {
	fixture := arrangeReleaseFixture(t)
	rules := []MatchModel{
		{Pattern: `^/usr/bin/ssh`, Tags: common.Tags{Tags: []common.Tag{{Key: "category", Value: "remote"}}}},
		{Pattern: `prod$`, Tags: common.Tags{Tags: []common.Tag{{Key: "environment", Value: "production"}}}},
	}
	for index := range rules {
		if err := fixture.db.Create(&rules[index]).Error; err != nil {
			t.Fatal(err)
		}
	}

	command := util.Command{Command0: "/usr/bin/ssh", CommandArgs: []string{"deploy@prod"}}
	record, err := NewSessionUoW(&util.Session{Db: fixture.db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, command)
	if err != nil {
		t.Fatalf("create quarantined session: %v", err)
	}
	WaitForQuarantineWebhookDeliveries()

	var quarantine QuarantineModel
	if err := fixture.db.Where("session_id = ?", record.ID).First(&quarantine).Error; err != nil {
		t.Fatalf("load quarantine record: %v", err)
	}
	if len(quarantine.MatchRuleSnapshots) != 2 {
		t.Fatalf("saved match-rule snapshots = %#v, want 2 rules", quarantine.MatchRuleSnapshots)
	}

	// The release page remains public, but it contains no rule values.
	page := fixture.request("/sessions/"+record.Uuid+"/release", "")
	for _, privateValue := range []string{rules[0].Pattern, rules[1].Pattern, "production"} {
		if strings.Contains(page.Body.String(), privateValue) {
			t.Errorf("unauthenticated page contains match-rule value %q", privateValue)
		}
	}

	detailsPath := "/secure/sessions/" + record.Uuid + "/release/details"
	for _, code := range []string{"", "000000"} {
		response := fixture.requestWithMethod(http.MethodPost, detailsPath, code)
		if response.Code != http.StatusUnauthorized {
			t.Errorf("details status for code %q = %d, want %d", code, response.Code, http.StatusUnauthorized)
		}
		for _, privateValue := range []string{rules[0].Pattern, rules[1].Pattern, "production"} {
			if strings.Contains(response.Body.String(), privateValue) {
				t.Errorf("unauthenticated details response contains match-rule value %q", privateValue)
			}
		}
	}

	// Later rule edits or deletion must not rewrite why this session matched.
	wantPatterns := []string{`^/usr/bin/ssh`, `prod$`}
	wantTags := []common.Tag{{Key: "category", Value: "remote"}, {Key: "environment", Value: "production"}}
	updatedRule := MatchModel{Pattern: `changed`, Tags: common.Tags{Tags: []common.Tag{{Key: "category", Value: "changed"}}}}
	if err := fixture.db.Model(&rules[0]).Select("Pattern", "Tags").Updates(&updatedRule).Error; err != nil {
		t.Fatalf("update live match rule: %v", err)
	}
	if err := fixture.db.Delete(&rules[1]).Error; err != nil {
		t.Fatalf("delete live match rule: %v", err)
	}

	code, err := totp.GenerateCode(fixture.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	response := fixture.requestWithMethod(http.MethodPost, detailsPath, code)
	if response.Code != http.StatusOK {
		t.Fatalf("authenticated details status = %d, want %d; body=%s", response.Code, http.StatusOK, response.Body.String())
	}

	var payload struct {
		UUID         string          `json:"uuid"`
		Command      string          `json:"command"`
		MatchedRules json.RawMessage `json:"matched_rules"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode authenticated details: %v", err)
	}
	if payload.UUID != record.Uuid || payload.Command != "/usr/bin/ssh deploy@prod" {
		t.Errorf("session details = %#v, want original UUID and command", payload)
	}
	var matchedRules []map[string]json.RawMessage
	if err := json.Unmarshal(payload.MatchedRules, &matchedRules); err != nil {
		t.Fatalf("decode matched rules: %v", err)
	}
	if len(matchedRules) != 2 {
		t.Fatalf("response match rules = %d, want 2: %s", len(matchedRules), payload.MatchedRules)
	}
	for index, rule := range matchedRules {
		if len(rule) != 3 {
			t.Errorf("rule %d exposes %d fields, want only id, pattern, tags: %v", index, len(rule), rule)
		}
		for _, field := range []string{"id", "pattern", "tags"} {
			if _, ok := rule[field]; !ok {
				t.Errorf("rule %d is missing allowlisted field %q", index, field)
			}
		}
	}
	if strings.Contains(response.Body.String(), "created_at") || strings.Contains(response.Body.String(), "deleted_at") {
		t.Errorf("details response exposed ORM metadata: %s", response.Body.String())
	}
	for index, pattern := range wantPatterns {
		var gotPattern string
		if err := json.Unmarshal(matchedRules[index]["pattern"], &gotPattern); err != nil {
			t.Fatalf("decode rule %d pattern: %v", index, err)
		}
		if gotPattern != pattern {
			t.Errorf("rule %d pattern = %q, want original %q", index, gotPattern, pattern)
		}
		var gotTags []common.Tag
		if err := json.Unmarshal(matchedRules[index]["tags"], &gotTags); err != nil {
			t.Fatalf("decode rule %d tags: %v", index, err)
		}
		if len(gotTags) != 1 || gotTags[0] != wantTags[index] {
			t.Errorf("rule %d tags = %#v, want original %#v", index, gotTags, wantTags[index])
		}
	}
}

func TestSessionReleaseFlowRequiresTOTPAndReleasesQuarantine(t *testing.T) {
	// Arrange.
	fixture := arrangeReleaseFixture(t)
	// Act: request the page and attempt release without valid codes.
	denied := runDeniedReleaseAttempts(t, fixture)
	// Assert rejected attempts do not change the quarantine.
	assertDeniedRelease(t, fixture, denied)
	// Act: retry with a valid TOTP code.
	allowed := runValidRelease(t, fixture)
	// Assert the session is released.
	assertSessionReleased(t, fixture, allowed)
}

func arrangeReleaseFixture(t *testing.T) releaseFixture {
	t.Helper()
	db, err := openTestDB(filepath.Join(t.TempDir(), "release.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&users.UserModel{}, &MatchModel{}, &SessionModel{}, &QuarantineModel{}, &QuarantineWebhookConfigModel{}); err != nil {
		t.Fatal(err)
	}

	const sessionUUID = "550e8400-e29b-41d4-a716-446655440000"
	const totpSecret = "JBSWY3DPEHPK3PXP"
	user := users.UserModel{Name: "alice", Key: users.Key{Secret: totpSecret}, TOTPEnrolled: true}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	session := SessionModel{Uuid: sessionUUID}
	if err := db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&QuarantineModel{SessionID: session.ID}).Error; err != nil {
		t.Fatal(err)
	}

	router := NewApplicationRouter(util.Session{Db: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	return releaseFixture{db: db, router: router, sessionID: session.ID, session: sessionUUID, secret: totpSecret}
}

func runDeniedReleaseAttempts(t *testing.T, fixture releaseFixture) deniedReleaseResponses {
	t.Helper()
	// Act.
	page := fixture.request("/sessions/"+fixture.session+"/release", "")
	missing := fixture.request("/secure/sessions/"+fixture.session+"/allow", "")
	invalid := fixture.request("/secure/sessions/"+fixture.session+"/allow", "000000")
	return deniedReleaseResponses{page: page, missing: missing, invalid: invalid}
}

func runValidRelease(t *testing.T, fixture releaseFixture) *httptest.ResponseRecorder {
	t.Helper()
	// Act.
	code, err := totp.GenerateCode(fixture.secret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return fixture.request("/secure/sessions/"+fixture.session+"/allow", code)
}

func (fixture releaseFixture) request(path, code string) *httptest.ResponseRecorder {
	return fixture.requestWithMethod(http.MethodGet, path, code)
}

func (fixture releaseFixture) requestWithMethod(method, path, code string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, nil)
	if code != "" {
		request.Header.Set("X-TOTP-Passcode", code)
	}
	response := httptest.NewRecorder()
	fixture.router.ServeHTTP(response, request)
	return response
}

func assertDeniedRelease(t *testing.T, fixture releaseFixture, responses deniedReleaseResponses) {
	t.Helper()
	// Assert page availability and rejection of missing/invalid codes.
	if responses.page.Code != http.StatusOK ||
		responses.page.Header().Get("Cache-Control") != "no-store" ||
		responses.page.Header().Get("Content-Security-Policy") != releaseSessionPageContentSecurityPolicy() {
		t.Fatalf("release page status/headers = %d, %v", responses.page.Code, responses.page.Header())
	}
	if responses.missing.Code != http.StatusUnauthorized || responses.invalid.Code != http.StatusUnauthorized {
		t.Fatalf("rejected-code statuses = %d/%d, want unauthorized", responses.missing.Code, responses.invalid.Code)
	}
	if got := quarantinesForSession(t, fixture); got != 1 {
		t.Fatalf("rejected codes left %d quarantine rows, want 1", got)
	}
}

func assertSessionReleased(t *testing.T, fixture releaseFixture, response *httptest.ResponseRecorder) {
	t.Helper()
	// Assert success and the resulting state.
	if response.Code != http.StatusOK {
		t.Fatalf("valid-code status = %d, want %d; body=%s", response.Code, http.StatusOK, response.Body.String())
	}
	if got := quarantinesForSession(t, fixture); got != 0 {
		t.Fatalf("valid code left %d quarantine rows, want 0", got)
	}
}

func quarantinesForSession(t *testing.T, fixture releaseFixture) int {
	t.Helper()
	var quarantines []QuarantineModel
	if err := fixture.db.Where("session_id = ?", fixture.sessionID).Find(&quarantines).Error; err != nil {
		t.Fatal(err)
	}
	return len(quarantines)
}
