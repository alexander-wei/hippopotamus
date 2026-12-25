package quarantine

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	util "hippopotamus"
	"hippopotamus/common"
	"hippopotamus/internal/viewjwt"
	"hippopotamus/users"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
	_ "modernc.org/sqlite"
)

func TestTagsPersistAcrossCMSModelsAndAppearInAPIJSON(t *testing.T) {
	// Arrange model fixtures.
	db, err := openTestDB(filepath.Join(t.TempDir(), "tags.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&MatchModel{}, &SessionModel{}, &QuarantineModel{}, &users.UserModel{}); err != nil {
		t.Fatal(err)
	}

	wantTags := common.Tags{Tags: []common.Tag{{Key: "team", Value: "platform"}, {Key: "state", Value: "review"}}}
	const totpSecret = "JBSWY3DPEHPK3PXP"
	user := users.UserModel{Name: "alice", Key: users.Key{Secret: totpSecret}, TOTPEnrolled: true, Tags: wantTags}
	match := MatchModel{Pattern: "^command$", Tags: wantTags}
	sessionUUID := "550e8400-e29b-41d4-a716-446655440000"
	session := SessionModel{Uuid: sessionUUID, Command: util.Command{Command0: "command"}, Tags: wantTags}
	if err := db.Create(&user).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&match).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&session).Error; err != nil {
		t.Fatal(err)
	}
	quarantine := QuarantineModel{SessionID: session.ID, Tags: wantTags}
	if err := db.Create(&quarantine).Error; err != nil {
		t.Fatal(err)
	}

	// Act: reload each persisted model.
	var loadedUser users.UserModel
	var loadedMatch MatchModel
	var loadedSession SessionModel
	var loadedQuarantine QuarantineModel
	for _, err := range []error{
		db.First(&loadedUser, user.ID).Error,
		db.First(&loadedMatch, match.ID).Error,
		db.First(&loadedSession, session.ID).Error,
		db.First(&loadedQuarantine, quarantine.ID).Error,
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	// Assert persisted tags.
	for name, tags := range map[string]common.Tags{
		"user": loadedUser.Tags, "match": loadedMatch.Tags,
		"session": loadedSession.Tags, "quarantine": loadedQuarantine.Tags,
	} {
		if !reflect.DeepEqual(tags, wantTags) {
			t.Errorf("%s tags = %#v, want %#v", name, tags, wantTags)
		}
	}

	// Act and assert each view-JWT-authenticated API response.
	const viewJWTSigningKey = "a-stable-signing-secret-with-at-least-32-bytes"
	router := NewApplicationRouter(util.Session{Db: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, []byte(viewJWTSigningKey))
	viewToken, _, err := viewjwt.Issue([]byte(viewJWTSigningKey), "alice", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/secure/matches", "/secure/sessions/" + sessionUUID, "/secure/quarantines"} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodGet, target, nil)
		request.AddCookie(&http.Cookie{Name: viewjwt.CookieName, Value: viewToken})
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, body = %s", target, response.Code, response.Body.String())
		}
		if !strings.Contains(response.Body.String(), `"tags":[{"key":"team","value":"platform"},{"key":"state","value":"review"}]`) {
			t.Errorf("GET %s JSON omitted serialized tags: %s", target, response.Body.String())
		}
	}

	// Assert user JSON serialization.
	encoded, err := json.Marshal(loadedUser)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"tags":[{"key":"team","value":"platform"},{"key":"state","value":"review"}]`) {
		t.Fatalf("user API JSON omitted serialized tags: %s", encoded)
	}
}

func TestMatchAPIValidatesAndStoresTags(t *testing.T) {
	// Arrange authenticated API fixture.
	db, err := openTestDB(filepath.Join(t.TempDir(), "match-tags.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&MatchModel{}, &SessionModel{}, &QuarantineModel{}, &users.UserModel{}); err != nil {
		t.Fatal(err)
	}
	const totpSecret = "JBSWY3DPEHPK3PXP"
	if err := db.Create(&users.UserModel{Name: "alice", Key: users.Key{Secret: totpSecret}, TOTPEnrolled: true}).Error; err != nil {
		t.Fatal(err)
	}
	const viewJWTSigningKey = "a-stable-signing-secret-with-at-least-32-bytes"
	router := NewApplicationRouter(util.Session{Db: db, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}, []byte(viewJWTSigningKey))
	code, err := totp.GenerateCode(totpSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// Act and assert invalid tag submissions.
	for _, body := range []string{
		`{"pattern":"^x$","tags":[{"key":"","value":"bad"}]}`,
		`{"pattern":"^x$","tags":[{"key":"x","value":"one"},{"key":"x","value":"two"}]}`,
	} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/secure/matches", strings.NewReader(body))
		request.Header.Set("X-TOTP-Passcode", code)
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Errorf("POST /matches with invalid tags status = %d, want %d; body=%s", response.Code, http.StatusBadRequest, response.Body.String())
		}
	}

	// Act: submit a valid tag.
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/secure/matches", strings.NewReader(`{"pattern":"^x$","tags":[{"key":"kind","value":"command"}]}`))
	request.Header.Set("X-TOTP-Passcode", code)
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("valid POST /matches status = %d, body = %s", response.Code, response.Body.String())
	}
	// Assert the persisted result.
	var saved MatchModel
	if err := db.First(&saved).Error; err != nil {
		t.Fatal(err)
	}
	if value, ok := saved.Tags.Get("kind"); !ok || value != "command" {
		t.Fatalf("persisted match tags = %#v, want kind=command", saved.Tags)
	}
}

func TestUserAPIAcceptsAndReturnsTags(t *testing.T) {
	// Arrange controller and request fixture.
	db, err := openTestDB(filepath.Join(t.TempDir(), "user-tags.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&users.UserModel{}); err != nil {
		t.Fatal(err)
	}
	controller := users.Controller{Session: util.Session{Db: db}}
	// Exercise the controller through the same JSON boundary used by the admin enrollment API.
	gin.SetMode(gin.TestMode)
	ginRouter := gin.New()
	ginRouter.POST("/users", controller.NewUser)

	// Act and assert invalid submissions.
	for _, body := range []string{
		`{"name":"bad-tags","tags":[{"key":" ","value":"x"}]}`,
		`{"name":"duplicate-tags","tags":[{"key":"x","value":"one"},{"key":"x","value":"two"}]}`,
	} {
		response := httptest.NewRecorder()
		ginRouter.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/users", strings.NewReader(body)))
		if response.Code != http.StatusBadRequest {
			t.Errorf("POST /users invalid tags status = %d, want %d; body=%s", response.Code, http.StatusBadRequest, response.Body.String())
		}
	}

	// Act: create a valid tagged user.
	response := httptest.NewRecorder()
	ginRouter.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/users", strings.NewReader(`{"name":"tagged-user","tags":[{"key":"team","value":"platform"}]}`)))
	if response.Code != http.StatusCreated {
		t.Fatalf("POST /users status = %d, body = %s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"tags":[{"key":"team","value":"platform"}]`) {
		t.Fatalf("POST /users response omitted tags: %s", response.Body.String())
	}
	var saved users.UserModel
	if err := db.Where("name = ?", "tagged-user").First(&saved).Error; err != nil {
		t.Fatal(err)
	}
	// Assert persistence.
	if value, ok := saved.Tags.Get("team"); !ok || value != "platform" {
		t.Fatalf("persisted user tags = %#v, want team=platform", saved.Tags)
	}
}

type legacySessionModel struct {
	gorm.Model
	Uuid string
	util.Command
}

func (legacySessionModel) TableName() string { return "session_models" }

func TestSessionTagsMigrationPreservesExistingRows(t *testing.T) {
	// Arrange a database with the legacy schema.
	db, err := openTestDB(filepath.Join(t.TempDir(), "legacy-sessions.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&legacySessionModel{}); err != nil {
		t.Fatal(err)
	}
	legacy := legacySessionModel{Uuid: "existing-session", Command: util.Command{Command0: "existing", CommandArgs: []string{"arg"}}}
	if err := db.Create(&legacy).Error; err != nil {
		t.Fatal(err)
	}

	// Act: migrate and reload the existing row.
	if err := db.AutoMigrate(&SessionModel{}); err != nil {
		t.Fatal(err)
	}
	var migrated SessionModel
	if err := db.First(&migrated, legacy.ID).Error; err != nil {
		t.Fatal(err)
	}
	// Assert existing fields survive and the new field defaults empty.
	if migrated.Uuid != legacy.Uuid || migrated.Command.Command0 != "existing" || len(migrated.Command.CommandArgs) != 1 || migrated.Command.CommandArgs[0] != "arg" {
		t.Fatalf("existing session after tag migration = %#v", migrated)
	}
	if len(migrated.Tags.Tags) != 0 {
		t.Fatalf("new tags column should be empty for existing rows, got %#v", migrated.Tags)
	}
}
