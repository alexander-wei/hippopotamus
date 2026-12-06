package quarantine

import (
	"hippopotamus"
	"testing"

	"log/slog"
	"os"

	"github.com/go-openapi/testify/v2/assert"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

var Db *gorm.DB
var Session SessionModel
var AnotherSession SessionModel

func TestMain(m *testing.M) {
	Logger := slog.New(
		slog.NewTextHandler(
			os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug},
		),
	)
	Db = func() *gorm.DB {
		if db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{}); err == nil {
			return db
		}
		Logger.Error("Could not open database")
		os.Exit(1)
		return nil
	}()

	if err := Db.AutoMigrate(
		&MatchModel{},
		&SessionModel{},
		&QuarantineModel{},
	); err != nil {
		Logger.Error("Could not migrate database")
		panic(err)
	}

	Db.Create(&MatchModel{
		Pattern: "^content$",
	})

	//Db.Create(&SessionModel{Uuid: "uuid", Command: Command{Command0: "", CommandArgs: []string{}}})
	Session = *NewSessionUoW(&util.Session{Db: Db}, util.Command{Command0: "content", CommandArgs: []string{}})
	AnotherSession = *NewSessionUoW(&util.Session{Db: Db}, util.Command{Command0: "content ", CommandArgs: []string{}})

	m.Run()
}

func TestQuarantineLookup(t *testing.T) {
	repo := QuarantineRepository{Db}
	assert.NotEmpty(t, repo.LookupSession(Session.Uuid))
}

func TestNotQuarantineLookup(t *testing.T) {
	repo := QuarantineRepository{Db}
	assert.Empty(t, repo.LookupSession(AnotherSession.Uuid))
}
