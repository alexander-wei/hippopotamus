package quarantine

import (
	"log/slog"
	"os"
	"testing"

	"hippopotamus"

	"github.com/go-openapi/testify/v2/assert"

	gormsqlite "gorm.io/driver/sqlite"
	"gorm.io/gorm"
	_ "modernc.org/sqlite"
)

var Db *gorm.DB
var Session SessionModel
var AnotherSession SessionModel

func openTestDB(dsn string) (*gorm.DB, error) {
	db, err := gorm.Open(gormsqlite.New(gormsqlite.Config{
		DriverName: "sqlite",
		DSN:        dsn,
	}), &gorm.Config{})
	if err != nil {
		return nil, err
	}
	if dsn == ":memory:" {
		sqlDB, err := db.DB()
		if err != nil {
			return nil, err
		}
		// SQLite's in-memory database is connection-local; use one pooled
		// connection so migrations and seeded fixtures stay visible to tests.
		sqlDB.SetMaxOpenConns(1)
		sqlDB.SetMaxIdleConns(1)
	}
	return db, nil
}

func TestMain(m *testing.M) {
	// Arrange.
	Logger := slog.New(
		slog.NewTextHandler(
			os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug},
		),
	)
	var err error
	Db, err = openTestDB(":memory:")
	if err != nil {
		Logger.Error("Could not open database", "error", err)
		os.Exit(1)
	}

	if err := Db.AutoMigrate(
		&MatchModel{},
		&SessionModel{},
		&QuarantineModel{},
	); err != nil {
		Logger.Error("Could not migrate database")
		panic(err)
	}

	// Seed shared fixtures for the package tests.
	Db.Create(&MatchModel{
		Pattern: "^content$",
	})

	//Db.Create(&SessionModel{Uuid: "uuid", Command: Command{Command0: "", CommandArgs: []string{}}})
	session, err := NewSessionUoW(&util.Session{Db: Db}, util.Command{Command0: "content", CommandArgs: []string{}})
	if err != nil {
		panic(err)
	}
	Session = *session
	anotherSession, err := NewSessionUoW(&util.Session{Db: Db}, util.Command{Command0: "content ", CommandArgs: []string{}})
	if err != nil {
		panic(err)
	}
	AnotherSession = *anotherSession

	// Act.
	os.Exit(m.Run())
}

func TestQuarantineLookup(t *testing.T) {
	// Arrange.
	repo := QuarantineRepository{Db}
	// Act and assert.
	quarantines, err := repo.LookupSession(Session.Uuid)
	assert.NoError(t, err)
	assert.NotEmpty(t, quarantines)
}

func TestNotQuarantineLookup(t *testing.T) {
	// Arrange.
	repo := QuarantineRepository{Db}
	// Act and assert.
	quarantines, err := repo.LookupSession(AnotherSession.Uuid)
	assert.NoError(t, err)
	assert.Empty(t, quarantines)
}
