package util

import (
	"log/slog"
	"os"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

var SessionInstance FakeSession

type FakeSession struct {
	Session

	replaceCallCount int
}

func (fakeSession *FakeSession) Run() {
	fakeSession.Session.Run()
}

func (fakeSession *FakeSession) Replace() {
	fakeSession.replaceCallCount++
}

//func TestSession_Run(t *testing.T) {
//	session := FakeSession{
//		CliArgs:     []string{},
//		Command:     "test-command",
//		CommandArgs: []string{},
//		Logger: slog.New(
//			slog.NewTextHandler(
//				os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug},
//			),
//		),
//	}
//	RunSession(&session)
//	assert.Equal(t, 1, session.replaceCallCount)
//}

func TestMain(m *testing.M) {
	logger := slog.New(
		slog.NewTextHandler(
			os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug},
		),
	)

	SessionInstance = FakeSession{
		CliArgs:     []string{},
		Command:     "test-command",
		CommandArgs: []string{},
		Logger: slog.New(
			slog.NewTextHandler(
				os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug},
			),
		),
		Db: func() *gorm.DB {
			if db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{}); err == nil {
				return db
			}
			logger.Error("Could not open database")
			os.Exit(1)
			return nil
		}(),
	}

	if err := SessionInstance.Db.AutoMigrate(
		&MatchModel{},
		&QuarantineModel{}); err != nil {
		logger.Error("Could not migrate database")
		panic(err)
	}

	m.Run()
}
