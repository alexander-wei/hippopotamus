package util

//
//import (
//	"hippopotamus/internal"
//	"hippopotamus/quarantine"
//	"log/slog"
//	"os"
//	"testing"
//
//	"gorm.io/driver/sqlite"
//	"gorm.io/gorm"
//)
//
//func TestMain(m *testing.M) {
//	logger := slog.New(
//		slog.NewTextHandler(
//			os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug},
//		),
//	)
//
//	SessionInstance := Session{
//		CliArgs:     []string{"command"},
//		Command0:    "command",
//		CommandArgs: []string{},
//		Logger: slog.New(
//			slog.NewTextHandler(
//				os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug},
//			),
//		),
//		Db: func() *gorm.DB {
//			if db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{}); err == nil {
//				return db
//			}
//			logger.Error("Could not open database")
//			os.Exit(1)
//			return nil
//		}(),
//	}
//
//	if err := SessionInstance.Db.AutoMigrate(
//		&quarantine.MatchModel{},
//		&quarantine.SessionModel{},
//		&quarantine.QuarantineModel{},
//	); err != nil {
//		logger.Error("Could not migrate database")
//		panic(err)
//	}
//
//	SessionInstance.Db.Create(&quarantine.SessionModel{Uuid: "uuid", Command: SessionInstance.Command})
//	internal.Db = SessionInstance.Db
//
//	m.Run()
//}
//
//func TestSessionUoWCreatesQuarantine(t *testing.T) {}
