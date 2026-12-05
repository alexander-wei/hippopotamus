package main

import (
	"hippopotamus"
	"log/slog"
	"os"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func main() {
	logger := slog.New(
		slog.NewTextHandler(
			os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug},
		),
	)

	dbOptions := util.DatabaseOptions{DbPath: func() string {
		if val, found := os.LookupEnv("SQLITE_DB_PATH"); found {
			return val
		}
		return ":memory:"
	}()}

	db := func() *gorm.DB {
		if db, err := gorm.Open(sqlite.Open(dbOptions.DbPath), &gorm.Config{}); err == nil {
			return db
		}
		logger.Error("Could not open database with ", dbOptions.ToString())
		os.Exit(1)
		return nil
	}()

	session := util.Session{
		CliArgs:     os.Args,
		Command:     os.Args[1],
		CommandArgs: os.Args[2:],
		Logger:      logger,
		Db:          db,
		AddtlData:   dbOptions.ToString(),
	}
	//session.Run()
	util.RunSession(&session)
}
