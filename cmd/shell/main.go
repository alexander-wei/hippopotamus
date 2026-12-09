package main

import (
	"fmt"
	util "hippopotamus"
	"hippopotamus/quarantine"
	"hippopotamus/users"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"syscall"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func main() {
	defer func() { os.Exit(1) }()

	logger := slog.New(
		slog.NewTextHandler(
			os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug},
		),
	)
	dbOptions := util.DatabaseOptions{DbPath: util.DatabasePathFromEnv()}

	db := func() *gorm.DB {
		if db, err := gorm.Open(sqlite.Open(dbOptions.DbPath), &gorm.Config{}); err == nil {
			return db
		}
		//logger.Error("Could not open database with ", dbOptions.ToString())
		panic("failed to connect database")
	}()

	if err := db.AutoMigrate(&quarantine.MatchModel{}, &quarantine.SessionModel{}, &quarantine.QuarantineModel{}, &quarantine.QuarantineWebhookConfigModel{}, &users.UserModel{}); err != nil {
		logger.Error("Could not migrate database")
		panic(err)
	}

	session := util.Session{Db: db, Logger: logger}
	command := util.Command{Command0: os.Args[1], CommandArgs: os.Args[2:]}

	sessionModel := quarantine.NewSessionUoW(&session, command)
	//
	// ...

	quarantineRepository := quarantine.QuarantineRepository{Db: session.Db}

	listenPorts, err := quarantine.ListenPortRangeFromEnv()
	if err != nil {
		logger.Error("Invalid quarantiner listen-port range", "error", err)
		return
	}
	poller := quarantine.NewPollerWithPortRange(quarantine.Controller{Session: session}, session, listenPorts)
	//
	//
	//
	if err := poller.Main(sessionModel); err != nil {
		logger.Error("Quarantiner stopped", "error", err)
		return
	}
	//
	logger.Info(fmt.Sprintf("%#v", session))

	// if it is not good then exit
	if len(quarantineRepository.LookupSession(sessionModel.Uuid)) > 0 {
		logger.Info("Session is still quarantined. Exiting now.")
		return
	}

	// replace this process
	if err := syscall.Exec(func() string {
		if path, err := exec.LookPath(command.Command0); err == nil {
			return path
		}
		logger.Error(fmt.Sprintf("Cannot find executable %s", command.Command0))
		panic("Cannot find executable " + command.Command0)
	}(), slices.Concat([]string{command.Command0}, command.CommandArgs), os.Environ()); err != nil {
		panic(err)
	}

}
