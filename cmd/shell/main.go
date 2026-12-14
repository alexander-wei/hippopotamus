package main

import (
	"bufio"
	"fmt"
	util "hippopotamus"
	"hippopotamus/quarantine"
	"hippopotamus/users"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strings"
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
	logger.Debug("Hippopotamus version", "version", util.Version)

	if err := db.AutoMigrate(&quarantine.MatchModel{}, &quarantine.SessionModel{}, &quarantine.QuarantineModel{}, &quarantine.QuarantineWebhookConfigModel{}, &users.UserModel{}); err != nil {
		logger.Error("Could not migrate database")
		panic(err)
	}

	quarantineRepository := quarantine.QuarantineRepository{Db: db}

	var command util.Command
	if len(os.Args) == 1 {
		// REPL (1 cycle)
		fmt.Print("$ ")
		scanner := bufio.NewScanner(os.Stdin)
		scanner.Scan()
		v := strings.Fields(scanner.Text())
		command = util.Command{Command0: v[0], CommandArgs: v[1:]}
	} else if len(os.Args) == 3 && os.Args[1] == "-c" {
		command = util.Command{Command0: "bash", CommandArgs: []string{"-c", os.Args[2]}}
	} else {
		command = util.Command{Command0: os.Args[1], CommandArgs: os.Args[2:]}
	}

	replaceThisProcess(db, logger, command, quarantineRepository)

}

func replaceThisProcess(db *gorm.DB, logger *slog.Logger, command util.Command, quarantineRepository quarantine.QuarantineRepository) {
	defer quarantine.WaitForQuarantineWebhookDeliveries()

	session := util.Session{Db: db, Logger: logger}

	sessionModel := quarantine.NewSessionUoW(&session, command)
	//
	// ...

	// Normal sessions do not need a listener. Skipping the quarantiner keeps
	// Hippopotamus' own status output out of the command's stdout/stderr while
	// leaving the command's streams untouched when it is exec'd below.
	if len(quarantineRepository.LookupSession(sessionModel.Uuid)) > 0 {
		listenPorts, err := quarantine.ListenPortRangeFromEnv()
		if err != nil {
			logger.Error("Invalid quarantiner listen-port range", "error", err)
			return
		}
		poller := quarantine.NewPollerWithPortRange(quarantine.Controller{Session: session}, session, listenPorts)
		if err := poller.Main(sessionModel); err != nil {
			logger.Error("Quarantiner stopped", "error", err)
			return
		}

		if len(quarantineRepository.LookupSession(sessionModel.Uuid)) > 0 {
			logger.Info("Session is still quarantined. Exiting now.")
			return
		}
		if err := db.Where("uuid = ?", sessionModel.Uuid).First(sessionModel).Error; err != nil {
			logger.Error("Could not reload session after quarantine", "error", err)
			return
		}
		if sessionModel.RejectionReason != "" {
			logger.Warn("Session rejected", "reason", sessionModel.RejectionReason)
			return
		}
	}

	// replace this process
	quarantine.WaitForQuarantineWebhookDeliveries()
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
