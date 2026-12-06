package main

import (
	"context"
	"fmt"
	"hippopotamus"
	"hippopotamus/internal"
	"hippopotamus/internal/controllers"
	"hippopotamus/quarantine"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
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
		//logger.Error("Could not open database with ", dbOptions.ToString())
		panic("failed to connect database")
	}()

	if err := db.AutoMigrate(
		&quarantine.MatchModel{},
		&quarantine.SessionModel{},
		&quarantine.QuarantineModel{},
	); err != nil {
		logger.Error("Could not migrate database")
		panic(err)
	}

	// fixme
	//
	// what is going on here with session and sessionmodel
	session := util.Session{
		CliArgs:     os.Args,
		Command0:    os.Args[1],
		CommandArgs: os.Args[2:],
		Logger:      logger,
		Db:          db,
		AddtlData:   dbOptions.ToString(),
	}
	sessionModel := quarantine.NewSessionUoW(db, session.Command)
	//
	// ...

	quarantineRepository := quarantine.QuarantineRepository{Db: db}
	poller := quarantine.Poller{Attempts: 0, Db: db}

	quarantiner := internal.NewQuarantiner(gin.Default(),
		&controllers.MatchController{Db: db})

	go func() {
		if err := quarantiner.Server.ListenAndServe(); err != nil {
			logger.Info(fmt.Sprintf("%#v", err))
		}
	}()
	defer func() {
		// shutdown server
		ctx, cancelfct := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelfct()
		logger.Info("Shutting down...")
		if err := quarantiner.Server.Shutdown(ctx); err != nil {
			logger.Info(fmt.Sprintf("%#v", err))
		}
	}()

	// poll loop
	//
	//
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	//
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	//
PollLoop:
	for ctx.Err() == nil && poller.CheckForAuthorization(sessionModel, 12) {
		logger.Info("Waiting for quarantiner to finish")
		// if it is good then break
		select {
		case <-ctx.Done():
			break PollLoop
		case <-ticker.C:
			// Continue
		}
	}
	//
	logger.Info(fmt.Sprintf("%#v", session))
	//
	logger.Info(fmt.Sprintf("%#v", session))

	// if it is not good then exit
	if len(quarantineRepository.LookupSession(sessionModel.Uuid)) > 0 {
		logger.Info("Session is still quarantined. Exiting now.")
		return
	}

	// replace this process
	if err := syscall.Exec(func() string {
		if path, err := exec.LookPath(session.Command0); err == nil {
			return path
		}
		logger.Error(fmt.Sprintf("Cannot find executable %s", session.Command0))
		panic("Cannot find executable " + session.Command0)
	}(), slices.Concat([]string{session.Command0}, session.CommandArgs), os.Environ()); err != nil {
		panic(err)
	}

}
