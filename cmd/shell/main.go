package main

import (
	"bufio"
	"errors"
	"fmt"
	util "hippopotamus"
	"hippopotamus/execenv"
	"hippopotamus/internal/tlsconfig"
	"hippopotamus/internal/viewjwt"
	"hippopotamus/quarantine"
	"hippopotamus/users"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

const sudoExecPath = "/usr/bin/sudo"
const setprivExecPath = "/usr/bin/setpriv"

func main() {
	defer func() { os.Exit(1) }()
	logger := slog.New(
		slog.NewTextHandler(
			os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug},
		),
	)
	dbOptions := util.DatabaseOptions{DbPath: util.DatabasePathFromEnv()}
	tlsConfig, err := tlsconfig.Load()
	if err != nil {
		logger.Error("Could not configure HTTPS", "error", err)
		return
	}
	tlsconfig.ExposeDefaultPaths(tlsConfig)
	viewjwt.ExposeDefaultSigningKeyFile()

	db := func() *gorm.DB {
		if db, err := gorm.Open(sqlite.Open(dbOptions.DbPath), &gorm.Config{}); err == nil {
			return db
		}
		//logger.Error("Could not open database with ", dbOptions.ToString())
		panic("failed to connect database")
	}()
	logger.Debug("Hippopotamus version", "version", util.Version)

	if err := db.AutoMigrate(&quarantine.MatchModel{}, &quarantine.SessionModel{}, &quarantine.QuarantineModel{}, &quarantine.QuarantineWebhookConfigModel{}, &users.UserModel{}, &quarantine.ViewTOTPReplayModel{}, &quarantine.ViewFlowGrantModel{}, &execenv.EnvironmentVariable{}, &execenv.ExecutionConfig{}); err != nil {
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
		command = commandString(os.Args[2])
	} else {
		command = util.Command{Command0: os.Args[1], CommandArgs: os.Args[2:]}
	}

	if err := replaceThisProcess(db, logger, command, quarantineRepository); err != nil {
		logger.Error("Could not start command", "error", err)
	}

}

// commandString runs SSH's remote-command form in an interactive Bash so
// that the SSH user's configured .bashrc environment is applied.
func withoutEnvironmentVariables(environment []string, names ...string) []string {
	filtered := make([]string, 0, len(environment))
	for _, entry := range environment {
		name, _, _ := strings.Cut(entry, "=")
		remove := false
		for _, blocked := range names {
			if name == blocked {
				remove = true
				break
			}
		}
		if !remove {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

// commandString runs SSH's remote-command form in an interactive Bash so the user's configured .bashrc environment is applied.
func commandString(command string) util.Command {
	return util.Command{Command0: "bash", CommandArgs: []string{"-i", "-c", command}}
}

func rejectIfStillQuarantined(session util.Session, sessionUUID string) error {
	_, err := (&quarantine.Controller{Session: session}).RejectQuarantinedSession(sessionUUID, "Session exited while still quarantined.")
	if errors.Is(err, quarantine.ErrSessionNotQuarantined) {
		return nil
	}
	return err
}

func replaceThisProcess(db *gorm.DB, logger *slog.Logger, command util.Command, quarantineRepository quarantine.QuarantineRepository) error {
	defer quarantine.WaitForQuarantineWebhookDeliveries()

	session := util.Session{Db: db, Logger: logger}

	sessionModel, err := quarantine.NewSessionUoW(&session, command)
	if err != nil {
		return fmt.Errorf("create command session: %w", err)
	}

	// Normal sessions do not need a listener. Skipping the quarantiner keeps
	// Hippopotamus' own status output out of the command's stdout/stderr while
	// leaving the command's streams untouched when it is exec'd below.
	quarantines, err := quarantineRepository.LookupSession(sessionModel.Uuid)
	if err != nil {
		return fmt.Errorf("check command quarantine: %w", err)
	}
	if len(quarantines) > 0 {
		viewJWTSigningKey, err := viewjwt.LoadSigningKey()
		if err != nil {
			return fmt.Errorf("configure quarantine view JWT signing key: %w", err)
		}
		listenPorts, err := quarantine.ListenPortRangeFromEnv()
		if err != nil {
			if rejectErr := rejectIfStillQuarantined(session, sessionModel.Uuid); rejectErr != nil {
				return fmt.Errorf("invalid quarantiner listen-port range: %v; could not reject session: %w", err, rejectErr)
			}
			return fmt.Errorf("invalid quarantiner listen-port range: %w", err)
		}
		poller := quarantine.NewPollerWithPortRange(quarantine.Controller{Session: session}, session, listenPorts, viewJWTSigningKey)
		pollerErr := poller.Main(sessionModel)

		quarantines, err = quarantineRepository.LookupSession(sessionModel.Uuid)
		if err != nil {
			return fmt.Errorf("check command quarantine after waiting: %w", err)
		}
		if len(quarantines) > 0 {
			logger.Info("Session is still quarantined. Exiting now.")
			if rejectErr := rejectIfStillQuarantined(session, sessionModel.Uuid); rejectErr != nil {
				return fmt.Errorf("reject session that exited while quarantined: %w", rejectErr)
			}
		}
		if pollerErr != nil {
			return fmt.Errorf("quarantiner stopped: %w", pollerErr)
		}
		if err := db.Where("uuid = ?", sessionModel.Uuid).First(sessionModel).Error; err != nil {
			return fmt.Errorf("reload session after quarantine: %w", err)
		}
		if sessionModel.RejectionReason != "" {
			logger.Warn("Session rejected", "reason", sessionModel.RejectionReason)
			return nil
		}
	}

	// replace this process
	quarantine.WaitForQuarantineWebhookDeliveries()
	path, err := exec.LookPath(command.Command0)
	if err != nil {
		return fmt.Errorf("find executable %q: %w", command.Command0, err)
	}
	configuredEnvironment, err := execenv.List(db)
	if err != nil {
		return fmt.Errorf("load configured environment variables: %w", err)
	}
	environment := execenv.Merge(os.Environ(), configuredEnvironment)
	environment = withoutEnvironmentVariables(environment, viewjwt.SigningKeyEnv, viewjwt.SigningKeyFileEnv)
	executionConfig, err := execenv.LoadExecutionConfig(db)
	if err != nil {
		return fmt.Errorf("load execution settings: %w", err)
	}
	execPath := path
	args := append([]string{command.Command0}, command.CommandArgs...)
	if executionConfig.ExecutionUID != nil {
		targetUID := "#" + strconv.FormatUint(uint64(*executionConfig.ExecutionUID), 10)
		execPath = sudoExecPath
		args = []string{sudoExecPath, "-n", "-E", "-u", targetUID, "--", setprivExecPath, "--no-new-privs", "--", path}
		args = append(args, command.CommandArgs...)
	}
	if err := syscall.Exec(execPath, args, environment); err != nil {
		if executionConfig.ExecutionUID == nil {
			return fmt.Errorf("execute command as the current SSH account: %w", err)
		}
		return fmt.Errorf("execute command as UID %d: %w", *executionConfig.ExecutionUID, err)
	}
	return nil
}
