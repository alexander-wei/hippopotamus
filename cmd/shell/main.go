package main

import (
	"bufio"
	"errors"
	"fmt"
	util "hippopotamus"
	"hippopotamus/execenv"
	"hippopotamus/internal/tlsconfig"
	"hippopotamus/quarantine"
	"hippopotamus/users"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

const sandboxAccount = "hippo-command"
const sandboxExecPath = "/opt/go_build_hippopotamus_cmd_sandbox"
const sudoExecPath = "/usr/bin/sudo"

var sandboxLauncher = launchAsSandbox

func main() {
	defer func() { os.Exit(1) }()
	// SQLite sidecars must remain writable by the SSH account through the
	// database group, while the dedicated command account has no such group.
	syscall.Umask(0007)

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

	db := func() *gorm.DB {
		if db, err := gorm.Open(sqlite.Open(dbOptions.DbPath), &gorm.Config{}); err == nil {
			return db
		}
		//logger.Error("Could not open database with ", dbOptions.ToString())
		panic("failed to connect database")
	}()
	logger.Debug("Hippopotamus version", "version", util.Version)

	if err := db.AutoMigrate(&quarantine.MatchModel{}, &quarantine.SessionModel{}, &quarantine.QuarantineModel{}, &quarantine.QuarantineWebhookConfigModel{}, &users.UserModel{}, &execenv.EnvironmentVariable{}); err != nil {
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
		listenPorts, err := quarantine.ListenPortRangeFromEnv()
		if err != nil {
			if rejectErr := rejectIfStillQuarantined(session, sessionModel.Uuid); rejectErr != nil {
				return fmt.Errorf("invalid quarantiner listen-port range: %v; could not reject session: %w", err, rejectErr)
			}
			return fmt.Errorf("invalid quarantiner listen-port range: %w", err)
		}
		poller := quarantine.NewPollerWithPortRange(quarantine.Controller{Session: session}, session, listenPorts)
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
	if err := sandboxLauncher(path, command, environment); err != nil {
		return fmt.Errorf("execute command as %s: %w", sandboxAccount, err)
	}
	return nil
}

// launchAsSandbox replaces the Hippo shell process with sudo, which is
// constrained by sudoers to run only the sandbox helper as the dedicated
// non-login account. The merged environment crosses the privilege boundary in
// an inherited anonymous file descriptor, not command-line text or shell input.
func launchAsSandbox(path string, command util.Command, environment []string) error {
	envFD, err := unix.MemfdCreate("hippopotamus-command-environment", 0)
	if err != nil {
		return fmt.Errorf("create environment memfd: %w", err)
	}
	envFile := os.NewFile(uintptr(envFD), "hippopotamus-command-environment")
	if envFile == nil {
		_ = unix.Close(envFD)
		return fmt.Errorf("wrap environment memfd")
	}
	defer envFile.Close()
	for _, entry := range environment {
		if strings.IndexByte(entry, 0) >= 0 {
			return fmt.Errorf("environment entry contains NUL")
		}
		if _, err := io.WriteString(envFile, entry+"\x00"); err != nil {
			return fmt.Errorf("write environment memfd: %w", err)
		}
	}
	if _, err := envFile.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("rewind environment memfd: %w", err)
	}
	if envFD != 3 {
		if err := unix.Dup3(envFD, 3, 0); err != nil {
			return fmt.Errorf("pass environment memfd: %w", err)
		}
	}

	helperArgs := []string{"--", path, command.Command0}
	helperArgs = append(helperArgs, command.CommandArgs...)
	sudoArgs := []string{"-n", "-C", "4", "-u", sandboxAccount, "--", sandboxExecPath}
	sudoArgs = append(sudoArgs, helperArgs...)
	sudoEnvironment := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	return syscall.Exec(sudoExecPath, append([]string{sudoExecPath}, sudoArgs...), sudoEnvironment)
}
