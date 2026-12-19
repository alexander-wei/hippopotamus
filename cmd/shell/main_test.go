package main

import (
	"bytes"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	util "hippopotamus"
	"hippopotamus/execenv"
	"hippopotamus/quarantine"

	gormsqlite "gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
	_ "modernc.org/sqlite"
)

const normalExecHelperEnv = "HIPPO_TEST_NORMAL_EXEC_HELPER"

func TestCommandStringLoadsUserPathFromBashrc(t *testing.T) {
	home := t.TempDir()
	binDir := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(binDir, 0755); err != nil {
		t.Fatal(err)
	}
	gh := filepath.Join(binDir, "gh")
	if err := os.WriteFile(gh, []byte("#!/bin/sh\nprintf '%s\\n' 'gh-from-user-path'\n"), 0755); err != nil {
		t.Fatal(err)
	}
	bashrc := "PATH=\"$HOME/.local/bin:$PATH\"\nexport PATH\n"
	if err := os.WriteFile(filepath.Join(home, ".bashrc"), []byte(bashrc), 0644); err != nil {
		t.Fatal(err)
	}

	command := commandString("bash -c gh")
	cmd := exec.Command("/bin/bash", command.CommandArgs...)
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("run SSH command string: %v\noutput: %s", err, output)
	}
	if !strings.Contains(string(output), "gh-from-user-path") {
		t.Fatalf("command did not find executable from .bashrc PATH; output: %s", output)
	}
}

func TestNormalSessionKeepsOnlyCommandOutput(t *testing.T) {
	if os.Getenv(normalExecHelperEnv) == "1" {
		runNormalExecHelper(t)
		return
	}

	dbPath := filepath.Join(t.TempDir(), "hippopotamus.db")
	cmd := exec.Command(os.Args[0], "-test.run=^TestNormalSessionKeepsOnlyCommandOutput$")
	cmd.Env = replaceEnv(os.Environ(),
		normalExecHelperEnv+"=1",
		"SQLITE_DB_PATH="+dbPath,
		"HIPPO_QUARANTINE_PORT_START=not-a-port",
		"HIPPO_QUARANTINE_PORT_END=not-a-port",
	)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("helper process failed: %v\nstdout: %q\nstderr: %q", err, stdout.String(), stderr.String())
	}
	if got, want := stdout.String(), "child stdout"; got != want {
		t.Errorf("stdout = %q, want only command output %q", got, want)
	}
	if got, want := stderr.String(), "child stderr"; got != want {
		t.Errorf("stderr = %q, want only command output %q", got, want)
	}
}

func runNormalExecHelper(t *testing.T) {
	db, err := gorm.Open(gormsqlite.New(gormsqlite.Config{
		DriverName: "sqlite",
		DSN:        os.Getenv("SQLITE_DB_PATH"),
	}), &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	if err := db.AutoMigrate(
		&quarantine.MatchModel{},
		&quarantine.SessionModel{},
		&quarantine.QuarantineModel{},
		&execenv.EnvironmentVariable{},
	); err != nil {
		t.Fatalf("migrate test database: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	// This existing process-replacement test runs outside the container and
	// verifies stream preservation, not the sudo/seccomp runtime integration.
	sandboxLauncher = func(path string, command util.Command, environment []string) error {
		argv := append([]string{command.Command0}, command.CommandArgs...)
		return syscall.Exec(path, argv, environment)
	}
	command := util.Command{
		Command0:    "/bin/sh",
		CommandArgs: []string{"-c", "printf 'child stdout'; printf 'child stderr' >&2"},
	}
	replaceThisProcess(db, logger, command, quarantine.QuarantineRepository{Db: db})
	t.Fatal("replaceThisProcess returned without replacing the helper process")
}

func replaceEnv(env []string, replacements ...string) []string {
	result := make([]string, 0, len(env)+len(replacements))
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		replaced := false
		for _, replacement := range replacements {
			replacementName, _, _ := strings.Cut(replacement, "=")
			if name == replacementName {
				replaced = true
				break
			}
		}
		if !replaced {
			result = append(result, entry)
		}
	}
	return append(result, replacements...)
}
