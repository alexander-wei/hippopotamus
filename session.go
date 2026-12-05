package util

import (
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"syscall"

	"gorm.io/gorm"
)

type Runnable interface {
	Run()
}

// Replace running process with Exec syscall
type Replaceable interface {
	Replace()
}

type Session struct {
	CliArgs     []string
	Command     string
	CommandArgs []string
	Logger      *slog.Logger
	Db          *gorm.DB
	AddtlData   string
}

func RunSession(session Runnable) {
	session.Run()
}

func ReplaceSession(session Replaceable) {
	session.Replace()
}

//func Match(joinedCommandArgs string, model *MatchModel) {
//
//}

// Acquire grant and replace proc
func (this *Session) Run() {
	//fmt.Println(this.ToString())
	this.Logger.Debug(this.ToString())
	//if output, err := exec.Command(this.Command, this.CommandArgs...).CombinedOutput(); err == nil {
	//	fmt.Println(string(output))
	//}
	for i := 0; this.Check(&i) && !this.HasGrant(); {
	}

	if !this.HasGrant() {
		this.Logger.Debug(this.ToString())
		this.Logger.Error("Session does not have grant")
		os.Exit(1)
	}

	this.Replace() // why ?
	// should this fct just acquire and return list of grants?
	// why are we mixing control logic in here?
}

func (this *Session) Replace() {
	if err := syscall.Exec(func() string {
		if path, err := exec.LookPath(this.Command); err == nil {
			return path
		}
		os.Exit(int(syscall.ENOENT))
		return ""
	}(), slices.Concat([]string{this.Command}, this.CommandArgs), os.Environ()); err != nil {
		panic(err)
	}
}

func (this *Session) ToString() string {
	return fmt.Sprintf("%#v", this)
}

func (this *Session) Check(checks *int) bool {
	this.Logger.Debug("Check for grant")
	*checks++
	return *checks < 9999
}

func (this *Session) HasGrant() bool {
	return true
}
