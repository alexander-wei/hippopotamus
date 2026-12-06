// Polls the database to check if command has been authorized

package quarantine

import (
	"context"
	"fmt"
	"hippopotamus/internal"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gorm.io/gorm"
)

type Poller struct {
	Attempts int
	Db       *gorm.DB
}

func (this *Poller) CheckForAuthorization(
	session *SessionModel,
	maxAttempts int,
) bool {
	var quarantines []QuarantineModel
	this.Db.Where("session_id = ? AND deleted_at IS null", session.ID).Find(&quarantines)

	return len(quarantines) > 0 && this.Attempts < maxAttempts
}

func (this *Poller) Authorizes(command Command) {}

func (this *Poller) Main(quarantiner internal.Quarantiner, logger slog.Logger, sessionModel *SessionModel) {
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
	for ctx.Err() == nil && this.CheckForAuthorization(sessionModel, 12) {
		logger.Info("Waiting for quarantiner to finish")
		// if it is good then break
		select {
		case <-ctx.Done():
			break PollLoop
		case <-ticker.C:
			// Continue
		}
	}
}
