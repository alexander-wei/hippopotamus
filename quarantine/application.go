// Polls the database to check if command has been authorized

package quarantine

import (
	"context"
	"errors"
	"fmt"
	util "hippopotamus"
	"log/slog"
	"net"
	"net/http"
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

func (this *Poller) Authorizes(command util.Command) {}

func (this *Poller) Main(server *http.Server, logger *slog.Logger, sessionModel *SessionModel) error {
	go func() {
		p := 8080
		var err error
		var ln net.Listener

		for err != nil || ln == nil {
			logger.Info(fmt.Sprintf("Attempting to listen on port %d", p))
			ln, err = net.Listen("tcp", fmt.Sprintf(":%d", p))
			p += 1
		}
		server.Addr = ln.Addr().String()
		if err := server.Serve(ln); err != nil {
			logger.Info(fmt.Sprintf("%#v", err))
		}
	}()
	defer func() {
		// shutdown server
		ctx, cancelfct := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelfct()
		logger.Info("Shutting down...")
		if err := server.Shutdown(ctx); err != nil {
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
	for ctx.Err() == nil && this.CheckForAuthorization(sessionModel, 12) {
		logger.Info("Waiting for quarantiner to finish")
		logger.Info(fmt.Sprintf("Session management %s/sessions/%s", util.FriendlyURL(server.Addr), sessionModel.Uuid))
		logger.Info(fmt.Sprintf("Session allow %s/sessions/%s/allow", util.FriendlyURL(server.Addr), sessionModel.Uuid))
		// if it is good then break
		select {
		case <-ctx.Done():
			return errors.New("interrupted")
		case <-ticker.C:
			// Continue
		}
	}
	return nil
}
