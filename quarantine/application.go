// Polls the database to check if command has been authorized

package quarantine

import (
	"context"
	"errors"
	"fmt"
	util "hippopotamus"
	"hippopotamus/security"
	"hippopotamus/users"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
)

type Poller struct {
	Attempts int
	App      *gin.Engine
	Server   *http.Server
	ports    ListenPortRange

	util.Session
}

func NewPoller(controller Controller, session util.Session) *Poller {
	return NewPollerWithPortRange(controller, session, ListenPortRange{
		Start: defaultListenPortStart,
		End:   defaultListenPortEnd,
	})
}

// NewPollerWithPortRange creates a poller using the provided inclusive port range.
func NewPollerWithPortRange(controller Controller, session util.Session, ports ListenPortRange) *Poller {
	app := newApplicationRouter(controller, session)
	server := &http.Server{Handler: app}
	return &Poller{Attempts: 0, App: app, Server: server, Session: session, ports: ports}
}

// NewApplicationRouter returns the quarantine application router without
// starting a listener. It can be embedded in processes that own their server.
func NewApplicationRouter(session util.Session) *gin.Engine {
	return newApplicationRouter(Controller{Session: session}, session)
}

func newApplicationRouter(controller Controller, session util.Session) *gin.Engine {
	app := gin.Default()
	protection := security.NewProtection(security.DefaultConfig())
	app.POST("/matches", controller.CreateMatch)
	app.GET("/matches", controller.GetMatches)

	app.GET("/quarantines/:id", controller.GetQuarantine)
	app.GET("/quarantines", controller.GetQuarantines)

	app.GET("/sessions/:uuid", controller.GetSession)
	app.GET("/sessions/:uuid/release", controller.ReleaseSessionFlow)
	app.POST("/sessions/:uuid/release/details", noStore(), protection.Middleware(), users.TotpMiddleware(session.Db), controller.ReleaseSessionDetails)
	app.GET("/sessions/:uuid/allow", noStore(), protection.Middleware(), users.TotpMiddleware(session.Db), controller.AllowSession)

	app.GET("/health", func(c *gin.Context) {
		c.String(http.StatusOK, "OK")
	}) //}

	userC := users.Controller{Session: session}
	app.GET("/secure", protection.Middleware(), users.TotpMiddleware(session.Db), userC.SecureRoute)

	return app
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

func (this *Poller) Main(sessionModel *SessionModel) error {
	ln, err := listenWithinPortRange(this.ports, func(port int) (net.Listener, error) {
		this.Logger.Info(fmt.Sprintf("Attempting to listen on port %d", port))
		return net.Listen("tcp", fmt.Sprintf(":%d", port))
	})
	if err != nil {
		return fmt.Errorf("start quarantiner listener: %w", err)
	}
	this.Server.Addr = ln.Addr().String()
	go func() {
		if err := this.Server.Serve(ln); err != nil {
			this.Logger.Info(fmt.Sprintf("%#v", err))
		}
	}()
	defer func() {
		// shutdown server
		ctx, cancelfct := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelfct()
		this.Logger.Info("Shutting down...")
		if err := this.Server.Shutdown(ctx); err != nil {
			this.Logger.Info(fmt.Sprintf("%#v", err))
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
		this.Logger.Info("Waiting for quarantiner to finish")
		this.Logger.Info(fmt.Sprintf("Session management %s/sessions/%s", util.FriendlyURL(this.Server.Addr), sessionModel.Uuid))
		this.Logger.Info(fmt.Sprintf("Session release flow %s/sessions/%s/release", util.FriendlyURL(this.Server.Addr), sessionModel.Uuid))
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
