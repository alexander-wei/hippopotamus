// Polls the database to check if command has been authorized

package quarantine

import (
	"context"
	"errors"
	"fmt"
	util "hippopotamus"
	"hippopotamus/internal/tlsconfig"
	"hippopotamus/security"
	"hippopotamus/users"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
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

func NewPoller(controller Controller, session util.Session, viewJWTSigningKey []byte) *Poller {
	return NewPollerWithPortRange(controller, session, ListenPortRange{
		Start: defaultListenPortStart,
		End:   defaultListenPortEnd,
	}, viewJWTSigningKey)
}

// NewPollerWithPortRange creates a poller using the provided inclusive port range.
func NewPollerWithPortRange(controller Controller, session util.Session, ports ListenPortRange, viewJWTSigningKey []byte) *Poller {
	app := newApplicationRouter(controller, session, viewJWTSigningKey)
	server := &http.Server{Handler: app}
	return &Poller{Attempts: 0, App: app, Server: server, Session: session, ports: ports}
}

// NewApplicationRouter returns the quarantine application router without
// starting a listener. It can be embedded in processes that own their server.
func NewApplicationRouter(session util.Session, viewJWTSigningKey []byte) *gin.Engine {
	return newApplicationRouter(Controller{Session: session}, session, viewJWTSigningKey)
}

func newApplicationRouter(controller Controller, session util.Session, viewJWTSigningKey []byte) *gin.Engine {
	app := gin.Default()
	totpProtection := security.NewProtection(security.DefaultConfig())
	viewJWTProtection := security.NewProtection(security.DefaultConfig())
	tokenProtection := security.NewProtection(security.DefaultConfig())
	secure := app.Group("/secure", noStore())
	totpProtected := secure.Group("", totpProtection.Middleware(), users.TotpMiddleware(session.Db))
	viewJWTProtected := secure.Group("", viewJWTProtection.Middleware(), quarantineViewJWTMiddleware(viewJWTSigningKey))
	viewFlowProtected := secure.Group("", security.NewProtection(security.DefaultConfig()).Middleware(), quarantineViewFlowMiddleware(session.Db))
	// Release PIN attempts key by the quarantined target's stable session UUID,
	// not the source client IP or the secret PIN itself.
	releasePINProtected := secure.Group("", totpProtection.MiddlewareWithKey(func(c *gin.Context) string {
		return "quarantine-release-session:" + strings.ToLower(c.Param("uuid"))
	}), users.TotpMiddleware(session.Db))
	app.POST("/api/quarantine-view/token", noStore(), tokenProtection.Middleware(), issueQuarantineViewToken(session, viewJWTSigningKey))
	app.POST("/api/quarantine-view/token/:uuid", noStore(), tokenProtection.Middleware(), issueQuarantineViewToken(session, viewJWTSigningKey))

	totpProtected.POST("/matches", controller.CreateMatch)
	viewJWTProtected.GET("/matches", controller.GetMatches)

	viewJWTProtected.GET("/quarantines/:id", controller.GetQuarantine)
	viewJWTProtected.GET("/quarantines", controller.GetQuarantines)

	viewJWTProtected.GET("/sessions/:uuid", controller.GetSession)
	app.GET("/sessions/:uuid/release", controller.ReleaseSessionFlow)
	if len(viewJWTSigningKey) == 0 {
		viewFlowProtected.POST("/sessions/:uuid/release/details", controller.ReleaseSessionDetails)
	} else {
		viewJWTProtected.POST("/sessions/:uuid/release/details", controller.ReleaseSessionDetails)
	}
	releasePINProtected.GET("/sessions/:uuid/allow", controller.AllowSession)
	releasePINProtected.POST("/sessions/:uuid/reject", controller.RejectSession)

	totpProtected.GET("/health", func(c *gin.Context) {
		c.String(http.StatusOK, "OK")
	}) //}

	userC := users.Controller{Session: session}
	totpProtected.GET("", userC.SecureRoute)

	return app
}

func (this *Poller) CheckForAuthorization(
	session *SessionModel,
	maxAttempts int,
) (bool, error) {
	var quarantines []QuarantineModel
	if err := this.Db.Where("session_id = ? AND deleted_at IS null", session.ID).Find(&quarantines).Error; err != nil {
		return false, fmt.Errorf("check session authorization: %w", err)
	}

	return len(quarantines) > 0 && this.Attempts < maxAttempts, nil
}

func (this *Poller) Authorizes(command util.Command) {}

func (this *Poller) Main(sessionModel *SessionModel) error {
	tlsConfig, err := tlsconfig.Load()
	if err != nil {
		return fmt.Errorf("configure HTTPS: %w", err)
	}
	ln, err := listenWithinPortRange(this.ports, func(port int) (net.Listener, error) {
		this.Logger.Info(fmt.Sprintf("Attempting to listen on port %d", port))
		return net.Listen("tcp", fmt.Sprintf(":%d", port))
	})
	if err != nil {
		return fmt.Errorf("start quarantiner listener: %w", err)
	}
	this.Server.Addr = ln.Addr().String()
	listenerAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return fmt.Errorf("quarantiner listener address %T is not TCP", ln.Addr())
	}
	startQuarantineWebhookDelivery(this.Session, sessionModel, listenerAddr.Port)
	go func() {
		if err := tlsconfig.Serve(this.Server, ln, tlsConfig); err != nil {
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

	scheme := "http"
	if tlsConfig != nil {
		scheme = "https"
	}

	// poll loop
	//
	//
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	//
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	//
	for ctx.Err() == nil {
		authorized, err := this.CheckForAuthorization(sessionModel, 12)
		if err != nil {
			return err
		}
		if !authorized {
			break
		}
		this.Logger.Info("Waiting for quarantiner to finish")
		this.Logger.Info(fmt.Sprintf("Session management %s/sessions/%s", util.FriendlyURLWithScheme(this.Server.Addr, scheme), sessionModel.Uuid))
		this.Logger.Info(fmt.Sprintf("Session release flow %s/sessions/%s/release", util.FriendlyURLWithScheme(this.Server.Addr, scheme), sessionModel.Uuid))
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
