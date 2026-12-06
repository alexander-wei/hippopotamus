package internal

import (
	"hippopotamus/internal/controllers"
	"hippopotamus/quarantine"
	"net/http"

	"github.com/gin-gonic/gin"
)

type Quarantiner struct {
	Server     *http.Server
	App        *gin.Engine
	controller controllers.MatchController
}

func NewQuarantiner(app *gin.Engine, matchController *controllers.MatchController, controller *quarantine.Controller) *Quarantiner {
	quarantiner := &Quarantiner{App: app, Server: &http.Server{Addr: ":8080", Handler: app}}
	quarantiner.App.POST("/matches", matchController.CreateMatch)
	quarantiner.App.GET("/matches", matchController.GetMatches)

	quarantiner.App.GET("/quarantines/:id", controller.GetQuarantine)
	quarantiner.App.GET("/quarantines", controller.GetQuarantines)

	quarantiner.App.GET("/sessions/:uuid", controller.GetSession)
	quarantiner.App.GET("/sessions/:uuid/allow", controller.AllowSession)

	quarantiner.App.GET("/health", func(c *gin.Context) {
		c.String(http.StatusOK, "OK")
	})
	return quarantiner
}
