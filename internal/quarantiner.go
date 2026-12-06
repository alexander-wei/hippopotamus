package internal

import (
	"hippopotamus/internal/controllers"
	"net/http"

	"github.com/gin-gonic/gin"
)

type Quarantiner struct {
	Server     *http.Server
	App        *gin.Engine
	controller controllers.MatchController
}

func NewQuarantiner(app *gin.Engine, matchController *controllers.MatchController) *Quarantiner {
	quarantiner := &Quarantiner{App: app, Server: &http.Server{Addr: ":8080", Handler: app}}
	quarantiner.App.POST("/matches", matchController.CreateMatch)
	quarantiner.App.GET("/matches", matchController.GetMatches)
	quarantiner.App.GET("/health", func(c *gin.Context) {
		c.String(http.StatusOK, "OK")
	})
	return quarantiner
}
