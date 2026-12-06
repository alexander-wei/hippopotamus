package controllers

import (
	"hippopotamus/quarantine"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type MatchController struct {
	Db *gorm.DB
}

func (this *MatchController) CreateMatch(c *gin.Context) {
	match := new(quarantine.MatchModel)

	func() {
		if err := c.ShouldBindJSON(match); err != nil {
			panic(err)
		}
	}()
	this.Db.Create(match)

	c.String(http.StatusOK, "OK")
}

func (this *MatchController) GetMatches(c *gin.Context) {
	var matches []quarantine.MatchModel
	this.Db.Find(&matches)
	c.JSON(http.StatusOK, matches)
}
