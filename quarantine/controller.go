package quarantine

import (
	util "hippopotamus"
	"net/http"

	"github.com/gin-gonic/gin"
)

type Controller struct {
	util.Session
}

func (this *Controller) GetQuarantines(c *gin.Context) {
	var quarantines []QuarantineModel
	this.Db.Find(&quarantines)
	c.JSON(http.StatusOK, quarantines)
}

func (this *Controller) GetQuarantine(c *gin.Context) {
	quarantine := new(QuarantineModel)

	func() {
		if err := c.ShouldBindUri(quarantine); err != nil {
			panic(err)
		}
	}()
	this.Db.Find(&quarantine)
	c.JSON(http.StatusOK, quarantine)
}

func (this *Controller) GetSession(c *gin.Context) {
	session := new(SessionModel)

	func() {
		if err := c.ShouldBindUri(session); err != nil {
			panic(err)
		}
	}()
	//this.Db.Find(&session) TODO uuid is pk
	this.Db.Where("uuid = ?", session.Uuid).First(&session)
	c.JSON(http.StatusOK, session)
}

func (this *Controller) AllowSession(c *gin.Context) {
	session := new(SessionModel)

	quarantine := new(QuarantineModel)

	func() {
		if err := c.ShouldBindUri(session); err != nil {
			panic(err)
		}
	}()
	//this.Db.Find(&session) TODO uuid is pk
	this.Db.Where("uuid = ?", session.Uuid).First(&session)
	this.Db.Where("session_id = ?", session.ID).First(quarantine)
	this.Db.Delete(quarantine)

	c.JSON(http.StatusOK, session)
}

func (this *Controller) CreateMatch(c *gin.Context) {
	match := new(MatchModel)

	func() {
		if err := c.ShouldBindJSON(match); err != nil {
			panic(err)
		}
	}()
	this.Db.Create(match)

	c.String(http.StatusOK, "OK")
}

func (this *Controller) GetMatches(c *gin.Context) {
	var matches []MatchModel
	this.Db.Find(&matches)
	c.JSON(http.StatusOK, matches)
}
