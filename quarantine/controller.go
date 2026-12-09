package quarantine

import (
	"errors"
	util "hippopotamus"
	"net/http"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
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
	var uri struct {
		UUID string `uri:"uuid" binding:"required,uuid"`
	}
	if err := c.ShouldBindUri(&uri); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session UUID"})
		return
	}

	session := new(SessionModel)
	if err := this.Db.Where("uuid = ?", uri.UUID).First(session).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "session not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load session"})
		return
	}

	result := this.Db.Where("session_id = ?", session.ID).Delete(&QuarantineModel{})
	if result.Error != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not release session"})
		return
	}
	if result.RowsAffected == 0 {
		c.JSON(http.StatusNotFound, gin.H{"error": "session is not quarantined"})
		return
	}
	c.JSON(http.StatusOK, session)
}

func (this *Controller) CreateMatch(c *gin.Context) {
	match := new(MatchModel)
	if err := c.ShouldBindJSON(match); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid match"})
		return
	}
	if err := match.Tags.Validate(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := this.Db.Create(match).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create match"})
		return
	}

	c.String(http.StatusOK, "OK")
}

func (this *Controller) GetMatches(c *gin.Context) {
	var matches []MatchModel
	this.Db.Find(&matches)
	c.JSON(http.StatusOK, matches)
}
