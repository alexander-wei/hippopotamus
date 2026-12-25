package quarantine

import (
	"errors"
	"fmt"
	util "hippopotamus"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type Controller struct {
	util.Session
}

var (
	ErrSessionNotFound       = errors.New("session not found")
	ErrSessionNotQuarantined = errors.New("session is not quarantined")
	ErrSessionLoadFailure    = errors.New("could not load session")
	ErrSessionReleaseFailure = errors.New("could not release session")
	ErrSessionRejectFailure  = errors.New("could not reject session")
	ErrInvalidRejectReason   = errors.New("provide a rejection reason")
)

// ReleaseSession removes a session's quarantine records using the same
// persistence semantics as the public TOTP-protected release route.
func (this *Controller) ReleaseSession(sessionUUID string) (*SessionModel, error) {
	session := new(SessionModel)
	if err := this.Db.Where("uuid = ?", sessionUUID).First(session).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrSessionNotFound
		}
		return nil, fmt.Errorf("%w: %v", ErrSessionLoadFailure, err)
	}

	result := this.Db.Where("session_id = ?", session.ID).Delete(&QuarantineModel{})
	if result.Error != nil {
		return nil, fmt.Errorf("%w: %v", ErrSessionReleaseFailure, result.Error)
	}
	if result.RowsAffected == 0 {
		return nil, ErrSessionNotQuarantined
	}
	return session, nil
}

// RejectQuarantinedSession stores the reason and removes the quarantine atomically
// so the waiting shell can distinguish rejection from authorization.
func (this *Controller) RejectQuarantinedSession(sessionUUID, reason string) (*SessionModel, error) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return nil, ErrInvalidRejectReason
	}

	var session SessionModel
	err := this.Db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("uuid = ?", sessionUUID).First(&session).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrSessionNotFound
			}
			return fmt.Errorf("%w: %v", ErrSessionLoadFailure, err)
		}

		var quarantine QuarantineModel
		if err := tx.Where("session_id = ?", session.ID).First(&quarantine).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrSessionNotQuarantined
			}
			return fmt.Errorf("%w: %v", ErrSessionRejectFailure, err)
		}

		if err := session.Tags.Set("status", "rejected"); err != nil {
			return fmt.Errorf("%w: %v", ErrSessionRejectFailure, err)
		}
		session.RejectionReason = reason
		if err := tx.Model(&session).Select("RejectionReason", "Tags").Updates(&session).Error; err != nil {
			return fmt.Errorf("%w: %v", ErrSessionRejectFailure, err)
		}
		result := tx.Where("session_id = ?", session.ID).Delete(&QuarantineModel{})
		if result.Error != nil {
			return fmt.Errorf("%w: %v", ErrSessionRejectFailure, result.Error)
		}
		if result.RowsAffected == 0 {
			return ErrSessionNotQuarantined
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &session, nil
}

func (this *Controller) GetQuarantines(c *gin.Context) {
	var quarantines []QuarantineModel
	this.Db.Find(&quarantines)
	c.JSON(http.StatusOK, quarantines)
}

func (this *Controller) GetQuarantine(c *gin.Context) {
	var uri struct {
		ID uint `uri:"id" binding:"required,gt=0"`
	}
	if err := c.ShouldBindUri(&uri); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid quarantine ID"})
		return
	}

	quarantine := new(QuarantineModel)
	if err := this.Db.First(quarantine, uri.ID).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "quarantine not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load quarantine"})
		return
	}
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

	session, err := this.ReleaseSession(uri.UUID)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "session not found"})
			return
		}
		if errors.Is(err, ErrSessionNotQuarantined) {
			c.JSON(http.StatusNotFound, gin.H{"error": "session is not quarantined"})
			return
		}
		if errors.Is(err, ErrSessionLoadFailure) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load session"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not release session"})
		return
	}
	c.JSON(http.StatusOK, session)
}

func (this *Controller) RejectSession(c *gin.Context) {
	var uri struct {
		UUID string `uri:"uuid" binding:"required,uuid"`
	}
	if err := c.ShouldBindUri(&uri); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid session UUID"})
		return
	}
	var request struct {
		Reason string `json:"reason" binding:"required"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": ErrInvalidRejectReason.Error()})
		return
	}

	session, err := this.RejectQuarantinedSession(uri.UUID, request.Reason)
	if err != nil {
		if errors.Is(err, ErrInvalidRejectReason) {
			c.JSON(http.StatusBadRequest, gin.H{"error": ErrInvalidRejectReason.Error()})
			return
		}
		if errors.Is(err, ErrSessionNotFound) || errors.Is(err, ErrSessionNotQuarantined) {
			c.JSON(http.StatusNotFound, gin.H{"error": "session not found or is no longer quarantined"})
			return
		}
		if errors.Is(err, ErrSessionLoadFailure) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load session"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not reject session"})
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
