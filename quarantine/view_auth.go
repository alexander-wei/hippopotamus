package quarantine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"time"

	"hippopotamus/internal/viewjwt"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	viewFlowCookieName = "hippo_quarantine_view_flow"
	viewFlowLifetime   = 5 * time.Minute
)

// ViewTOTPReplayModel stores each accepted view-authentication TOTP step with
// a composite key so shared databases reject concurrent replays atomically.
type ViewTOTPReplayModel struct {
	UserID   uint  `gorm:"primaryKey;autoIncrement:false"`
	TimeStep int64 `gorm:"primaryKey;autoIncrement:false"`
}

// ViewFlowGrantModel is a short-lived, single-use capability for one release
// details fetch; only the token hash is persisted.
type ViewFlowGrantModel struct {
	TokenHash   string    `gorm:"primaryKey"`
	UserID      uint      `gorm:"not null;index"`
	SessionUUID string    `gorm:"not null;index"`
	ExpiresAt   time.Time `gorm:"not null;index"`
}

func consumeViewTOTPReplay(db *gorm.DB, userID uint, timeStep int64, now time.Time) error {
	return db.Transaction(func(tx *gorm.DB) error { return insertViewTOTPReplay(tx, userID, timeStep, now) })
}

func insertViewTOTPReplay(tx *gorm.DB, userID uint, timeStep int64, now time.Time) error {
	result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&ViewTOTPReplayModel{UserID: userID, TimeStep: timeStep})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return errViewTOTPReplay
	}
	return tx.Where("user_id = ? AND time_step < ?", userID, now.Unix()/30-1).Delete(&ViewTOTPReplayModel{}).Error
}

var errViewTOTPReplay = errors.New("authenticator step was already used")

func quarantineViewJWTMiddleware(signingKey []byte) gin.HandlerFunc {
	return func(c *gin.Context) {
		cookie, err := c.Cookie(viewjwt.CookieName)
		if err != nil || cookie == "" || len(signingKey) == 0 {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		if _, err := viewjwt.Validate(cookie, signingKey); err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
}

func quarantineViewFlowMiddleware(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		cookie, err := c.Request.Cookie(viewFlowCookieName)
		if err != nil || cookie.Value == "" {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		hash := sha256.Sum256([]byte(cookie.Value))
		tokenHash := hex.EncodeToString(hash[:])
		result := db.Where("token_hash = ? AND session_uuid = ? AND expires_at > ?", tokenHash, c.Param("uuid"), time.Now().UTC()).Delete(&ViewFlowGrantModel{})
		if result.Error != nil {
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		if result.RowsAffected != 1 {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Writer.Header().Add("Set-Cookie", (&http.Cookie{Name: viewFlowCookieName, Value: "", Path: viewFlowCookiePath(c.Param("uuid")), Expires: time.Unix(1, 0), MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}).String())
		c.Next()
	}
}

func viewFlowCookiePath(sessionUUID string) string {
	return "/secure/sessions/" + url.PathEscape(sessionUUID) + "/release/details"
}
