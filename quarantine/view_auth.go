package quarantine

import (
	"net/http"
	"strings"
	"time"

	"gorm.io/gorm"
	"hippopotamus/internal/viewjwt"

	"github.com/gin-gonic/gin"
)

func quarantineViewJWTMiddleware(signingKey []byte, db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		if len(signingKey) > 0 {
			cookie, err := c.Cookie(viewjwt.CookieName)
			if err == nil && cookie.Value != "" {
				if _, err := viewjwt.Validate(cookie, signingKey); err == nil {
					c.Next()
					return
				}
			}
		}

		code := strings.TrimSpace(c.GetHeader("X-TOTP-Passcode"))
		if code == "" {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		matchedUser, _, valid, err := matchEnrolledUser(db, code, time.Now().UTC())
		if err != nil {
			c.AbortWithStatus(http.StatusInternalServerError)
			return
		}
		if !valid || matchedUser == nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
}
