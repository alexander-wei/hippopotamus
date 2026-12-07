package users

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
)

type TotpHeader struct {
	Passcode string `header:"X-TOTP-Passcode"`
}

func TotpMiddleware(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		var totpHeader TotpHeader
		if err := c.ShouldBindHeader(&totpHeader); err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		var users []UserModel
		if db.Where("totp_enrolled = ?", true).Find(&users).Error != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		valid := false
		for _, user := range users {
			if totp.Validate(totpHeader.Passcode, user.Key.Secret) {
				valid = true
				break
			}
		}
		if !valid {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		c.Next()
	}
}
