package users

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
)

type TotpHeader struct {
	Username string `header:"X-TOTP-Username"`
	Passcode string `header:"X-TOTP-Passcode"`
}

func TotpMiddleware(db *gorm.DB) gin.HandlerFunc {
	return func(c *gin.Context) {
		var totpHeader TotpHeader
		if err := c.ShouldBindHeader(&totpHeader); err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}

		var user UserModel
		if totpHeader.Username == "" ||
			db.Where("name = ?", totpHeader.Username).First(&user).Error != nil ||
			!user.TOTPEnrolled ||
			!totp.Validate(totpHeader.Passcode, user.Key.Secret) {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
}
