package users

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

type TotpHeader struct {
	username string `header:"X-TOTP-Username"`
	passcode string `header:"X-TOTP-Passcode"`
}

func TotpMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		totpHeader := new(TotpHeader)
		user := new(UserModel)
		if err := c.ShouldBindHeader(&totpHeader); err != nil {
			panic(err)
		}

		key, err := otp.NewKeyFromURL(user.orig)
		if err != nil {
			panic(err)
		}

		if !totp.Validate(totpHeader.passcode, key.Secret()) {
			c.AbortWithStatus(http.StatusUnauthorized)
		}
		c.Next()
	}
}
