package quarantine

import (
	"net/http"

	"hippopotamus/internal/viewjwt"

	"github.com/gin-gonic/gin"
)

func quarantineViewJWTMiddleware(signingKey []byte) gin.HandlerFunc {
	return func(c *gin.Context) {
		cookie, err := c.Request.Cookie(viewjwt.CookieName)
		if err != nil || cookie.Value == "" {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		if _, err := viewjwt.Validate(cookie.Value, signingKey); err != nil {
			c.AbortWithStatus(http.StatusUnauthorized)
			return
		}
		c.Next()
	}
}
