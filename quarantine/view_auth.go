package quarantine

import (
	"net/http"

	"hippopotamus/internal/viewjwt"

	"github.com/gin-gonic/gin"
)

func quarantineViewJWTMiddleware(signingKey []byte) gin.HandlerFunc {
	return func(c *gin.Context) {
		cookie, err := c.Cookie(viewjwt.CookieName)
		if err != nil || cookie == "" {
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
