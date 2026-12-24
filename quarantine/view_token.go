package quarantine

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	util "hippopotamus"
	"hippopotamus/internal/viewjwt"
	"hippopotamus/users"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp/totp"
)

const maxViewTokenRequestBody = 4 << 10

func isSecureRequest(request *http.Request) bool {
	return request.TLS != nil || strings.EqualFold(request.Header.Get("X-Forwarded-Proto"), "https")
}

func issueQuarantineViewToken(session util.Session, signingKey []byte) gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		if !isSecureRequest(c.Request) {
			c.JSON(http.StatusUpgradeRequired, gin.H{"error": "HTTPS is required for quarantine-view authentication."})
			return
		}

		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxViewTokenRequestBody)
		var request struct {
			Code string `json:"code"`
		}
		decoder := json.NewDecoder(c.Request.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Provide only an authenticator code."})
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Provide only an authenticator code."})
			return
		}
		code := strings.TrimSpace(request.Code)
		if code == "" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Provide only an authenticator code."})
			return
		}

		var enrolledUsers []users.UserModel
		if err := session.Db.Where("totp_enrolled = ?", true).Find(&enrolledUsers).Error; err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not verify the authenticator code."})
			return
		}
		var matchedUser *users.UserModel
		matches := 0
		for i := range enrolledUsers {
			if totp.Validate(code, enrolledUsers[i].Key.Secret) {
				matches++
				matchedUser = &enrolledUsers[i]
			}
		}
		if matches != 1 || matchedUser == nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid authenticator code."})
			return
		}

		token, expiresAt, err := viewjwt.Issue(signingKey, matchedUser.Name, time.Now())
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not issue quarantine-view authorization."})
			return
		}
		http.SetCookie(c.Writer, &http.Cookie{
			Name: viewjwt.CookieName, Value: token, Path: "/", Expires: expiresAt,
			MaxAge: int(viewjwt.TokenLifetime / time.Second), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
		})
		c.Status(http.StatusNoContent)
	}
}
