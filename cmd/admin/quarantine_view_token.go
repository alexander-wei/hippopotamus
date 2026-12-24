package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"hippopotamus/internal/viewjwt"
	"hippopotamus/users"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp/totp"
)

const maxViewTokenRequestBody = 4 << 10

func (s *adminServer) issueQuarantineViewToken(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if !requestIsSecure(c.Request) {
		writeError(c, http.StatusUpgradeRequired, "HTTPS is required for quarantine-view authentication.")
		return
	}

	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxViewTokenRequestBody)
	var request struct {
		Code string `json:"code"`
	}
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		writeError(c, http.StatusBadRequest, "Provide only an authenticator code.")
		return
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		writeError(c, http.StatusBadRequest, "Provide only an authenticator code.")
		return
	}
	code := strings.TrimSpace(request.Code)
	if code == "" {
		writeError(c, http.StatusBadRequest, "Provide only an authenticator code.")
		return
	}

	var enrolledUsers []users.UserModel
	if err := s.db.Where("totp_enrolled = ?", true).Find(&enrolledUsers).Error; err != nil {
		writeError(c, http.StatusInternalServerError, "Could not verify the authenticator code.")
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
		writeError(c, http.StatusUnauthorized, "Invalid authenticator code.")
		return
	}

	token, expiresAt, err := viewjwt.Issue(s.viewJWTSigningKey, matchedUser.Name, time.Now())
	if err != nil {
		writeError(c, http.StatusInternalServerError, "Could not issue quarantine-view authorization.")
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: viewjwt.CookieName, Value: token, Path: "/", Expires: expiresAt,
		MaxAge: int(viewjwt.TokenLifetime / time.Second), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	c.Status(http.StatusNoContent)
}
