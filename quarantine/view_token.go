package quarantine

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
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

		now := time.Now().UTC()
		matchedUser, timeStep, valid, err := matchEnrolledUser(session.Db, code, now)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not verify the authenticator code."})
			return
		}
		if !valid || matchedUser == nil {
			c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or previously used authenticator code."})
			return
		}

		if len(signingKey) == 0 {
			var uri struct {
				UUID string `uri:"uuid" binding:"required,uuid"`
			}
			if err := c.ShouldBindUri(&uri); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": "A quarantined session is required for TOTP-only viewing."})
				return
			}
			grant, token, err := newViewFlowGrant(matchedUser.ID, uri.UUID, now)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not prepare one-time quarantine-view authorization."})
				return
			}
			if err := storeViewFlowGrant(session.Db, grant, matchedUser.ID, timeStep, now); err != nil {
				if errors.Is(err, errViewTOTPReplay) {
					c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or previously used authenticator code."})
					return
				}
				c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not store one-time quarantine-view authorization."})
				return
			}
			c.SetCookieData(&http.Cookie{Name: viewFlowCookieName, Value: token, Path: viewFlowCookiePath(uri.UUID), Expires: grant.ExpiresAt, MaxAge: int(viewFlowLifetime / time.Second), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
			c.SetCookieData(&http.Cookie{Name: viewjwt.CookieName, Value: "", Path: "/", Expires: time.Unix(1, 0), MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
			c.Status(http.StatusNoContent)
			return
		}

		if err := consumeViewTOTPReplay(session.Db, matchedUser.ID, timeStep, now); err != nil {
			if errors.Is(err, errViewTOTPReplay) {
				c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid or previously used authenticator code."})
				return
			}
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not record authenticator-code use."})
			return
		}
		token, expiresAt, err := viewjwt.Issue(signingKey, matchedUser.Name, now)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "Could not issue quarantine-view authorization."})
			return
		}
		c.SetCookieData(&http.Cookie{Name: viewjwt.CookieName, Value: token, Path: "/", Expires: expiresAt, MaxAge: int(viewjwt.TokenLifetime / time.Second), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
		c.Status(http.StatusNoContent)
	}
}

func matchEnrolledUser(db *gorm.DB, code string, now time.Time) (*users.UserModel, int64, bool, error) {
	var enrolledUsers []users.UserModel
	if err := db.Where("totp_enrolled = ?", true).Find(&enrolledUsers).Error; err != nil {
		return nil, 0, false, err
	}
	var matchedUser *users.UserModel
	var matchedStep int64
	matches := 0
	for i := range enrolledUsers {
		step, ok := matchingTOTPTimeStep(code, enrolledUsers[i].Key.Secret, now)
		if ok {
			matches++
			matchedUser = &enrolledUsers[i]
			matchedStep = step
		}
	}
	return matchedUser, matchedStep, matches == 1, nil
}

func matchingTOTPTimeStep(code, secret string, now time.Time) (int64, bool) {
	currentStep := now.Unix() / 30
	var matchedStep int64
	matches := 0
	for _, step := range []int64{currentStep, currentStep - 1, currentStep + 1} {
		if step < 0 {
			continue
		}
		valid, err := totp.ValidateCustom(code, secret, time.Unix(step*30+15, 0).UTC(), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
		if err == nil && valid {
			matches++
			matchedStep = step
		}
	}
	return matchedStep, matches == 1
}

func newViewFlowGrant(userID uint, sessionUUID string, now time.Time) (ViewFlowGrantModel, string, error) {
	randomToken := make([]byte, 32)
	if _, err := rand.Read(randomToken); err != nil {
		return ViewFlowGrantModel{}, "", err
	}
	token := base64.RawURLEncoding.EncodeToString(randomToken)
	hash := sha256.Sum256([]byte(token))
	return ViewFlowGrantModel{TokenHash: hex.EncodeToString(hash[:]), UserID: userID, SessionUUID: sessionUUID, ExpiresAt: now.Add(viewFlowLifetime)}, token, nil
}

func storeViewFlowGrant(db *gorm.DB, grant ViewFlowGrantModel, userID uint, timeStep int64, now time.Time) error {
	return db.Transaction(func(tx *gorm.DB) error {
		if err := insertViewTOTPReplay(tx, userID, timeStep, now); err != nil {
			return err
		}
		if err := tx.Where("expires_at <= ?", now).Delete(&ViewFlowGrantModel{}).Error; err != nil {
			return err
		}
		return tx.Create(&grant).Error
	})
}
