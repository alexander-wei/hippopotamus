package users

import (
	"errors"
	util "hippopotamus"
	"hippopotamus/common"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp/totp"
	"gorm.io/gorm"
)

type Controller struct {
	util.Session
}

func (this *Controller) NewUser(c *gin.Context) {
	var request struct {
		Name string `json:"name" binding:"required"`
		common.Tags
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a non-empty name"})
		return
	}
	request.Name = strings.TrimSpace(request.Name)
	if request.Name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a non-empty name"})
		return
	}

	if err := request.Tags.Validate(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	key, err := totp.Generate(totp.GenerateOpts{Issuer: "hippo", AccountName: request.Name})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create TOTP setup"})
		return
	}
	var existing UserModel
	if err := this.Db.Where("name = ?", request.Name).First(&existing).Error; err == nil {
		c.JSON(http.StatusConflict, gin.H{"error": "user already exists"})
		return
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not check existing user"})
		return
	}

	user := &UserModel{Name: request.Name, Key: Key{Secret: key.Secret()}, Tags: request.Tags}
	if err := this.Db.Create(user).Error; err != nil {
		if errors.Is(err, gorm.ErrDuplicatedKey) {
			c.JSON(http.StatusConflict, gin.H{"error": "user already exists"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create user"})
		return
	}

	// Setup material is returned only in this one-time enrollment response.
	c.JSON(http.StatusCreated, gin.H{
		"name":        user.Name,
		"tags":        user.Tags.Tags,
		"secret":      key.Secret(),
		"otpauth_url": key.URL(),
	})
}

func (this *Controller) VerifyTOTP(c *gin.Context) {
	var uri struct {
		Name string `uri:"name" binding:"required"`
	}
	if err := c.ShouldBindUri(&uri); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a user name"})
		return
	}
	var request struct {
		Code string `json:"code" binding:"required"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide an authenticator code"})
		return
	}

	var user UserModel
	if err := this.Db.Where("name = ?", uri.Name).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load user"})
		return
	}
	if !totp.Validate(request.Code, user.Key.Secret) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid authenticator code"})
		return
	}
	if err := this.Db.Model(&user).Update("totp_enrolled", true).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not complete TOTP enrollment"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"name": user.Name, "enrolled": true})
}

func (this *Controller) SecureRoute(c *gin.Context) {
	c.String(http.StatusOK, "OK")
}
