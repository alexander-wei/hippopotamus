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

// UserResponse is the safe administrative representation of a user. TOTP
// secrets are intentionally absent except from one-time setup responses.
type UserResponse struct {
	ID       uint         `json:"id"`
	Name     string       `json:"name"`
	Tags     []common.Tag `json:"tags"`
	Enrolled bool         `json:"enrolled"`
}

type totpSetupResponse struct {
	Name       string       `json:"name"`
	Tags       []common.Tag `json:"tags"`
	Enrolled   bool         `json:"enrolled"`
	Secret     string       `json:"secret"`
	OTPAuthURL string       `json:"otpauth_url"`
}

func safeUserResponse(user UserModel) UserResponse {
	tags := user.Tags.Tags
	if tags == nil {
		tags = []common.Tag{}
	}
	return UserResponse{ID: user.ID, Name: user.Name, Tags: tags, Enrolled: user.TOTPEnrolled}
}

func userNameParam(c *gin.Context) (string, bool) {
	name := strings.TrimSpace(c.Param("name"))
	if name == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a user name"})
		return "", false
	}
	return name, true
}

func (this *Controller) loadUser(c *gin.Context, name string) (*UserModel, bool) {
	var user UserModel
	if err := this.Db.Where("name = ?", name).First(&user).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "could not load user"})
		}
		return nil, false
	}
	return &user, true
}

// ListUsers returns users ordered by name. The optional search query matches usernames.
func (this *Controller) ListUsers(c *gin.Context) {
	var users []UserModel
	query := this.Db.Order("name ASC")
	if search := strings.TrimSpace(c.Query("search")); search != "" {
		query = query.Where("name LIKE ?", "%"+search+"%")
	}
	if err := query.Find(&users).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not list users"})
		return
	}
	response := make([]UserResponse, 0, len(users))
	for _, user := range users {
		response = append(response, safeUserResponse(user))
	}
	c.JSON(http.StatusOK, response)
}

// GetUser returns one user's public administrative record without its TOTP key.
func (this *Controller) GetUser(c *gin.Context) {
	name, ok := userNameParam(c)
	if !ok {
		return
	}
	user, ok := this.loadUser(c, name)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, safeUserResponse(*user))
}

// UpdateUserTags replaces a user's shared administrative tags without exposing TOTP material.
func (this *Controller) UpdateUserTags(c *gin.Context) {
	name, ok := userNameParam(c)
	if !ok {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20)
	var request struct {
		Tags *[]common.Tag `json:"tags"`
	}
	if err := c.ShouldBindJSON(&request); err != nil || request.Tags == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "provide a tags array"})
		return
	}
	if err := (common.Tags{Tags: *request.Tags}).Validate(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid user tags: " + err.Error()})
		return
	}
	user, ok := this.loadUser(c, name)
	if !ok {
		return
	}
	user.Tags.Tags = *request.Tags
	if user.Tags.Tags == nil {
		user.Tags.Tags = make([]common.Tag, 0)
	}
	if err := this.Db.Model(user).Select("Tags").Updates(user).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not update user tags"})
		return
	}
	c.JSON(http.StatusOK, safeUserResponse(*user))
}

// DeleteUser removes a user account and its TOTP enrollment.
func (this *Controller) DeleteUser(c *gin.Context) {
	name, ok := userNameParam(c)
	if !ok {
		return
	}
	user, ok := this.loadUser(c, name)
	if !ok {
		return
	}
	if err := this.Db.Delete(user).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not remove user"})
		return
	}
	c.Status(http.StatusNoContent)
}

// GetTOTPStatus exposes only the enrollment state, never the stored secret.
func (this *Controller) GetTOTPStatus(c *gin.Context) {
	name, ok := userNameParam(c)
	if !ok {
		return
	}
	user, ok := this.loadUser(c, name)
	if !ok {
		return
	}
	c.JSON(http.StatusOK, gin.H{"name": user.Name, "enrolled": user.TOTPEnrolled})
}

// ResetTOTP replaces the old authenticator immediately and returns new setup
// material only in this no-store response. Verification is required to enroll.
func (this *Controller) ResetTOTP(c *gin.Context) {
	name, ok := userNameParam(c)
	if !ok {
		return
	}
	user, ok := this.loadUser(c, name)
	if !ok {
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "hippo", AccountName: user.Name})
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not create TOTP setup"})
		return
	}
	if err := this.Db.Model(user).Updates(map[string]any{"totp_secret": key.Secret(), "totp_enrolled": false}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not reset TOTP enrollment"})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, totpSetupResponse{
		Name: user.Name, Tags: safeUserResponse(*user).Tags, Enrolled: false,
		Secret: key.Secret(), OTPAuthURL: key.URL(),
	})
}

// RevokeTOTP clears the current key and enrollment without returning setup
// material. An administrator can use ResetTOTP to begin a new enrollment.
func (this *Controller) RevokeTOTP(c *gin.Context) {
	name, ok := userNameParam(c)
	if !ok {
		return
	}
	user, ok := this.loadUser(c, name)
	if !ok {
		return
	}
	if err := this.Db.Model(user).Updates(map[string]any{"totp_secret": "", "totp_enrolled": false}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "could not revoke TOTP enrollment"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"name": user.Name, "enrolled": false})
}

func (this *Controller) NewUser(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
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
	c.JSON(http.StatusCreated, totpSetupResponse{
		Name: user.Name, Tags: user.Tags.Tags, Enrolled: false,
		Secret: key.Secret(), OTPAuthURL: key.URL(),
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
