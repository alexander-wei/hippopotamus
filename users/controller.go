package users

import (
	"bytes"
	util "hippopotamus"
	"image"
	"image/png"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

type Controller struct {
	util.Session
}

func (this *Controller) NewUser(c *gin.Context) {
	user := new(UserModel)
	if err := c.ShouldBindJSON(&user); err != nil {
		panic(err)
	}

	key := func() *otp.Key {
		if key, err := totp.Generate(totp.GenerateOpts{
			Issuer:      "hippo",
			AccountName: user.GetName(),
		}); err == nil {
			return key
		}
		panic("failed to generate otp")
	}()

	pngBuffer := func() *bytes.Buffer {
		buf := new(bytes.Buffer)
		if err := png.Encode(buf, func() image.Image {
			if img, err := key.Image(200, 200); err == nil {
				return img
			}
			panic("failed to generate image")
		}()); err != nil {
			panic(err)
		}
		return buf
	}()

	user.Key = Key{orig: key.String()}
	this.Db.Create(user)

	c.Data(http.StatusOK, "image/png", pngBuffer.Bytes())
}

func (this *Controller) SecureRoute(c *gin.Context) {
	c.String(http.StatusOK, "OK")
}
