package users

import (
	"hippopotamus/common"

	"gorm.io/gorm"
)

type UserModel struct {
	gorm.Model
	common.Tags
	Secret Secret
}
