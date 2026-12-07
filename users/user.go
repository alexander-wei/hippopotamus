package users

import (
	"hippopotamus/common"

	"gorm.io/gorm"
)

type UserModel struct {
	gorm.Model
	common.Tags
	Name string `json:"name" gorm:"uniqueIndex;not null"`
	Key
	TOTPEnrolled bool `json:"-"`
}
