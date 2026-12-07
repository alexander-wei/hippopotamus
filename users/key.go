package users

type Key struct {
	Secret string `json:"-" gorm:"column:totp_secret"`
}
