package users

import "gorm.io/gorm"

type Secret struct {
	gorm.Model
	secret    string
	issuer    string
	algorithm string
	digits    int
	period    int
}
