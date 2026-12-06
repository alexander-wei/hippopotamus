package util

import (
	"log/slog"

	"gorm.io/gorm"
)

type Session struct {
	Db     *gorm.DB
	Logger *slog.Logger
}
