package util

import (
	"log/slog"

	"gorm.io/gorm"
)

type Session struct {
	CliArgs []string
	Command

	Logger    *slog.Logger
	Db        *gorm.DB
	AddtlData string
}
