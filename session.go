package util

import (
	"hippopotamus/quarantine"
	"log/slog"

	"gorm.io/gorm"
)

type Session struct {
	CliArgs []string
	quarantine.Command

	Logger    *slog.Logger
	Db        *gorm.DB
	AddtlData string
}
