package quarantine

import (
	"hippopotamus/common"

	"gorm.io/gorm"
)

// models

// Sessions that require user authorization
type QuarantineModel struct {
	gorm.Model
	common.Tags
	Match     []MatchModel `gorm:"many2many"`
	SessionID uint
	Session   SessionModel
}

type QuarantineRepository struct {
	Db *gorm.DB
}

func (this *QuarantineRepository) LookupSession(uuid string) []QuarantineModel {
	var quarantines []QuarantineModel
	var session SessionModel
	this.Db.First(&session, "uuid = ?", uuid)
	this.Db.Find(&quarantines, "session_id = ?", session.ID)
	return quarantines
}
