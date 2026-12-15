package quarantine

import (
	"fmt"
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

func (this *QuarantineRepository) LookupSession(uuid string) ([]QuarantineModel, error) {
	var quarantines []QuarantineModel
	var session SessionModel
	if err := this.Db.First(&session, "uuid = ?", uuid).Error; err != nil {
		return nil, fmt.Errorf("load session for quarantine lookup: %w", err)
	}
	if err := this.Db.Find(&quarantines, "session_id = ?", session.ID).Error; err != nil {
		return nil, fmt.Errorf("load session quarantines: %w", err)
	}
	return quarantines, nil
}
