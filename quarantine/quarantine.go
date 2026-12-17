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
	Match []MatchModel `gorm:"many2many"`
	// MatchRuleSnapshots preserve the rule data that caused quarantine even if
	// the live match rule is later edited or removed. The release-details route
	// explicitly selects the safe fields for TOTP-authenticated viewers.
	MatchRuleSnapshots []MatchRuleSnapshot `json:"-" gorm:"serializer:json"`
	SessionID          uint
	Session            SessionModel
}

// MatchRuleSnapshot is the safe, immutable subset of a match rule captured
// when a session is quarantined.
type MatchRuleSnapshot struct {
	ID      uint         `json:"id"`
	Pattern string       `json:"pattern"`
	Tags    []common.Tag `json:"tags"`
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
