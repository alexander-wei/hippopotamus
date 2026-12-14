// record of the session
package quarantine

import (
	"log/slog"

	"hippopotamus"
	"hippopotamus/common"
	"uuid"

	"gorm.io/gorm"
)

type SessionModel struct {
	gorm.Model
	common.Tags
	Uuid            string `uri:"uuid" binding:"required,uuid"`
	RejectionReason string
	util.Command    `embedding:"json"`
}

func NewSessionUoW(session *util.Session, command util.Command) *SessionModel {
	record := &SessionModel{
		Uuid:    uuid.New().String(),
		Command: command,
	}
	session.Db.Create(record)

	var matchCandidates []MatchModel
	session.Db.Find(&matchCandidates)
	matches := make([]util.Matchable, 0, len(matchCandidates))
	for _, match := range matchCandidates {
		matches = append(matches, match)
	}

	matched := command.Matches(matches)

	if len(matched) > 0 {
		quarantined := &QuarantineModel{
			Match:     []MatchModel{}, // TODO
			SessionID: record.ID,
		}
		if err := session.Db.Create(quarantined).Error; err == nil {
			startQuarantineWebhookDelivery(*session, record)
		} else if session.Logger != nil {
			session.Logger.Error("Could not persist quarantine", "error", err)
		} else {
			slog.Error("Could not persist quarantine", "error", err)
		}
	}
	return record
}
