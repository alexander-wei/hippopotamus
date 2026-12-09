// record of the session
package quarantine

import (
	"hippopotamus"
	"hippopotamus/common"
	"uuid"

	"gorm.io/gorm"
)

type SessionModel struct {
	gorm.Model
	common.Tags
	Uuid         string `uri:"uuid" binding:"required,uuid"`
	util.Command `embedding:"json"`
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
		session.Db.Create(&QuarantineModel{
			Match:     []MatchModel{}, // TODO
			SessionID: record.ID,
		})
	}
	return record
}
