// record of the session
package quarantine

import (
	"uuid"

	"gorm.io/gorm"
)

type SessionModel struct {
	gorm.Model
	Uuid    string
	Command `embedding:"json"`
}

func NewSessionUoW(db *gorm.DB, command Command) *SessionModel {
	session := &SessionModel{
		Uuid:    uuid.New().String(),
		Command: command,
	}
	db.Create(session)

	var matchCandidates []MatchModel
	db.Find(&matchCandidates)
	matches := make([]Matchable, 0, len(matchCandidates))
	for _, match := range matchCandidates {
		matches = append(matches, match)
	}

	matched := command.Matches(matches)

	if len(matched) > 0 {
		db.Create(&QuarantineModel{
			Match:     []MatchModel{}, // TODO
			SessionID: session.ID,
		})
	}
	return session
}
