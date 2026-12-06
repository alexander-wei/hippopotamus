// Polls the database to check if command has been authorized

package quarantine

import "gorm.io/gorm"

type Poller struct {
	Attempts int
	Db       *gorm.DB
}

func (this *Poller) CheckForAuthorization(
	session *SessionModel,
	matches []MatchModel,
	maxAttempts int,
) bool {
	//matchModels := make([]Matchable, 0, 2*len(matches))
	//for _, match := range matches {
	//	matchModels = append(matchModels, match)
	//}
	var quarantines []QuarantineModel
	this.Db.Where("session_id = ? AND deleted_at IS null", session.ID).Find(&quarantines)

	return len(quarantines) > 0 && this.Attempts < maxAttempts
}

func (this *Poller) Authorizes(command Command) {}
