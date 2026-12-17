// record of the session
package quarantine

import (
	"fmt"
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

func NewSessionUoW(session *util.Session, command util.Command) (*SessionModel, error) {
	record := &SessionModel{
		Uuid:    uuid.New().String(),
		Command: command,
	}
	if err := session.Db.Create(record).Error; err != nil {
		return nil, fmt.Errorf("persist session: %w", err)
	}

	var matchCandidates []MatchModel
	if err := session.Db.Find(&matchCandidates).Error; err != nil {
		return nil, fmt.Errorf("load match rules: %w", err)
	}
	matches := make([]util.Matchable, 0, len(matchCandidates))
	for _, match := range matchCandidates {
		matches = append(matches, match)
	}

	matched := command.Matches(matches)

	if len(matched) > 0 {
		matchedModels := make([]MatchModel, 0, len(matched))
		matchRuleSnapshots := make([]MatchRuleSnapshot, 0, len(matched))
		for _, matchedRule := range matched {
			rule, ok := matchedRule.(MatchModel)
			if !ok {
				continue
			}
			matchedModels = append(matchedModels, rule)
			matchRuleSnapshots = append(matchRuleSnapshots, MatchRuleSnapshot{
				ID:      rule.ID,
				Pattern: rule.Pattern,
				Tags:    append([]common.Tag{}, rule.Tags.Tags...),
			})
		}
		quarantined := &QuarantineModel{
			Match:              matchedModels,
			MatchRuleSnapshots: matchRuleSnapshots,
			SessionID:          record.ID,
		}
		if err := session.Db.Create(quarantined).Error; err != nil {
			if session.Logger != nil {
				session.Logger.Error("Could not persist quarantine", "error", err)
			} else {
				slog.Error("Could not persist quarantine", "error", err)
			}
			return nil, fmt.Errorf("persist quarantine: %w", err)
		}
		startQuarantineWebhookDelivery(*session, record)
	}
	return record, nil
}
