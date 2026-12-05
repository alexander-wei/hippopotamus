// Polls the database to check if command has been authorized

package util

type PollerApplication struct {
	uuid    string
	content string // command that the agent typed
}

func (this *PollerApplication) MatchesSomeQuarantine(quarantines []QuarantineModel) []QuarantineModel {
	return []QuarantineModel{}
}

func (this *PollerApplication) AuthorizesTheCommand() {

}
