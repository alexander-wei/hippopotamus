// Polls the database to check if command has been authorized

package quarantine

type Poller struct {
	Attempts int
}

func (this *Poller) CheckForAuthorization(
	command Command,
	matches []MatchModel,
	maxAttempts int,
) bool {
	matchModels := make([]Matchable, 2*len(matches))
	for _, match := range matches {
		matchModels = append(matchModels, match)
	}

	return len(command.Matches(matchModels)) > 0 && this.Attempts < maxAttempts
}

func (this *Poller) Authorizes(command Command) {}
