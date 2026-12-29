package orchestrator

import (
	"github.com/dhinesh2411/valari/internal/model"
	"github.com/dhinesh2411/valari/internal/scope"
)

// engagementConsentValid reports whether the engagement has a confirmed
// authorization bound to its current scope hash. It is used as a defense in
// depth check by background jobs in addition to the HTTP consent gate.
func engagementConsentValid(eng *model.Engagement) bool {
	if eng == nil || !eng.AuthorizationConfirmed || eng.AuthorizationScopeHash == "" {
		return false
	}
	return eng.AuthorizationScopeHash == scope.HashRules(eng.ScopeRules)
}
