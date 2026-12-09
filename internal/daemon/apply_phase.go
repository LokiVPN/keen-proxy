package daemon

import "errors"

// Apply phases are fixed labels for the step at which Apply failed. They
// enter audit records and the diagnostic archive, which must not carry the
// free-form error text, and let the panel tell the user where it failed.
const (
	ApplyPhaseMemoryLimit   = "memory_limit"
	ApplyPhaseCompile       = "compile"
	ApplyPhaseRuleSets      = "rule_sets"
	ApplyPhaseCore          = "core"
	ApplyPhaseDNS           = "dns"
	ApplyPhaseRoute         = "route"
	ApplyPhaseFirewall      = "firewall"
	ApplyPhaseSubscriptions = "subscriptions"
)

// ApplyPhases lists every label ApplyPhase can return.
var ApplyPhases = []string{ApplyPhaseMemoryLimit, ApplyPhaseCompile, ApplyPhaseRuleSets, ApplyPhaseCore,
	ApplyPhaseDNS, ApplyPhaseRoute, ApplyPhaseFirewall, ApplyPhaseSubscriptions}

// applyPhaseError keeps the original message and adds the failed phase.
type applyPhaseError struct {
	phase string
	err   error
}

func (e *applyPhaseError) Error() string { return e.err.Error() }
func (e *applyPhaseError) Unwrap() error { return e.err }

// ApplyPhase lets packages that cannot import daemon read the label through
// an interface, as the panel does.
func (e *applyPhaseError) ApplyPhase() string { return e.phase }

// inPhase labels a failure with its Apply phase; nil stays nil.
func inPhase(phase string, err error) error {
	if err == nil {
		return nil
	}
	return &applyPhaseError{phase: phase, err: err}
}

// ApplyPhase returns the phase at which err occurred, or "" for errors
// raised outside the phased steps.
func ApplyPhase(err error) string {
	var phased *applyPhaseError
	if errors.As(err, &phased) {
		return phased.phase
	}
	return ""
}
