package ui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

type applyPhaseKey struct{}

// withApplyFailure carries the Apply phase that err names to render. The
// phase is a fixed label (daemon.ApplyPhases); the error text itself can
// hold configuration values and is never shown on these pages.
func withApplyFailure(r *http.Request, err error) *http.Request {
	var phased interface{ ApplyPhase() string }
	if !errors.As(err, &phased) || phased.ApplyPhase() == "" {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), applyPhaseKey{}, phased.ApplyPhase()))
}

// applyFailureNote names the failed Apply step in the page language, or
// returns "" when the request carries no known phase.
func applyFailureNote(r *http.Request, text map[string]string) string {
	phase, _ := r.Context().Value(applyPhaseKey{}).(string)
	label := text["apply_phase_"+phase]
	if phase == "" || label == "" {
		return ""
	}
	return fmt.Sprintf(text["apply_phase_note"], label)
}
