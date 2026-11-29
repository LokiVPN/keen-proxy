package daemon

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/subscription"
)

func TestProbeReportWaitsForFreshProbesAndRateLimits(t *testing.T) {
	const id = "sample"
	fetched := time.Unix(1_800_000_000, 0)
	now := fetched
	nodes := []subscription.Node{{ID: strings.Repeat("a", 32), Line: 0}, {ID: strings.Repeat("b", 32), Line: 3}, {ID: strings.Repeat("c", 32), Line: 4}}
	d := &Daemon{
		health: map[string]*health{},
		subscriptions: subscriptionRuntime{
			now: func() time.Time { return now },
			states: map[string]appliedSubscription{id: {
				snapshot: subscriptionSnapshot{Nodes: nodes}, reporting: subscriptionReporting{active: true},
			}},
		},
	}
	tags := []string{model.ManagedTarget(id, nodes[0].ID), model.ManagedTarget(id, nodes[1].ID), model.ManagedTarget(id, nodes[2].ID)}
	stale := d.subscriptionProbeTargetsLocked(tags)

	attempt := subscriptionAttempt{result: subscription.Result{Nodes: nodes}, started: fetched, at: fetched}
	d.queueProbeReportLocked(id, attempt)
	if d.subscriptions.states[id].reporting.pending != nil {
		t.Fatal("a delivery without Probe-Report queued a report")
	}
	attempt.result.ProbeReportRequested = true
	attempt.result.ProbeReportURL = "https://provider.example/sub/_probe/g/report"
	d.queueProbeReportLocked(id, attempt)
	// This check completed after the fetch, but started against its predecessor.
	now = fetched.Add(time.Second)
	d.recordSubscriptionProbeLocked(stale[2], DiagnosticResult{OK: true}, now)

	fresh := d.subscriptionProbeTargetsLocked(tags)
	d.recordSubscriptionProbeLocked(fresh[0], DiagnosticResult{OK: true, Latency: 85}, now)
	d.recordSubscriptionProbeLocked(fresh[1], DiagnosticResult{Error: "check timed out"}, now)
	d.recordSubscriptionProbeLocked(fresh[2], DiagnosticResult{Error: "subscription node is not running"}, now)
	if got, _, _ := d.dueProbeReportLocked(t.Context(), fetched.Add(2*time.Minute)); got != "" {
		t.Fatal("a report was sent before every node had a reportable result or the wait expired")
	}
	got, pending, _ := d.dueProbeReportLocked(t.Context(), fetched.Add(probeReportWait))
	want := map[int]subscription.ProbeResult{0: {Verdict: "ok", DelayMS: 85}, 3: {Verdict: "timeout"}}
	if got != id || pending.report.URL != attempt.result.ProbeReportURL || !reflect.DeepEqual(pending.report.Results, want) {
		t.Fatalf("unexpected report %q %+v", got, pending)
	}
	pending.cancel()
	if again, _, _ := d.dueProbeReportLocked(t.Context(), fetched.Add(probeReportWait)); again != "" {
		t.Fatal("a claimed report was sent twice")
	}

	attempt.at = fetched.Add(probeReportWait + time.Minute)
	state := d.subscriptions.states[id]
	state.reporting.noteFetch(attempt)
	d.subscriptions.states[id] = state
	d.queueProbeReportLocked(id, attempt)
	if d.subscriptions.states[id].reporting.pending != nil {
		t.Fatal("a refresh within the report interval queued another report")
	}
}
