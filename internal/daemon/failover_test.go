package daemon

import (
	"context"
	"reflect"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
)

func TestPick(t *testing.T) {
	const down, up = time.Minute, 2 * time.Minute
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	chain := []string{"fi", "nl", "de"}
	hs := map[string]*health{}
	set := func(id string, ok bool, at time.Time) {
		if hs[id] == nil {
			hs[id] = &health{}
		}
		hs[id].record(ok, 0, map[bool]string{false: "timeout"}[ok], at)
	}
	at := func(sec int) time.Time { return t0.Add(time.Duration(sec) * time.Second) }
	steps := []struct {
		name string
		sec  int
		fi   bool
		nl   bool
		de   bool
		cur  string
		want string
	}{
		{"all healthy — primary", 0, true, true, true, "fi", "fi"},
		{"primary became unavailable — keep waiting", 15, false, true, true, "fi", "fi"},
		{"unavailable for 45 s — keep waiting", 60, false, true, true, "fi", "fi"},
		{"unavailable for a minute — use fallback", 75, false, true, true, "fi", "nl"},
		{"primary recovered — wait before returning", 90, true, true, true, "nl", "nl"},
		{"brief failure — reset timer", 120, false, true, true, "nl", "nl"},
		{"healthy for 2 minutes — return", 300, true, true, true, "nl", "nl"},
	}
	for _, s := range steps {
		set("fi", s.fi, at(s.sec))
		set("nl", s.nl, at(s.sec))
		set("de", s.de, at(s.sec))
		if got := pick(chain, s.cur, hs, at(s.sec), down, up); got != s.want {
			t.Errorf("%s: %s, want %s", s.name, got, s.want)
		}
	}
	// An old success does not confirm sustained recovery.
	if got := pick(chain, "nl", hs, at(420), down, up); got != "nl" {
		t.Errorf("return before confirming recovery: %s, want nl", got)
	}
	// fi has responded since 300 s; return after confirming two minutes.
	set("fi", true, at(420))
	if got := pick(chain, "nl", hs, at(420), down, up); got != "fi" {
		t.Errorf("return to primary: %s", got)
	}

	// Nested fallback: fi and nl are down, so use de.
	hs = map[string]*health{}
	set("fi", false, at(10))
	set("nl", false, at(75))
	set("de", true, at(80))
	if got := pick(chain, "fi", hs, at(80), down, up); got != "fi" {
		t.Errorf("one stale failure: %s, want fi", got)
	}
	set("fi", false, at(80))
	if got := pick(chain, "fi", hs, at(80), down, up); got != "de" {
		t.Errorf("fi and nl unavailable: %s, want de", got)
	}
	// While on de, nl failed later than fi, but fi recovered; return to fi.
	set("fi", true, at(90))
	set("fi", true, at(210))
	if got := pick(chain, "de", hs, at(210), down, up); got != "fi" {
		t.Errorf("return past lower priority: %s", got)
	}
	// When active is down, a recently recovered higher-priority member is usable immediately.
	hs = map[string]*health{}
	set("fi", true, at(0))
	set("nl", false, at(0))
	set("de", false, at(0))
	set("nl", false, at(60))
	if got := pick(chain, "nl", hs, at(60), down, up); got != "fi" {
		t.Errorf("active is down, fi healthy: %s", got)
	}
	// Keep the current selection when no member responds.
	set("fi", false, at(0))
	if got := pick(chain, "nl", hs, at(120), down, up); got != "nl" {
		t.Errorf("all down: %s", got)
	}
	// A terminal direct fallback is always considered available.
	if got := pick([]string{"fi", "nl", "direct"}, "nl", hs, at(120), down, up); got != "direct" {
		t.Errorf("last fallback direct: %s", got)
	}
	// An untested primary is considered available.
	if got := pick(chain, "fi", map[string]*health{}, at(0), down, up); got != "fi" {
		t.Errorf("before first probe: %s", got)
	}
}

func TestProbeMembersIncludesConnectionsWithoutFallback(t *testing.T) {
	cfg := &model.Config{Connections: []model.Connection{{ID: "wg"}, {ID: "tt"}, {ID: "backup"}}}
	got := probeMembers(cfg)
	if !reflect.DeepEqual(got, []string{"wg", "tt", "backup"}) {
		t.Fatalf("not all profiles are probed: %v", got)
	}
}

func TestProbeAllBoundsConcurrentChecks(t *testing.T) {
	ids := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
	failover := model.Failover{Interval: 15}
	for _, test := range []struct {
		name       string
		cancel     bool
		superseded bool
	}{
		{name: "full round"},
		{name: "cancelled round", cancel: true},
		{name: "superseded round", superseded: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var started, active atomic.Int32
				var superseded atomic.Bool
				probe := func(ctx context.Context, id, _ string) probeResult {
					if count := active.Add(1); count > 4 {
						t.Errorf("ran %d checks concurrently, want at most 4", count)
					}
					defer active.Add(-1)
					deadline, _ := ctx.Deadline()
					if left := time.Until(deadline); left != 10*time.Second {
						t.Errorf("profile %s started with %s left, want 10s", id, left)
					}
					started.Add(1)
					<-ctx.Done()
					return probeResult{err: ctx.Err()}
				}
				done := make(chan map[string]probeResult, 1)
				go func() { done <- probeAll(ctx, ids, failover, func() bool { return !superseded.Load() }, probe) }()
				synctest.Wait()
				if count := started.Load(); count != 4 {
					t.Errorf("started %d checks while the first checks were blocked, want 4", count)
				}
				if test.cancel {
					cancel()
				}
				if test.superseded {
					superseded.Store(true)
				}
				results := <-done
				if test.cancel || test.superseded {
					if count := started.Load(); count != 4 {
						t.Errorf("started %d checks in the interrupted round, want 4", count)
					}
					return
				}
				if count := started.Load(); int(count) != len(ids) {
					t.Errorf("started %d checks in the full round, want %d", count, len(ids))
				}
				for _, id := range ids {
					if err := results[id].err; err != context.DeadlineExceeded {
						t.Errorf("profile %s result error = %v, want deadline exceeded", id, err)
					}
				}
			})
		})
	}
}

func TestHealthVisibleWithoutFailoverChain(t *testing.T) {
	d := New(Options{})
	d.cfg = &model.Config{Connections: []model.Connection{{ID: "tt"}}}
	d.health["tt"] = &health{}
	d.health["tt"].record(false, 0, "timeout", time.Now())
	_, hs := d.failoverInfoLocked()
	if h, ok := hs["tt"]; !ok || h.OK || h.Error != "timeout" {
		t.Fatalf("missing standalone profile health: %v", hs)
	}
}
