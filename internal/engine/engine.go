// Package engine manages sing-box inside the keenproxy process.
package engine

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"sync"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/stats"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

// Engine owns the embedded sing-box instance and serializes lifecycle operations.
type Engine struct {
	// Tracker receives every routed connection for UI statistics.
	Tracker adapter.ConnectionTracker
	// LogOutput redirects sing-box logs from stderr to a file or /dev/fd/N.
	LogOutput string

	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	box     *box.Box
	current []byte

	subscriptionSessions map[string]*subscriptionBalanceSessions
	clientSetups         *clientSetupBudget
}

// Apply starts sing-box or restarts it when configuration changes. It reports
// whether a new instance was started.
func (e *Engine) Apply(config []byte) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.box != nil && bytes.Equal(e.current, config) {
		return false, nil
	}
	if e.clientSetups == nil {
		e.clientSetups = new(clientSetupBudget)
	}
	ctx, cancel := context.WithCancel(service.ContextWith(Context(context.Background()), e.clientSetups))
	opts, err := decodeOptions(ctx, config)
	if err != nil {
		cancel()
		return false, fmt.Errorf("sing-box configuration: %w", err)
	}
	if e.LogOutput != "" {
		if opts.Log == nil {
			opts.Log = &option.LogOptions{}
		}
		opts.Log.Output = e.LogOutput
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		cancel()
		return false, fmt.Errorf("create sing-box: %w", err)
	}
	// A stale catalog or a direct API write can change the actual graph
	// after UI validation. Refuse it while the previous core still runs.
	if err := validateRuntimeDependencies(instance); err != nil {
		instance.Close()
		cancel()
		return false, err
	}
	tracker := e.Tracker
	stats.RegisterTargetClasses(ctx, instance.Outbound())
	for _, outbound := range instance.Outbound().Outbounds() {
		if _, ok := outbound.(*subscriptionBalance); ok {
			tracker = subscriptionBalanceTracker{next: tracker}
			break
		}
	}
	if tracker != nil {
		instance.Router().AppendTracker(tracker)
	}
	// Close the old instance first because both instances bind the same ports.
	e.closeLocked()
	if err := instance.Start(); err != nil {
		instance.Close()
		cancel()
		return false, fmt.Errorf("start sing-box: %w", err)
	}
	e.ctx, e.cancel, e.box, e.current = ctx, cancel, instance, config
	for tag := range e.subscriptionSessions {
		outbound, _ := instance.Outbound().Outbound(tag)
		if _, active := outbound.(*subscriptionBalance); !active {
			delete(e.subscriptionSessions, tag)
		}
	}
	return true, nil
}

// Close stops the current instance and cancels its engine context.
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closeLocked()
}

// Running reports whether a core instance has successfully started and has
// not been closed, including after a failed restart.
func (e *Engine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.box != nil
}

// closeLocked releases instance resources while the engine mutex is held.
func (e *Engine) closeLocked() error {
	if e.box == nil {
		return nil
	}
	e.cancel()
	err := e.box.Close()
	e.ctx, e.cancel, e.box, e.current = nil, nil, nil, nil
	return err
}

// Outbound returns a running outbound or endpoint by tag, with the engine
// context required to dial through it.
func (e *Engine) Outbound(tag string) (adapter.Outbound, context.Context, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.box == nil {
		return nil, nil, false
	}
	o, ok := e.box.Outbound().Outbound(tag)
	return o, e.ctx, ok
}

// TargetClass reports the class of a compiled target in the running core.
func (e *Engine) TargetClass(tag string) stats.TargetClass {
	out, ctx, ok := e.Outbound(tag)
	if !ok {
		return stats.TargetUnknown
	}
	return stats.TargetClassOf(ctx, out)
}

// TrafficMembers returns the running group's accounting tags for traffic links.
func (e *Engine) TrafficMembers(tag string) ([]string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.box == nil {
		return nil, false
	}
	return stats.TrafficMemberTags(e.box.Outbound(), tag)
}

// Select switches group to outbound tag. Existing selector connections close
// when interrupt_exist_connections is enabled in configuration.
func (e *Engine) Select(group, tag string) bool {
	o, _, ok := e.Outbound(group)
	if !ok {
		return false
	}
	s, ok := o.(interface{ SelectOutbound(string) bool })
	return ok && s.SelectOutbound(tag)
}

// UpdateSubscriptionBalance replaces the eligible set for an applied balance.
// A changed source identity discards any retained sessions for that target.
func (e *Engine) UpdateSubscriptionBalance(tag, sourceKey string, healthy []string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.box == nil {
		return false
	}
	outbound, ok := e.box.Outbound().Outbound(tag)
	balance, isBalance := outbound.(*subscriptionBalance)
	if !ok || !isBalance {
		return false
	}
	var sessions *subscriptionBalanceSessions
	if balance.strategy == model.SubscriptionStickySession {
		sessions = e.subscriptionSessions[tag]
		if sessions == nil || sessions.sourceKey != sourceKey {
			sessions = &subscriptionBalanceSessions{sourceKey: sourceKey}
			if e.subscriptionSessions == nil {
				e.subscriptionSessions = make(map[string]*subscriptionBalanceSessions)
			}
			e.subscriptionSessions[tag] = sessions
		}
	}
	balance.updatePool(healthy, sessions)
	return true
}

// SubscriptionBalanceCheckpoint captures active source session mappings for a
// configuration transaction. Call the returned function before reconciling
// the previous configuration after a rejected change.
func (e *Engine) SubscriptionBalanceCheckpoint() func() {
	e.mu.Lock()
	retained := maps.Clone(e.subscriptionSessions)
	for tag, sessions := range retained {
		retained[tag] = sessions.snapshot()
	}
	e.mu.Unlock()

	return func() {
		e.mu.Lock()
		e.subscriptionSessions = maps.Clone(retained)
		e.mu.Unlock()
	}
}
