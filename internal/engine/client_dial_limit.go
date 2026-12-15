package engine

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/lxsniffguard"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/protocol/vless"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// Pending routed VLESS/Hysteria2 setups retain incoming sockets or packet
// queues. Share the limit across engine generations. Keep room for a first
// attempt on a quiet tag when the shared slots are all busy.
const (
	sharedClientSetups    = 192
	maxClientSetups       = 256
	sustainedClientSetups = 48
	setupBurstWindow      = 2 * time.Second
)

var errClientDialLimit = fmt.Errorf("outbound pending dial limit reached: %w", net.ErrClosed)

type clientSetupBudget struct {
	mu     sync.Mutex
	byTag  map[string]clientSetupLoad
	shared int
	total  int
}

type clientSetupLoad struct {
	pending        int
	congestedSince time.Time
}

// limitedTunnel preserves the lifecycle and transport capabilities of VLESS
// and Hysteria2 while sharing one admission limit across TCP and UDP.
type limitedTunnel interface {
	adapter.OutboundWithMultiplex
	adapter.Lifecycle
	adapter.InterfaceUpdateListener
	adapter.IdleConnectionKeeper
}

type clientDialLimit struct {
	limitedTunnel
	connections adapter.ConnectionManager
	lifetime    context.Context
	budget      *clientSetupBudget
}

func registerLimitedVLESS(registry *outbound.Registry) {
	registerLimitedTunnel(registry, C.TypeVLESS, vless.NewOutbound)
}

func registerLimitedTunnel[Options any](registry *outbound.Registry, kind string, constructor outbound.ConstructorFunc[Options]) {
	outbound.Register(registry, kind, func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options Options) (adapter.Outbound, error) {
		tunnel, err := constructor(ctx, router, logger, tag, options)
		if err != nil {
			return nil, err
		}
		// The upstream guard needs the original outbound method set to
		// wrap it. Keep that behavior for profiles that enable the guard.
		budget := service.FromContext[*clientSetupBudget](ctx)
		if budget == nil || lxsniffguard.FromContext(ctx).Node(tag) != nil {
			return tunnel, nil
		}
		return &clientDialLimit{
			limitedTunnel: tunnel.(limitedTunnel),
			connections:   service.FromContext[adapter.ConnectionManager](ctx),
			lifetime:      ctx,
			budget:        budget,
		}, nil
	})
}

// Hold admission through outbound setup and the initial write. The
// connection manager starts the copy goroutines before returning.
func (o *clientDialLimit) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx, finish, onClose, err := o.begin(ctx, metadata.OutboundChain, onClose)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	defer finish()
	o.connections.NewConnection(ctx, o.limitedTunnel, conn, metadata, onClose)
}

func (o *clientDialLimit) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx, finish, onClose, err := o.begin(ctx, metadata.OutboundChain, onClose)
	if err != nil {
		N.CloseOnHandshakeFailure(conn, onClose, err)
		return
	}
	defer finish()
	o.connections.NewPacketConnection(ctx, o.limitedTunnel, conn, metadata, onClose)
}

type cancelSetup context.CancelFunc

func (c cancelSetup) Close() error {
	c()
	return nil
}

// The router already closes the inbound on group interruption. Attach the
// setup context too, so a TLS handshake or QUIC waiter can leave promptly.
// A normal TCP half-close still goes through sing-box's connection manager.
func (o *clientDialLimit) begin(ctx context.Context, chain []adapter.Outbound, onClose N.CloseHandlerFunc) (context.Context, func(), N.CloseHandlerFunc, error) {
	if err := ctx.Err(); err != nil {
		return ctx, nil, onClose, err
	}
	if err := o.lifetime.Err(); err != nil {
		return ctx, nil, onClose, err
	}
	reserved, ok := o.budget.admit(o.Tag())
	if !ok {
		return ctx, nil, onClose, errClientDialLimit
	}
	setupCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(o.lifetime, cancel)
	var detach []func()
	for _, hop := range chain {
		if group, ok := hop.(adapter.OutboundGroup); ok {
			detach = append(detach, group.AttachConnection(cancelSetup(cancel)))
		}
	}
	finish := func() {
		stop()
		for _, remove := range detach {
			remove()
		}
		o.budget.release(o.Tag(), reserved)
	}
	return setupCtx, finish, N.AppendClose(onClose, func(error) { cancel() }), nil
}

func (b *clientSetupBudget) admit(tag string) (reserved, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	load := b.byTag[tag]
	reserved = b.shared >= sharedClientSetups
	if b.total >= maxClientSetups || reserved && load.pending != 0 ||
		load.pending >= sustainedClientSetups && time.Since(load.congestedSince) >= setupBurstWindow {
		return false, false
	}
	load.pending++
	if load.pending == sustainedClientSetups {
		load.congestedSince = time.Now()
	}
	if b.byTag == nil {
		b.byTag = make(map[string]clientSetupLoad)
	}
	b.byTag[tag] = load
	b.total++
	if !reserved {
		b.shared++
	}
	return reserved, true
}

func (b *clientSetupBudget) release(tag string, reserved bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	load := b.byTag[tag]
	if load.pending == 1 {
		delete(b.byTag, tag)
	} else {
		load.pending--
		b.byTag[tag] = load
	}
	b.total--
	if !reserved {
		b.shared--
	}
}
