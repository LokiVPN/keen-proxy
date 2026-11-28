package daemon

import (
	"context"
	"net"
	"strconv"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/stats"
)

// subscriptionTunnel returns a dialer through the running outbound that the
// policies use for the subscription, so provider geo files still arrive when
// their host is unreachable directly. Only an outbound whose members all
// tunnel qualifies: a balance that may pick a direct member would dial
// without the destination guard of the direct path. It returns nil while
// no such outbound runs, for example during the first Apply.
func (d *Daemon) subscriptionTunnel(source string) geoDialer {
	tag := geoTunnelTarget(d.live.Load(), source)
	if tag == "" {
		return nil
	}
	out, engineCtx, ok := d.eng.Outbound(tag)
	if !ok || stats.TargetClassOf(engineCtx, out) != stats.TargetVPN {
		return nil
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, portText, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil {
			return nil, err
		}
		// sing-box outbounds need the engine context; the dial follows ctx
		// and the connection lives until it is closed.
		dialCtx, cancel := context.WithCancel(engineCtx)
		stop := context.AfterFunc(ctx, cancel)
		conn, err := out.DialContext(dialCtx, network, M.ParseSocksaddrHostPort(host, uint16(port)))
		stop()
		if err != nil {
			cancel()
			return nil, err
		}
		return &cancelOnClose{Conn: conn, cancel: cancel}, nil
	}
}

type cancelOnClose struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	defer c.cancel()
	return c.Conn.Close()
}

// geoTunnelTarget is the target a split policy uses for the subscription's
// provider proxy rules: the first network, then client, whose target belongs
// to source. Policies without such a target leave the fallback off.
func geoTunnelTarget(cfg *model.Config, source string) string {
	if cfg == nil {
		return ""
	}
	targets := make([]string, 0, len(cfg.Networks)+len(cfg.Clients))
	for _, n := range cfg.Networks {
		targets = append(targets, n.Target)
	}
	for _, c := range cfg.Clients {
		targets = append(targets, c.Target)
	}
	for _, target := range targets {
		if id, _, ok := model.ParseManagedTarget(target); ok && id == source {
			return target
		}
	}
	return ""
}
