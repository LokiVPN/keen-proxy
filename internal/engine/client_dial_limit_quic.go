//go:build with_quic && !keenproxy_lite

package engine

import (
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/hysteria2"
)

func registerLimitedHysteria2(registry *outbound.Registry) {
	registerLimitedTunnel(registry, C.TypeHysteria2, hysteria2.NewOutbound)
}
