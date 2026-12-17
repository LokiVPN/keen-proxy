//go:build !with_quic && !keenproxy_lite

package engine

import "github.com/sagernet/sing-box/adapter/outbound"

func registerLimitedHysteria2(_ *outbound.Registry) {}
