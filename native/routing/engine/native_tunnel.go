package engine

import (
	"context"
	"errors"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
)

const nativeTunnelType = "amnezia-native-tunnel"

// No backend/interface/PID configuration is accepted from unprivileged routing
// JSON. Only the native owner can provide the selected transport's sockets.
type nativeTunnelOptions struct{}

func registerNativeTunnel(registry *outbound.Registry, sockets *Underlay) {
	outbound.Register[nativeTunnelOptions](registry, nativeTunnelType,
		func(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ nativeTunnelOptions) (adapter.Outbound, error) {
			if sockets == nil || sockets.DialContext == nil || sockets.ListenPacket == nil {
				return nil, errors.New("native VPN requires owned tunnel sockets")
			}
			if sockets.OnInterface != nil {
				return nil, errors.New("native VPN cannot select arbitrary DNS interfaces")
			}
			// Reuse the common flow/DNS socket adapter, not its DIRECT provider.
			// On a VPN socket failure these methods return an error; they never
			// invoke the host's independent DIRECT callbacks.
			return &nativeDirect{
				Adapter: outbound.NewAdapter(nativeTunnelType, tag, []string{"tcp", "udp"}, nil),
				host:    *sockets,
				dns:     service.FromContext[adapter.DNSRouter](ctx),
			}, nil
		})
}
