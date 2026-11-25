package engine

import (
	"context"
	"errors"
	"net"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

const localSOCKSType = "amnezia-local-socks"

// LocalSOCKSConfig is a service-owned authenticated proxy session, not a raw
// remote outbound. Hosts must bind its lifetime to the process owning the
// loopback listener before opening capture.
type LocalSOCKSConfig struct {
	Port     uint16 `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func (c LocalSOCKSConfig) Validate() error {
	if c.Port == 0 || len(c.Username) == 0 || len(c.Username) > 255 ||
		len(c.Password) == 0 || len(c.Password) > 255 {
		return errors.New("invalid authenticated local SOCKS session")
	}
	return nil
}

// SOCKS5 normally delegates domain resolution to the remote proxy. That would
// discard this engine's selected DNS policy and FakeIP identity. Resolve through
// the shared DNS router first; only numeric destinations cross the local proxy.
type resolvedLocalSOCKS struct {
	adapter.Outbound
	dns adapter.DNSRouter
}

func registerLocalSOCKS(registry *outbound.Registry) {
	outbound.Register[LocalSOCKSConfig](registry, localSOCKSType,
		func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, config LocalSOCKSConfig) (adapter.Outbound, error) {
			if err := config.Validate(); err != nil {
				return nil, err
			}
			proxy, err := socks.NewOutbound(ctx, router, logger, tag, option.SOCKSOutboundOptions{
				ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: config.Port},
				Version:       "5", Username: config.Username, Password: config.Password,
			})
			if err != nil {
				return nil, err
			}
			return &resolvedLocalSOCKS{Outbound: proxy, dns: service.FromContext[adapter.DNSRouter](ctx)}, nil
		})
}

func (proxy *resolvedLocalSOCKS) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.IsDomain() {
		return proxy.Outbound.DialContext(ctx, network, destination)
	}
	addresses, err := proxy.dns.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
	if err != nil {
		return nil, err
	}
	return N.DialSerial(ctx, proxy.Outbound, network, destination, addresses)
}

func (proxy *resolvedLocalSOCKS) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !destination.IsDomain() {
		return proxy.Outbound.ListenPacket(ctx, destination)
	}
	addresses, err := proxy.dns.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
	if err != nil {
		return nil, err
	}
	connection, address, err := N.ListenSerial(ctx, proxy.Outbound, destination, addresses)
	if err != nil {
		return nil, err
	}
	return bufio.NewNATPacketConn(bufio.NewPacketConn(connection),
		M.SocksaddrFrom(address, destination.Port), destination), nil
}
