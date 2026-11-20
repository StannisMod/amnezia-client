//go:build linux && !android

package serverbridge

import (
	"context"
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/socks"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The SDK SOCKS client puts the final remote destination into UDP ASSOCIATE.
// RFC 1928 instead defines that field as the client's UDP source endpoint.
// Xray correctly enforces it, rejecting packets from our loopback source.
// An unspecified source requests association before the UDP socket is bound;
// the actual destination remains in each SOCKS UDP datagram.
type loopbackSOCKS struct {
	adapter.Outbound
}

func newLoopbackSOCKS(ctx context.Context, router adapter.Router, logger log.ContextLogger,
	tag string, options option.SOCKSOutboundOptions) (adapter.Outbound, error) {
	base, err := socks.NewOutbound(ctx, router, logger, tag, options)
	if err != nil {
		return nil, err
	}
	return &loopbackSOCKS{Outbound: base}, nil
}

func (s *loopbackSOCKS) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return s.Outbound.ListenPacket(ctx, M.Socksaddr{Addr: netip.IPv4Unspecified()})
}

func (s *loopbackSOCKS) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkUDP {
		return s.Outbound.DialContext(ctx, network, destination)
	}
	conn, err := s.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return bufio.NewBindPacketConn(conn, destination.UDPAddr()), nil
}
