package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/StannisMod/amnezia-client/native/routing/tunnel"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// vpnLease is one-way: losing the privileged owner revokes VPN sockets without
// removing the classifier, DIRECT provider, DNS identity or capture policy.
// Reauthorization requires a new runtime, not an untrusted "resume" command.
type vpnLease struct {
	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	revoked bool
	sockets map[interface{ Close() error }]struct{}
}

func newVPNLease(ctx context.Context) *vpnLease {
	ctx, cancel := context.WithCancel(ctx)
	return &vpnLease{ctx: ctx, cancel: cancel, sockets: make(map[interface{ Close() error }]struct{})}
}

func (l *vpnLease) revoke() {
	l.mu.Lock()
	l.revoked = true
	l.cancel()
	sockets := make([]interface{ Close() error }, 0, len(l.sockets))
	for socket := range l.sockets {
		sockets = append(sockets, socket)
	}
	l.mu.Unlock()
	for _, socket := range sockets {
		socket.Close()
	}
}

func (l *vpnLease) add(socket interface{ Close() error }) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.revoked || l.ctx.Err() != nil {
		return false
	}
	l.sockets[socket] = struct{}{}
	return true
}

func (l *vpnLease) remove(socket interface{ Close() error }) {
	l.mu.Lock()
	delete(l.sockets, socket)
	l.mu.Unlock()
}

type leasedRegistry struct{ *outbound.Registry }

func (r *leasedRegistry) CreateOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger,
	tag, kind string, options any) (adapter.Outbound, error) {
	upstream, err := r.Registry.CreateOutbound(ctx, router, logger, tag, kind, options)
	lease := service.FromContext[*vpnLease](ctx)
	if err != nil || tag != "vpn" || lease == nil {
		return upstream, err
	}
	return &leasedVPN{Outbound: upstream, lease: lease}, nil
}

type leasedVPN struct {
	adapter.Outbound
	lease *vpnLease
}

func (o *leasedVPN) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error { o.lease.revoke(); return nil })
	}
	if lifecycle, ok := o.Outbound.(adapter.Lifecycle); ok {
		return lifecycle.Start(stage, scope)
	}
	return nil
}

func (o *leasedVPN) dialContext(ctx context.Context) (context.Context, func(), error) {
	o.lease.mu.Lock()
	closed := o.lease.revoked || o.lease.ctx.Err() != nil
	o.lease.mu.Unlock()
	if closed {
		return nil, nil, net.ErrClosed
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(o.lease.ctx, cancel)
	return ctx, func() { stop(); cancel() }, nil
}

func (o *leasedVPN) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, done, err := o.dialContext(ctx)
	if err != nil {
		return nil, err
	}
	connection, err := o.Outbound.DialContext(ctx, network, destination)
	if err != nil {
		done()
		return nil, err
	}
	wrapped := &leasedConn{Conn: connection, lease: o.lease, done: done}
	if !o.lease.add(wrapped) {
		done()
		connection.Close()
		return nil, net.ErrClosed
	}
	return wrapped, nil
}

func (o *leasedVPN) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, done, err := o.dialContext(ctx)
	if err != nil {
		return nil, err
	}
	connection, err := o.Outbound.ListenPacket(ctx, destination)
	if err != nil {
		done()
		return nil, err
	}
	// Preserve domain-aware packet methods. Reducing a NAT/SOCKS connection to
	// net.PacketConn loses FQDN metadata through UDPAddr conversion, breaking
	// FakeIP reply translation. Do not expose Upstream: callers must not bypass
	// this lease's ownership and Close boundary.
	wrapped := &leasedPacketConn{NetPacketConn: bufio.NewPacketConn(connection), lease: o.lease, done: done}
	if !o.lease.add(wrapped) {
		done()
		connection.Close()
		return nil, net.ErrClosed
	}
	return wrapped, nil
}

func (o *leasedVPN) Stats() (tunnel.Stats, error) {
	if statistics, ok := o.Outbound.(tunnel.Statistics); ok {
		return statistics.Stats()
	}
	return tunnel.Stats{}, net.ErrClosed
}

// The lease wraps the "vpn" outbound, so engine-level recovery that type-
// asserts the outbound (tunnel.UnderlayRefresher / tunnel.UnderlayProber)
// must reach the transport behind the wrapper. Without these delegates the
// assertions fail and underlay refresh degrades to a bare socket reopen
// that does not carry the established flows across the path change.
func (o *leasedVPN) RefreshUnderlay(remote netip.AddrPort) error {
	if refresher, ok := o.Outbound.(tunnel.UnderlayRefresher); ok {
		return refresher.RefreshUnderlay(remote)
	}
	return errors.New("VPN underlay recovery unsupported")
}

func (o *leasedVPN) ProbeUnderlay() error {
	if prober, ok := o.Outbound.(tunnel.UnderlayProber); ok {
		return prober.ProbeUnderlay()
	}
	return errors.New("VPN underlay probe unsupported")
}

type leasedConn struct {
	net.Conn
	lease *vpnLease
	once  sync.Once
	err   error
	done  func()
}

func (c *leasedConn) Close() error {
	c.once.Do(func() { c.lease.remove(c); c.done(); c.err = c.Conn.Close() })
	return c.err
}

func (c *leasedConn) CloseRead() error  { return N.CloseRead(c.Conn) }
func (c *leasedConn) CloseWrite() error { return N.CloseWrite(c.Conn) }

type leasedPacketConn struct {
	N.NetPacketConn
	lease *vpnLease
	once  sync.Once
	err   error
	done  func()
}

// Framing still belongs to the wrapped transport. Report its buffer contract
// without exposing an unwrap path around lease ownership.
func (c *leasedPacketConn) FrontHeadroom() int {
	return N.CalculateFrontHeadroom(c.NetPacketConn)
}

func (c *leasedPacketConn) RearHeadroom() int {
	return N.CalculateRearHeadroom(c.NetPacketConn)
}

func (c *leasedPacketConn) ReaderOverhead() int {
	return N.CalculateReaderOverhead(c.NetPacketConn)
}

func (c *leasedPacketConn) Close() error {
	c.once.Do(func() { c.lease.remove(c); c.done(); c.err = c.NetPacketConn.Close() })
	return c.err
}
