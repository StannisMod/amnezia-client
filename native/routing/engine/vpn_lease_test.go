package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type leaseDomainOutbound struct {
	leaseTestOutbound
	target M.Socksaddr
}

func (o *leaseDomainOutbound) ListenPacket(ctx context.Context, domain M.Socksaddr) (net.PacketConn, error) {
	socket, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return bufio.NewNATPacketConn(bufio.NewPacketConn(socket), o.target, domain), nil
}

func TestVPNLeasePreservesDomainPacketMetadata(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		var data [256]byte
		n, peer, e := listener.ReadFrom(data[:])
		if e == nil {
			listener.WriteTo(data[:n], peer)
		}
	}()
	lease := newVPNLease(context.Background())
	vpn := &leasedVPN{Outbound: &leaseDomainOutbound{
		target: M.ParseSocksaddr(listener.LocalAddr().String()),
	}, lease: lease}
	domain := M.Socksaddr{Fqdn: "vpn.fixture.test", Port: M.ParseSocksaddr(listener.LocalAddr().String()).Port}
	socket, err := vpn.ListenPacket(context.Background(), domain)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	if _, ok := socket.(interface{ Upstream() any }); ok {
		t.Fatal("leased socket exposes an ownership bypass")
	}
	socket.SetDeadline(time.Now().Add(time.Second))
	packets := bufio.NewPacketConn(socket)
	request := buf.New()
	request.WriteString("domain-datagram")
	if err = packets.WritePacket(request, domain); err != nil {
		t.Fatal("leased domain UDP write:", err)
	}
	response := buf.New()
	defer response.Release()
	source, err := packets.ReadPacket(response)
	if err != nil || source != domain || string(response.Bytes()) != "domain-datagram" {
		t.Fatalf("leased domain UDP response: source=%v error=%v", source, err)
	}
	lease.revoke()
	response.Reset()
	if _, err = packets.ReadPacket(response); !errors.Is(err, net.ErrClosed) {
		t.Fatal("packet interface survived lease revocation:", err)
	}
	request = buf.New()
	request.WriteString("revoked")
	if err = packets.WritePacket(request, domain); !errors.Is(err, net.ErrClosed) {
		t.Fatal("packet write survived lease revocation:", err)
	}
}

type leaseTestOutbound struct {
	outbound.Adapter
	peer    net.Conn
	started chan struct{}
}

func (o *leaseTestOutbound) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	if o.started != nil {
		close(o.started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	client, peer := net.Pipe()
	o.peer = peer
	return client, nil
}

func (o *leaseTestOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return net.ListenPacket("udp", "127.0.0.1:0")
}

func TestVPNLeaseRevokesExistingAndFutureSocketsWithoutRevokingDirect(t *testing.T) {
	ctx := context.Background()
	upstream := new(leaseTestOutbound)
	lease := newVPNLease(ctx)
	vpn := &leasedVPN{Outbound: upstream, lease: lease}
	tcp, err := vpn.DialContext(ctx, "tcp", M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	defer upstream.peer.Close()
	udp, err := vpn.ListenPacket(ctx, M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	lease.revoke()
	upstream.peer.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := upstream.peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("existing VPN TCP socket survived revocation", err)
	}
	if _, _, err := udp.ReadFrom(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatal("existing VPN UDP socket survived revocation", err)
	}
	if _, err := vpn.DialContext(ctx, "tcp", M.Socksaddr{}); !errors.Is(err, net.ErrClosed) {
		t.Fatal("new VPN TCP dial survived revocation", err)
	}
	if _, err := vpn.ListenPacket(ctx, M.Socksaddr{}); !errors.Is(err, net.ErrClosed) {
		t.Fatal("new VPN UDP dial survived revocation", err)
	}
	direct := new(leaseTestOutbound)
	connection, err := direct.DialContext(ctx, "tcp", M.Socksaddr{})
	if err != nil {
		t.Fatal("separate DIRECT provider was revoked", err)
	}
	defer connection.Close()
	defer direct.peer.Close()
	lease.revoke() // Idempotent, and no reauthorization method exists.
}

func TestVPNLeaseCancelsInFlightDial(t *testing.T) {
	ctx := context.Background()
	upstream := &leaseTestOutbound{started: make(chan struct{})}
	lease := newVPNLease(ctx)
	vpn := &leasedVPN{Outbound: upstream, lease: lease}
	result := make(chan error, 1)
	go func() {
		_, err := vpn.DialContext(ctx, "tcp", M.Socksaddr{})
		result <- err
	}()
	<-upstream.started
	lease.revoke()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("in-flight VPN dial survived owner loss")
		}
	case <-time.After(time.Second):
		t.Fatal("owner loss did not cancel in-flight VPN dial")
	}
}

type leaseTCPOutbound struct {
	leaseTestOutbound
	address string
}

func (o *leaseTCPOutbound) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", o.address)
}

func TestVPNLeasePreservesTCPHalfClose(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			server <- err
			return
		}
		defer connection.Close()
		connection.SetDeadline(time.Now().Add(2 * time.Second))
		raw, err := io.ReadAll(connection)
		if err == nil && string(raw) != "request" {
			err = errors.New("half-close payload changed")
		}
		if err == nil {
			_, err = connection.Write([]byte("response"))
		}
		server <- err
	}()
	ctx := context.Background()
	lease := newVPNLease(ctx)
	defer lease.revoke()
	vpn := &leasedVPN{Outbound: &leaseTCPOutbound{address: listener.Addr().String()}, lease: lease}
	connection, err := vpn.DialContext(ctx, "tcp", M.Socksaddr{})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = connection.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err = N.CloseWrite(connection); err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(connection)
	if err != nil || string(raw) != "response" {
		t.Fatal("lease wrapper lost TCP half-close", err)
	}
	if err = <-server; err != nil {
		t.Fatal(err)
	}
}
