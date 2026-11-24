package engine

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestNativeTunnelRequiresOwnerSocketsAndNeverFallsBack(t *testing.T) {
	raw := []byte(`{"outbounds":[{"type":"direct","tag":"direct"},{"type":"amnezia-native-tunnel","tag":"vpn"}],"route":{"final":"vpn"}}`)
	var directCalls, vpnCalls atomic.Int32
	host := Underlay{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			directCalls.Add(1)
			return nil, net.ErrClosed
		},
		ListenPacket: func(context.Context, string, string) (net.PacketConn, error) {
			directCalls.Add(1)
			return nil, net.ErrClosed
		},
	}
	if instance, err := New(Context(context.Background(), host), raw); err == nil {
		instance.Close()
		t.Fatal("native transport accepted without an owner")
	}
	vpn := Underlay{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			vpnCalls.Add(1)
			return nil, net.ErrClosed
		},
		ListenPacket: func(context.Context, string, string) (net.PacketConn, error) {
			vpnCalls.Add(1)
			return nil, net.ErrClosed
		},
	}
	instance, err := New(ContextWithNativeTunnel(context.Background(), host, vpn), raw)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	selected, ok := instance.Outbound().Outbound("vpn")
	if !ok {
		t.Fatal("missing selected native transport")
	}
	target := M.ParseSocksaddr("192.0.2.100:23000")
	if conn, err := selected.DialContext(context.Background(), "tcp", target); err == nil {
		conn.Close()
		t.Fatal("failed native tunnel accepted TCP")
	}
	if conn, err := selected.ListenPacket(context.Background(), target); err == nil {
		conn.Close()
		t.Fatal("failed native tunnel accepted UDP")
	}
	if vpnCalls.Load() != 2 || directCalls.Load() != 0 {
		t.Fatalf("unexpected socket providers: VPN=%d DIRECT=%d", vpnCalls.Load(), directCalls.Load())
	}
}

func TestNativeTunnelTransportRejectsAmbiguousConfiguration(t *testing.T) {
	config := TransportConfig{Type: "native-tunnel", NativeTunnel: true}
	capabilities, err := config.Capabilities()
	if err != nil || !capabilities.TCP || !capabilities.UDP {
		t.Fatalf("native transport capabilities: %v %v", capabilities, err)
	}
	config.Type = "wireguard"
	if _, err := config.Capabilities(); err == nil {
		t.Fatal("native sockets silently became WireGuard")
	}
	config.Type, config.NativeTunnel = "native-tunnel", false
	if _, err := config.Capabilities(); err == nil {
		t.Fatal("missing explicit native selection accepted")
	}
}

// Loopback checks the shared adapter plumbing, not native TUN authorization.
// Kernel binding, ownership loss and real OpenVPN capture are host acceptance.
func TestNativeTunnelTCPUDPUseOwnerCallbacks(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		conn, err := tcp.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.Write([]byte("vpn"))
	}()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buffer := make([]byte, 16)
		n, peer, err := udp.ReadFrom(buffer)
		if err == nil {
			udp.WriteTo(buffer[:n], peer)
		}
	}()
	var calls atomic.Int32
	vpn := Underlay{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			calls.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
		ListenPacket: func(ctx context.Context, network, address string) (net.PacketConn, error) {
			calls.Add(1)
			return (&net.ListenConfig{}).ListenPacket(ctx, network, address)
		},
	}
	raw := []byte(`{"outbounds":[{"type":"amnezia-native-tunnel","tag":"vpn"}],"route":{"final":"vpn"}}`)
	instance, err := New(ContextWithNativeTunnel(context.Background(), Underlay{}, vpn), raw)
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Close()
	selected, _ := instance.Outbound().Outbound("vpn")
	conn, err := selected.DialContext(context.Background(), "tcp", M.ParseSocksaddr(tcp.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	buffer := make([]byte, 16)
	if n, err := io.ReadFull(conn, buffer[:3]); err != nil || string(buffer[:n]) != "vpn" {
		t.Fatalf("native TCP response: %d %v", n, err)
	}
	packet, err := selected.ListenPacket(context.Background(), M.ParseSocksaddr(udp.LocalAddr().String()))
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	packet.SetDeadline(time.Now().Add(time.Second))
	if _, err := packet.WriteTo([]byte("vpn"), udp.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if n, _, err := packet.ReadFrom(buffer); err != nil || string(buffer[:n]) != "vpn" {
		t.Fatalf("native UDP response: %d %v", n, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("owner socket callbacks: %d", calls.Load())
	}
}
