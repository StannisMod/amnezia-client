package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/StannisMod/amnezia-client/native/routing/awg"
	"github.com/StannisMod/amnezia-client/native/routing/twohophealth"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func TestLocalSOCKSIsAuthenticatedLoopbackOnly(t *testing.T) {
	config := TransportConfig{Type: "local-socks", LocalSOCKS: &LocalSOCKSConfig{
		Port: 10820, Username: "session", Password: "private",
	}}
	value, err := config.outbound()
	if err != nil || value["port"] != uint16(10820) || value["tag"] != "vpn" ||
		value["type"] != localSOCKSType || value["server"] != nil {
		t.Fatalf("local SOCKS outbound: %v", err)
	}
	if capabilities, err := config.Capabilities(); err != nil || !capabilities.TCP || !capabilities.UDP {
		t.Fatalf("local SOCKS capabilities: %v", err)
	}
	for _, invalid := range []TransportConfig{
		{Type: "local-socks"},
		{Type: "local-socks", LocalSOCKS: &LocalSOCKSConfig{Port: 10820}},
		{Type: "local-socks", LocalSOCKS: &LocalSOCKSConfig{Username: "u", Password: "p"}},
		{Type: "awg", LocalSOCKS: config.LocalSOCKS},
		{Type: "local-socks", LocalSOCKS: config.LocalSOCKS, AWG: &awg.Config{}},
		{Type: "local-socks", LocalSOCKS: config.LocalSOCKS, NativeTunnel: true},
	} {
		if _, err := invalid.Capabilities(); err == nil {
			t.Fatal("invalid or ambiguous local SOCKS transport accepted")
		}
	}
}

func TestLocalSOCKSDomainUsesSelectedDNSBeforeTCPAndUDPProxy(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	reservation, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(reservation.Addr().(*net.TCPAddr).Port)
	reservation.Close()
	raw, _ := json.Marshal(map[string]any{
		"inbounds": []any{map[string]any{"type": "mixed", "tag": "proxy", "listen": "127.0.0.1",
			"listen_port": port, "users": []any{map[string]any{"username": "session", "password": "private"}}}},
		"dns":       map[string]any{"servers": []any{map[string]any{"type": "hosts", "tag": "empty"}}, "final": "empty"},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
		"route":     map[string]any{"final": "direct"},
	})
	server, err := StartRuntime(Context(ctx, Underlay{
		DialContext: (&net.Dialer{}).DialContext, ListenPacket: (&net.ListenConfig{}).ListenPacket,
	}), raw, "")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	vpn, err := (TransportConfig{Type: "local-socks", LocalSOCKS: &LocalSOCKSConfig{
		Port: port, Username: "session", Password: "private",
	}}).outbound()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(map[string]any{
		"dns": map[string]any{"servers": []any{map[string]any{"type": "hosts", "tag": "selected",
			"predefined": map[string]any{"vpn.fixture.test": []string{"127.0.0.1"}}}}, "final": "selected"},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}, vpn},
		"route":     map[string]any{"final": "direct"},
	})
	var directCalls atomic.Int32
	client, err := StartRuntime(Context(ctx, Underlay{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			directCalls.Add(1)
			return nil, net.ErrClosed
		},
		ListenPacket: func(context.Context, string, string) (net.PacketConn, error) {
			directCalls.Add(1)
			return nil, net.ErrClosed
		},
	}), raw, "")
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	outbound, ok := client.box.Outbound().Outbound("vpn")
	if !ok {
		t.Fatal("selected proxy missing")
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		connection, err := tcp.Accept()
		if err != nil {
			return
		}
		defer connection.Close()
		io.Copy(connection, connection)
	}()
	go func() {
		buffer := make([]byte, 4096)
		length, address, err := udp.ReadFrom(buffer)
		if err == nil {
			udp.WriteTo(buffer[:length], address)
		}
	}()
	payload := []byte("selected DNS numeric target, not remote proxy DNS")
	target := M.Socksaddr{Fqdn: "vpn.fixture.test", Port: uint16(tcp.Addr().(*net.TCPAddr).Port)}
	connection, err := outbound.DialContext(ctx, "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	connection.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := connection.Write(payload); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(payload))
	if _, err := io.ReadFull(connection, reply); err != nil || !bytes.Equal(reply, payload) {
		t.Fatalf("selected domain TCP failed: %v", err)
	}
	target.Port = uint16(udp.LocalAddr().(*net.UDPAddr).Port)
	packet, err := outbound.ListenPacket(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	if room := N.CalculateFrontHeadroom(packet); room < 3+M.MaxSocksaddrLength {
		t.Fatalf("leased SOCKS packet lost framing headroom: %d", room)
	}
	if overhead := N.CalculateReaderOverhead(packet); overhead < 3+M.MaxSocksaddrLength {
		t.Fatalf("leased SOCKS packet lost reader overhead: %d", overhead)
	}
	packet.SetDeadline(time.Now().Add(3 * time.Second))
	packets := bufio.NewPacketConn(packet)
	request := buf.NewSize(4096)
	request.Resize(N.CalculateFrontHeadroom(packet), 0)
	request.Write(payload)
	if err := packets.WritePacket(request, target); err != nil {
		t.Fatal(err)
	}
	response := buf.NewSize(4096)
	defer response.Release()
	source, err := packets.ReadPacket(response)
	if err != nil || source != target || !bytes.Equal(response.Bytes(), payload) {
		t.Fatalf("selected domain UDP failed: source=%v error=%v", source, err)
	}
	target.Fqdn = "missing.fixture.test"
	if connection, err := outbound.DialContext(ctx, "tcp", target); err == nil {
		connection.Close()
		t.Fatal("unresolved domain accepted")
	}
	if directCalls.Load() != 0 {
		t.Fatal("selected proxy domain used DIRECT")
	}
}

// Real loopback SOCKS framing/auth and the shared signed probe path. This is
// not encrypted two-hop or installed-app acceptance.
func TestLocalSOCKSHealthRequiresAuthAndNeverUsesDirect(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	pair := "11223344-5566-7788-9900-aabbccddeeff"
	signer, err := twohophealth.NewSigner(pair, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{37}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() {
		for index := 0; index < 2; index++ {
			connection, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			func() {
				defer connection.Close()
				connection.SetDeadline(time.Now().Add(3 * time.Second))
				header := make([]byte, 2)
				if _, err = io.ReadFull(connection, header); err != nil {
					done <- err
					return
				}
				methods := make([]byte, int(header[1]))
				if _, err = io.ReadFull(connection, methods); err != nil {
					done <- err
					return
				}
				if header[0] != 5 || !bytes.Contains(methods, []byte{2}) {
					done <- net.ErrClosed
					return
				}
				connection.Write([]byte{5, 2})
				if _, err = io.ReadFull(connection, header); err != nil {
					done <- err
					return
				}
				user := make([]byte, int(header[1]))
				if _, err = io.ReadFull(connection, user); err != nil {
					done <- err
					return
				}
				size := []byte{0}
				if _, err = io.ReadFull(connection, size); err != nil {
					done <- err
					return
				}
				password := make([]byte, int(size[0]))
				if _, err = io.ReadFull(connection, password); err != nil {
					done <- err
					return
				}
				if string(user) != "session" || string(password) != "private" {
					connection.Write([]byte{1, 1})
					done <- nil
					return
				}
				connection.Write([]byte{1, 0})
				target := make([]byte, 10)
				if _, err = io.ReadFull(connection, target); err != nil {
					done <- err
					return
				}
				if !bytes.Equal(target, []byte{5, 1, 0, 1, 10, 202, 0, 1, 70, 161}) {
					done <- net.ErrClosed
					return
				}
				connection.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 1})
				request := make([]byte, 36)
				if _, err = io.ReadFull(connection, request); err != nil {
					done <- err
					return
				}
				response, err := signer.Response(request, true)
				if err == nil {
					_, err = connection.Write(response)
				}
				done <- err
			}()
		}
	}()
	var directCalls atomic.Int32
	for _, password := range []string{"private", "wrong"} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		config := TransportConfig{Type: "local-socks", LocalSOCKS: &LocalSOCKSConfig{
			Port: uint16(listener.Addr().(*net.TCPAddr).Port), Username: "session", Password: password,
		}}
		vpn, err := config.outbound()
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{
			"dns":       map[string]any{"servers": []any{map[string]any{"type": "hosts", "tag": "empty"}}, "final": "empty"},
			"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}, vpn},
			"route":     map[string]any{"final": "direct"},
		})
		host := Underlay{DialContext: func(context.Context, string, string) (net.Conn, error) {
			directCalls.Add(1)
			return nil, net.ErrClosed
		}, ListenPacket: (&net.ListenConfig{}).ListenPacket}
		runtime, err := StartRuntime(Context(ctx, host), raw, "")
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		request := bytes.Repeat([]byte{42}, 36)
		copy(request, "AMZC")
		response, err := runtime.ProbeTunnelHealth(ctx, netip.MustParseAddrPort("10.202.0.1:18081"), request)
		valid := err == nil && twohophealth.Verify(pair, signer.PublicKey(), request, response)
		runtime.Close()
		cancel()
		if valid != (password == "private") {
			t.Fatalf("unexpected SOCKS authentication outcome: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if directCalls.Load() != 0 {
		t.Fatal("selected SOCKS health used DIRECT")
	}
}
