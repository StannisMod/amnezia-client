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
)

func TestLocalSOCKSIsAuthenticatedLoopbackOnly(t *testing.T) {
	config := TransportConfig{Type: "local-socks", LocalSOCKS: &LocalSOCKSConfig{
		Port: 10820, Username: "session", Password: "private",
	}}
	value, err := config.outbound()
	if err != nil || value["server"] != "127.0.0.1" || value["tag"] != "vpn" ||
		value["type"] != "socks" {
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
