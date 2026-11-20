package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/StannisMod/amnezia-client/native/routing/awg"
	"github.com/StannisMod/amnezia-client/native/routing/twohophealth"
)

// These are real encrypted loopback peers, not host TUN/Internet/two-hop matrix
// acceptance. The application routing default is intentionally DIRECT.
func TestTwoHopHealthBypassesDirectPolicyThroughBothTransports(t *testing.T) {
	for _, kind := range []string{"amneziawg", "amnezia-wireguard"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			aPrivate, aPublic := keys(t)
			bPrivate, bPublic := keys(t)
			reserved, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			aPort := uint16(reserved.LocalAddr().(*net.UDPAddr).Port)
			reserved.Close()
			parameters := map[string]string{"jc": "2", "jmin": "40", "jmax": "80",
				"s1": "16", "s2": "24", "h1": "1001", "h2": "1002", "h3": "1003", "h4": "1004"}
			if kind == "amnezia-wireguard" {
				parameters = nil
			}
			var listen net.ListenConfig
			peer, err := awg.New(ctx, awg.Config{
				Address: []netip.Addr{netip.MustParseAddr("10.77.0.2")}, PrivateKey: bPrivate, PublicKey: aPublic,
				Endpoint:   netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), aPort),
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.1/32")}, Parameters: parameters,
			}, listen.ListenPacket)
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			bPort, err := peer.LocalPort()
			if err != nil {
				t.Fatal(err)
			}
			server, err := peer.Net.ListenTCPAddrPort(netip.MustParseAddrPort("10.77.0.2:0"))
			if err != nil {
				t.Fatal(err)
			}
			endpoint := netip.MustParseAddrPort(server.Addr().String())
			signer, err := twohophealth.NewSigner("11223344-5566-7788-9900-aabbccddeeff",
				ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x37}, 32)))
			if err != nil {
				t.Fatal(err)
			}
			var ready atomic.Bool
			ready.Store(true)
			serverContext, stopServer := context.WithCancel(ctx)
			defer stopServer()
			serverDone := make(chan error, 1)
			go func() { serverDone <- signer.Serve(serverContext, server, ready.Load) }()
			vpn := map[string]any{
				"type": kind, "tag": "vpn", "address": []string{"10.77.0.1"},
				"private_key": aPrivate, "public_key": bPublic,
				"endpoint":    netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), bPort).String(),
				"listen_port": aPort, "allowed_ips": []string{"10.77.0.2/32"},
			}
			if parameters != nil {
				vpn["parameters"] = parameters
			}
			config, err := json.Marshal(map[string]any{
				"dns":       map[string]any{"servers": []any{map[string]any{"type": "hosts", "tag": "empty"}}, "final": "empty"},
				"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}, vpn},
				"route":     map[string]any{"final": "direct"},
			})
			if err != nil {
				t.Fatal(err)
			}
			var directCalls atomic.Int32
			underlay := Underlay{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					directCalls.Add(1)
					return nil, net.ErrClosed
				},
				ListenPacket: listen.ListenPacket,
			}
			runtime, err := StartRuntime(Context(ctx, underlay), config, "")
			if err != nil {
				t.Fatal(err)
			}
			defer runtime.Close()
			request := make([]byte, 36)
			copy(request, "AMZC")
			if _, err = rand.Read(request[4:]); err != nil {
				t.Fatal(err)
			}
			response, err := runtime.ProbeTunnelHealth(ctx, endpoint, request)
			if err != nil || !twohophealth.Verify("11223344-5566-7788-9900-aabbccddeeff",
				signer.PublicKey(), request, response) {
				t.Fatal("health did not use the encrypted VPN transport", err)
			}
			ready.Store(false)
			response, err = runtime.ProbeTunnelHealth(ctx, endpoint, request)
			if err != nil || twohophealth.Verify("11223344-5566-7788-9900-aabbccddeeff",
				signer.PublicKey(), request, response) {
				t.Fatal("unready signed exit was accepted", err)
			}
			stopServer()
			if err = <-serverDone; err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			if _, err = runtime.ProbeTunnelHealth(ctx, endpoint, request); err == nil {
				t.Fatal("missing health listener accepted")
			}
			if time.Since(started) > 3*time.Second {
				t.Fatal("unreachable probe exceeded its bounded deadline")
			}
			if directCalls.Load() != 0 {
				t.Fatal("health probe fell back to DIRECT")
			}
			runtime.Close()
			if _, err = runtime.ProbeTunnelHealth(ctx, endpoint, request); err == nil {
				t.Fatal("closed session accepted a probe")
			}
			for _, invalid := range []netip.AddrPort{
				netip.MustParseAddrPort("127.0.0.1:62001"),
				netip.MustParseAddrPort("192.0.2.1:62001"),
				netip.MustParseAddrPort("[fd00::1]:62001"),
			} {
				if _, err = runtime.ProbeTunnelHealth(ctx, invalid, request); err == nil {
					t.Fatal("invalid control destination accepted")
				}
			}
		})
	}
}
