//go:build linux && !android

package desktop

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/StannisMod/amnezia-client/native/routing/engine"
	"github.com/StannisMod/amnezia-client/native/routing/rules"
	"golang.org/x/sys/unix"
)

func TestRealOwnedTUNSocketProvider(t *testing.T) {
	value := os.Getenv("AMNEZIA_NATIVE_TUN_TEST_PID")
	if value == "" {
		t.Skip("isolated owned OpenVPN provider fixture only")
	}
	if os.Getenv("AMNEZIA_DISPOSABLE_NETWORK_TEST") != "1" {
		t.Fatal("disposable namespace required")
	}
	pid, err := strconv.Atoi(value)
	if err != nil {
		t.Fatal("invalid fixture owner")
	}
	var owner *OwnedTUN
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		owner, err = SnapshotServiceOwnedTUN(pid)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	sockets, err := owner.Sockets()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := sockets.DialContext(ctx, "tcp4", "10.202.0.1:18081")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	raw, err := conn.(*ownedConn).Conn.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.Control(func(fd uintptr) {
		name, err := unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		if err != nil || name != "probe0" {
			t.Errorf("kernel binding not selected TUN: %q %v", name, err)
		}
		mark, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
		if err != nil || uint32(mark) != socketMark {
			t.Errorf("capture exemption missing: %v", err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	request := append([]byte("AMZC"), nonce...)
	conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
	response := make([]byte, 101)
	if _, err := io.ReadFull(conn, response); err != nil {
		t.Fatal(err)
	}
	pin, err := base64.StdEncoding.DecodeString(os.Getenv("AMNEZIA_OPENVPN_PROBE_TEST_PIN"))
	if err != nil || len(pin) != ed25519.PublicKeySize {
		t.Fatal("invalid fixture pin")
	}
	message := append([]byte("amnezia-two-hop-client-health-v1\x0011223344-5566-7788-9900-aabbccddeeff\x00"), nonce...)
	message = append(message, 1)
	if !ed25519.Verify(pin, message, response[37:]) {
		t.Fatal("native TUN signed response invalid")
	}
	packet, err := sockets.ListenPacket(ctx, "udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	packet.SetDeadline(time.Now().Add(time.Second))
	target := &net.UDPAddr{IP: net.ParseIP("10.202.0.1"), Port: 18082}
	if _, err := packet.WriteTo(nonce, target); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 64)
	n, _, err := packet.ReadFrom(reply)
	if err != nil || string(reply[:n]) != string(nonce) {
		t.Fatal("native TUN UDP exchange failed")
	}
	if _, err := sockets.DialContext(ctx, "tcp", "host.test:18081"); err == nil {
		t.Fatal("socket provider accepted implicit DNS")
	}
	if err := exec.Command("ip", "route", "replace", "10.202.0.1/32", "via", "192.0.2.100", "dev", "eth0").Run(); err != nil {
		t.Fatal(err)
	}
	testSocket, err := sockets.DialContext(ctx, "tcp4", "10.202.0.1:18084")
	if err != nil {
		t.Fatal("owned socket with competing DIRECT route:", err)
	}
	testSocket.Close()
	config := engine.SessionConfig{
		VPN:      &engine.TransportConfig{Type: "native-tunnel", NativeTunnel: true},
		Resolver: netip.MustParseAddrPort("192.0.2.100:53"), ResolverAction: rules.VPN,
		Rules: rules.Config{Version: 2, Default: rules.Direct, Rules: []rules.Rule{
			{Kind: rules.CIDR, Value: "10.202.0.1/32", Action: rules.VPN, Network: "udp", Ports: "18082"},
			{Kind: rules.CIDR, Value: "10.202.0.1/32", Action: rules.VPN, Network: "tcp", Ports: "18084"},
		}},
	}
	profile, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	capture, err := StartNativeTunnel(ctx, profile, false, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Close()
	identityMismatch := errors.New("flow source identity mismatch")
	flow := func(network string, port int, expected string) error {
		connection, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network,
			net.JoinHostPort("10.202.0.1", strconv.Itoa(port)))
		if err != nil {
			return err
		}
		defer connection.Close()
		connection.SetDeadline(time.Now().Add(time.Second))
		challenge := append([]byte("AMZF"), make([]byte, 32)...)
		if _, err := rand.Read(challenge[4:]); err != nil {
			return err
		}
		if _, err := connection.Write(challenge); err != nil {
			return err
		}
		expectedReply := append(challenge, []byte("|"+expected)...)
		reply := make([]byte, len(expectedReply))
		if n, err := io.ReadFull(connection, reply); err != nil {
			if n > 0 {
				return identityMismatch
			}
			return err
		}
		if string(reply) != string(expectedReply) {
			return identityMismatch
		}
		return nil
	}
	checkFlows := func(vpn bool) {
		t.Helper()
		for _, selected := range []struct {
			network string
			port    int
		}{{"udp", 18082}, {"tcp", 18084}} {
			err := flow(selected.network, selected.port, "10.201.0.2")
			if vpn && err != nil {
				counts := capture.core.Diagnostics()
				t.Logf("capture choices VPN=%d DIRECT=%d network=%s", counts.VPN, counts.Direct, counts.LastNetwork)
				t.Fatalf("selected %s flow: %v", selected.network, err)
			}
			if !vpn && (err == nil || errors.Is(err, identityMismatch)) {
				t.Fatal("selected flow returned data after tunnel loss")
			}
		}
		for _, direct := range []struct {
			network string
			port    int
		}{{"udp", 18083}, {"tcp", 18085}} {
			if err := flow(direct.network, direct.port, "192.0.2.2"); err != nil {
				t.Fatalf("DIRECT %s flow: %v", direct.network, err)
			}
		}
	}
	checkFlows(true)
	stats, err := owner.Stats()
	if err != nil || stats.RXBytes == 0 || stats.TXBytes == 0 || stats.LastHandshake != 0 {
		t.Fatalf("native kernel counters/handshake invalid: %+v %v", stats, err)
	}
	if err := exec.Command("ip", "link", "set", "probe0", "down").Run(); err != nil {
		t.Fatal(err)
	}
	direct, err := (&net.Dialer{}).DialContext(ctx, "tcp4", "10.202.0.1:18081")
	if err != nil {
		t.Fatal("DIRECT decoy unavailable", err)
	}
	direct.Close()
	if _, err := sockets.DialContext(ctx, "tcp4", "10.202.0.1:18081"); err == nil {
		t.Fatal("lost native tunnel fell back to DIRECT")
	}
	if _, err := sockets.ListenPacket(ctx, "udp4", "0.0.0.0:0"); err == nil {
		t.Fatal("lost native tunnel allocated UDP")
	}
	if _, err := owner.Stats(); err == nil {
		t.Fatal("native statistics concealed ownership loss")
	}
	if _, err := packet.WriteTo(nonce, target); err == nil {
		t.Fatal("previously allocated UDP socket ignored lost ownership")
	}
	checkFlows(false)
	if err := exec.Command("ip", "link", "set", "probe0", "up").Run(); err != nil {
		t.Fatal(err)
	}
	checkFlows(true)
	if err := capture.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := capture.Stats(); err == nil {
		t.Fatal("closed capture still reported a live native session")
	}
	if _, err := net.InterfaceByName(InterfaceName); err == nil {
		t.Fatal("capture interface remained after removal")
	}
	if err := unix.Kill(pid, unix.SIGTERM); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := owner.Sockets(); err != nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := owner.Sockets(); err == nil {
		t.Fatal("stale native tunnel owner accepted")
	}
}
