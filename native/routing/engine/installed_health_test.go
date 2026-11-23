package engine

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/StannisMod/amnezia-client/native/routing/twohophealth"
)

// Opt-in installed peer acceptance. Never print private configuration or errors
// that may contain its contents. Ordinary tests have no external dependency.
func TestInstalledTwoHopHealthUsesSelectedCore(t *testing.T) {
	path := os.Getenv("AMNEZIA_INSTALLED_CORE_PROFILE")
	if path == "" {
		t.Skip("explicit disposable installed peer required")
	}
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 131072 {
		t.Fatal("private core fixture unavailable")
	}
	var fixture struct {
		Config  json.RawMessage `json:"config"`
		Pair    string          `json:"pair"`
		Address string          `json:"address"`
		Pin     string          `json:"pin"`
	}
	if json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("invalid core fixture")
	}
	pin, err := base64.StdEncoding.DecodeString(fixture.Pin)
	if err != nil || len(pin) != 32 {
		t.Fatal("invalid public pin")
	}
	address, err := netip.ParseAddrPort(fixture.Address)
	if err != nil {
		t.Fatal("invalid health address")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var directCalls atomic.Int32
	var listen net.ListenConfig
	runtime, err := StartRuntime(Context(ctx, Underlay{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			directCalls.Add(1)
			return nil, net.ErrClosed
		},
		ListenPacket: listen.ListenPacket,
	}), fixture.Config, "")
	if err != nil {
		t.Fatal("installed core startup failed")
	}
	defer runtime.Close()
	expectReady := os.Getenv("AMNEZIA_INSTALLED_CORE_READY") == "1"
	accepted := false
	for attempt := 0; attempt < 5; attempt++ {
		request := make([]byte, 36)
		copy(request, "AMZC")
		if _, err := rand.Read(request[4:]); err != nil {
			t.Fatal("challenge creation failed")
		}
		response, probeErr := runtime.ProbeTunnelHealth(ctx, address, request)
		accepted = probeErr == nil && twohophealth.Verify(fixture.Pair, pin, request, response)
		if accepted || !expectReady {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if accepted != expectReady {
		t.Fatal("installed core readiness mismatch")
	}
	if directCalls.Load() != 0 {
		t.Fatal("installed health probe attempted DIRECT")
	}
}
