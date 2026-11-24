//go:build (linux && !android) || windows

// amnezia-routing is a private child of the privileged desktop service.
// Credentials arrive on stdin, never in command lines or configuration files.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/StannisMod/amnezia-client/native/routing/desktop"
)

func main() {
	noDNS := flag.Bool("no-system-dns", false, "isolated namespace test only: caller supplies resolver configuration")
	recoverOnly := flag.Bool("recover", false, "explicit recovery of recognized fail-closed state after a child crash")
	cacheDir := flag.String("cache-dir", desktop.DefaultCacheDir(), "private service cache directory")
	ownerPID := flag.Int("native-owner-pid", 0, "Linux service-owned native transport sibling; never a profile field")
	flag.Parse()
	lock, err := desktop.PreparePrivateCache(*cacheDir)
	if err != nil {
		os.Exit(1)
	}
	defer lock.Close()
	if *recoverOnly {
		if err := desktop.Recover(); err != nil {
			fmt.Fprintln(os.Stderr, "routing recovery failed:", err)
			os.Exit(1)
		}
		return
	}
	input := bufio.NewScanner(os.Stdin)
	input.Buffer(make([]byte, 4096), 4<<20)
	var output sync.Mutex
	write := func(value any) { output.Lock(); defer output.Unlock(); json.NewEncoder(os.Stdout).Encode(value) }
	stage := "profile"
	fail := func(message string) { write(map[string]any{"type": "error", "message": message, "stage": stage}) }
	if !input.Scan() {
		fail("missing routing profile")
		return
	}
	config, err := profileSession(input.Bytes(), *ownerPID)
	if err != nil {
		fail(err.Error())
		return
	}
	stage = "resolver"
	if err := desktop.PrepareResolver(&config); err != nil {
		fail(err.Error())
		return
	}
	rawConfig, _ := json.Marshal(config)
	var sessionConfig map[string]any
	json.Unmarshal(rawConfig, &sessionConfig)
	sessionConfig["cache_path"] = filepath.Join(*cacheDir, "fakeip-v1.db")
	rawConfig, _ = json.Marshal(sessionConfig)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	stage = "session"
	session, statsSnapshot, err := startSession(ctx, rawConfig, !*noDNS, *ownerPID)
	if err != nil {
		fail(err.Error())
		return
	}
	defer session.Close()
	write(map[string]any{"type": "ready", "interface": desktop.InterfaceName, "capture_id": session.CaptureID()})
	commands := make(chan string)
	go func() {
		defer close(commands)
		for input.Scan() {
			commands <- input.Text()
		}
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	connected := false
	probes := make(chan struct{}, 4)
	for {
		select {
		case <-ctx.Done():
			session.Abort()
			return
		case command, ok := <-commands:
			if !ok {
				session.Abort()
				return
			}
			if command == "stop" {
				return
			}
			if len(command) <= 1024 {
				var probe struct {
					Type    string `json:"type"`
					ID      string `json:"id"`
					Address string `json:"address"`
					Port    uint16 `json:"port"`
					Request []byte `json:"request"`
				}
				decoder := json.NewDecoder(bytes.NewBufferString(command))
				decoder.DisallowUnknownFields()
				if decoder.Decode(&probe) == nil && decoder.Decode(new(any)) == io.EOF &&
					probe.Type == "health_probe" && len(probe.ID) == 36 {
					address, err := netip.ParseAddr(probe.Address)
					if err != nil || !address.Is4() || !address.IsPrivate() || probe.Port == 0 ||
						len(probe.Request) != 36 || !bytes.Equal(probe.Request[:4], []byte("AMZC")) {
						write(map[string]any{"type": "health_response", "id": probe.ID, "response": []byte{}})
						continue
					}
					select {
					case probes <- struct{}{}:
						go func() {
							defer func() { <-probes }()
							packet, probeErr := session.ProbeTunnelHealth(ctx, netip.AddrPortFrom(address, probe.Port), probe.Request)
							category := ""
							if probeErr != nil {
								// The engine returns fixed categories, never endpoint or profile data.
								category = probeErr.Error()
							}
							write(map[string]any{"type": "health_response", "id": probe.ID, "response": packet, "category": category})
						}()
					default:
						write(map[string]any{"type": "health_response", "id": probe.ID, "response": []byte{}})
					}
				}
			}
		case <-ticker.C:
			stats, err := statsSnapshot()
			if err != nil {
				fail("routing statistics unavailable")
				session.Abort()
				return
			}
			// Native process readiness is not an authenticated two-hop result.
			// The client must still complete its pinned signed path probe before
			// publishing Connected. Never invent a native WG handshake timestamp.
			if !connected && (stats.LastHandshake > 0 || *ownerPID != 0) {
				connected = true
				write(map[string]any{"type": "connected", "pubkey": config.PeerPublicKey()})
			}
			status := map[string]any{"type": "status", "routing": session.Diagnostics(), "connected": connected, "rxBytes": stats.RXBytes, "txBytes": stats.TXBytes, "lastHandshakeMs": stats.LastHandshake * 1000}
			if *ownerPID == 0 {
				status["deviceIpv4Address"] = "172.19.0.1"
				status["serverIpv4Gateway"] = "172.19.0.2"
			}
			// Native addresses/gateway belong to OpenVPN's management state;
			// never publish the unrelated in-process WG netstack addresses.
			write(status)
		}
	}
}
