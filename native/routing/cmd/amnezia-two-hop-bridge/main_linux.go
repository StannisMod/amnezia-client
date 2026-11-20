//go:build linux && !android

package main

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/StannisMod/amnezia-client/native/routing/serverbridge"
)

func main() {
	name := flag.String("interface", "hop0", "private transit TUN interface")
	address := flag.String("address", "", "non-conflicting private IPv4 transit prefix")
	mtu := flag.Uint("mtu", 1420, "transit MTU")
	port := flag.Uint("socks-port", 10820, "loopback hop-client SOCKS5 port")
	flag.Parse()
	prefix, err := netip.ParsePrefix(*address)
	if err != nil || *mtu > 1500 || *port > 65535 || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "invalid server bridge options")
		os.Exit(2)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	instance, err := serverbridge.New(ctx, serverbridge.Config{
		Interface: *name, Address: prefix, MTU: uint32(*mtu), SOCKSPort: uint16(*port),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "server bridge initialization failed")
		os.Exit(1)
	}
	if err = instance.Start(); err != nil {
		// This fixed bridge config contains no credentials or user destinations.
		// Startup errors identify missing TUN support/capabilities to the owner.
		fmt.Fprintln(os.Stderr, "server bridge startup failed:", err)
		os.Exit(1)
	}
	// Interface readiness is not proof of tunnel/Internet health. Admission is
	// controlled separately by the namespace supervisor's expiring health lease.
	fmt.Println("amnezia_two_hop_bridge=started")
	<-ctx.Done()
	if err = instance.Close(); err != nil {
		fmt.Fprintln(os.Stderr, "server bridge shutdown failed")
		os.Exit(1)
	}
}
