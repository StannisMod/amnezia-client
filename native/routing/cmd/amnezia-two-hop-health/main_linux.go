//go:build linux && !android

// Private exit-side responder. Only a configuration path is passed in argv;
// all administrative/signing keys remain in an owner-only file.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/StannisMod/amnezia-client/native/routing/twohophealth"
)

type config struct {
	Version    int      `json:"version"`
	PairID     string   `json:"pairId"`
	Address    string   `json:"address"`
	AdminPort  uint16   `json:"adminPort"`
	ClientPort uint16   `json:"clientPort"`
	AdminKey   string   `json:"adminKey"`
	SigningKey string   `json:"signingKey"`
	Resolvers  []string `json:"resolvers"`
}

func load(path string) (config, error) {
	var value config
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return value, errors.New("private health configuration unavailable")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 ||
		info.Size() > 16384 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return value, errors.New("unsafe private health configuration")
	}
	decoder := json.NewDecoder(io.LimitReader(file, 16385))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF ||
		value.Version != 1 || value.AdminPort == 0 || value.ClientPort == 0 ||
		value.AdminPort == value.ClientPort || len(value.Resolvers) < 1 || len(value.Resolvers) > 4 {
		return value, errors.New("invalid health configuration")
	}
	address, err := netip.ParseAddr(value.Address)
	if err != nil || !address.Is4() || !address.IsPrivate() || address.String() != value.Address {
		return value, errors.New("health requires a private exit address")
	}
	return value, nil
}

type cachedReadiness struct {
	mu      sync.RWMutex
	ready   bool
	checked time.Time
}

func (s *cachedReadiness) current() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ready && time.Since(s.checked) < 5*time.Second
}

func (s *cachedReadiness) update(ready bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ready, s.checked = ready, time.Now()
}

func secret(encoded string, size int) ([]byte, error) {
	value, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(value) != size || base64.StdEncoding.EncodeToString(value) != encoded {
		return nil, errors.New("invalid private health key")
	}
	return value, nil
}

func serve(ctx context.Context, config config) error {
	adminKey, err := secret(config.AdminKey, 32)
	if err != nil {
		return err
	}
	signingKey, err := secret(config.SigningKey, ed25519.PrivateKeySize)
	if err != nil {
		return err
	}
	signer, err := twohophealth.NewSigner(config.PairID, ed25519.PrivateKey(signingKey))
	if err != nil {
		return errors.New("invalid exit signing identity")
	}
	var resolvers []netip.Addr
	for _, host := range config.Resolvers {
		address, err := netip.ParseAddr(host)
		if err != nil || !address.Is4() || address.IsUnspecified() || address.IsMulticast() {
			return errors.New("invalid exit readiness resolver")
		}
		resolvers = append(resolvers, address)
	}
	tcp, err := twohophealth.ListenPrivate(net.JoinHostPort(config.Address, fmt.Sprint(config.ClientPort)))
	if err != nil {
		return errors.New("private client health listener failed")
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", net.JoinHostPort(config.Address, fmt.Sprint(config.AdminPort)))
	if err != nil {
		return errors.New("private administrative health listener failed")
	}
	defer udp.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	readiness := new(cachedReadiness)
	go func() {
		for {
			check, stop := context.WithTimeout(ctx, 4*time.Second)
			ready := twohophealth.CheckEgress(check, resolvers)
			stop()
			readiness.update(ready)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
		}
	}()
	go func() {
		<-ctx.Done()
		udp.Close()
	}()
	go func() {
		// A fixed buffer rejects oversized datagrams without allocating on their
		// claimed length. Unauthenticated packets never trigger an egress check.
		packet := make([]byte, 128)
		for {
			size, peer, err := udp.ReadFrom(packet)
			if err != nil {
				cancel()
				return
			}
			response, err := twohophealth.AdminResponse(config.PairID, adminKey, packet[:size], readiness.current())
			if err == nil {
				_, _ = udp.WriteTo(response, peer)
			}
		}
	}()
	fmt.Println("amnezia_two_hop_health=started")
	return signer.Serve(ctx, tcp, readiness.current)
}

func main() {
	path := flag.String("config", "", "owner-only exit health configuration")
	identityPath := flag.String("initialize-identity", "", "owner-only durable pair identity path")
	pairID := flag.String("pair-id", "", "canonical identity initialization pair UUID")
	flag.Parse()
	if *identityPath != "" {
		if *path != "" || *pairID == "" || flag.NArg() != 0 || os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "private exit identity initialization required")
			os.Exit(2)
		}
		identity, err := twohophealth.LoadOrCreateIdentity(*identityPath, *pairID)
		if err == nil {
			var public twohophealth.PublicIdentity
			public, err = identity.Public()
			if err == nil {
				err = json.NewEncoder(os.Stdout).Encode(public)
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "exit identity initialization failed")
			os.Exit(1)
		}
		return
	}
	if *path == "" || *pairID != "" || flag.NArg() != 0 || os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "private exit health configuration required")
		os.Exit(2)
	}
	value, err := load(*path)
	if err == nil {
		ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer cancel()
		err = serve(ctx, value)
	}
	if err != nil {
		// Never forward native config, decoder errors or key material.
		fmt.Fprintln(os.Stderr, "exit health service failed")
		os.Exit(1)
	}
}
