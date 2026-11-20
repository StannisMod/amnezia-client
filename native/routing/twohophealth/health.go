// Package twohophealth serves the public, signed exit-readiness protocol.
// The private signing key never belongs in a device profile. This protocol is
// separate from the entry supervisor's administrative HMAC health checks.
package twohophealth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	RequestSize  = 36
	ResponseSize = 101
)

var pairPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

type Signer struct {
	pairID string
	key    ed25519.PrivateKey
}

func NewSigner(pairID string, key ed25519.PrivateKey) (*Signer, error) {
	if !pairPattern.MatchString(pairID) || strings.ReplaceAll(pairID, "-", "") == strings.Repeat("0", 32) {
		return nil, errors.New("invalid exit health identity")
	}
	if len(key) != ed25519.PrivateKeySize ||
		!bytes.Equal(key, ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])) {
		return nil, errors.New("invalid exit health signing key")
	}
	return &Signer{pairID: pairID, key: append(ed25519.PrivateKey(nil), key...)}, nil
}

func Message(pairID string, nonce []byte, ready bool) []byte {
	message := append([]byte("amnezia-two-hop-client-health-v1\x00"+pairID+"\x00"), nonce...)
	status := byte(0)
	if ready {
		status = 1
	}
	return append(message, status)
}

func (s *Signer) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.key[ed25519.SeedSize:]...)
}

func (s *Signer) Response(request []byte, ready bool) ([]byte, error) {
	if len(request) != RequestSize || !bytes.Equal(request[:4], []byte("AMZC")) {
		return nil, errors.New("invalid exit health request")
	}
	nonce := request[4:]
	message := Message(s.pairID, nonce, ready)
	response := append([]byte("AMZC"), nonce...)
	response = append(response, message[len(message)-1])
	return append(response, ed25519.Sign(s.key, message)...), nil
}

func Verify(pairID string, publicKey ed25519.PublicKey, request, response []byte) bool {
	return len(request) == RequestSize && len(response) == ResponseSize &&
		len(publicKey) == ed25519.PublicKeySize &&
		bytes.Equal(request[:4], []byte("AMZC")) && bytes.Equal(response[:4], request[:4]) &&
		bytes.Equal(response[4:36], request[4:]) && response[36] == 1 &&
		ed25519.Verify(publicKey, Message(pairID, request[4:], true), response[37:])
}

// ListenPrivate refuses public/loopback listeners. The deployment owner assigns
// a non-conflicting private /32 on the exit shared namespace and does not publish
// this port through Docker or the host firewall.
func ListenPrivate(address string) (net.Listener, error) {
	endpoint, err := netip.ParseAddrPort(address)
	if err != nil || !endpoint.Addr().Is4() || !endpoint.Addr().IsPrivate() || endpoint.Port() == 0 {
		return nil, errors.New("exit health requires an explicit private IPv4 listener")
	}
	return net.Listen("tcp4", endpoint.String())
}

// Serve owns listener until it returns. ready must read a bounded, expiring
// cached health result, not perform blocking network I/O. At most 32 requests
// are processed concurrently; slow/oversized requests cannot allocate unbounded
// memory or force an Internet check. No request or signing material is logged.
func (s *Signer) Serve(ctx context.Context, listener net.Listener, ready func() bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer listener.Close()
	go func() {
		<-ctx.Done()
		listener.Close()
	}()
	var workers sync.WaitGroup
	defer workers.Wait()
	limit := make(chan struct{}, 32)
	for {
		connection, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return errors.New("exit health listener failed")
		}
		select {
		case limit <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-limit }()
				defer connection.Close()
				if connection.SetDeadline(time.Now().Add(2*time.Second)) != nil {
					return
				}
				request := make([]byte, RequestSize)
				if _, err := io.ReadFull(connection, request); err != nil {
					return
				}
				response, err := s.Response(request, ctx.Err() == nil && ready())
				if err == nil {
					// A short write is a failed probe, never a readiness result.
					_, _ = io.Copy(connection, bytes.NewReader(response))
				}
			}()
		default:
			connection.Close()
		}
	}
}
