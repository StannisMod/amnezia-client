package engine

import (
	"context"
	"errors"
	"sync"

	"github.com/StannisMod/amnezia-client/native/routing/tunnel"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing/service"
)

// Runtime owns engine workers for every transport. Native hosts separately own
// their capture descriptor and OS rollback, including on a failed StartRuntime.
type Runtime struct {
	box         *box.Box
	ctx         context.Context
	cancel      context.CancelFunc
	mu          sync.RWMutex
	once        sync.Once
	closeErr    error
	diagnostics *Diagnostics
	vpnLease    *vpnLease
}

func StartRuntime(ctx context.Context, compiled []byte, cachePath string) (*Runtime, error) {
	ctx, cancel := context.WithCancel(ctx)
	lease := newVPNLease(ctx)
	ctx = service.ContextWith[*vpnLease](ctx, lease)
	instance, err := NewWithCache(ctx, compiled, cachePath)
	if err != nil {
		cancel()
		return nil, errors.New("routing engine initialization failed")
	}
	diagnostics := new(Diagnostics)
	instance.Router().AppendTracker(diagnostics)
	if err = instance.Start(); err != nil {
		cancel()
		// The pinned Box.Start unwinds its own scope on failure.
		return nil, errors.New("routing engine startup failed")
	}
	return &Runtime{box: instance, ctx: ctx, cancel: cancel, diagnostics: diagnostics, vpnLease: lease}, nil
}

// RevokeVPN keeps DIRECT/classification alive and cannot be reversed in place.
func (s *Runtime) RevokeVPN() { s.vpnLease.revoke() }
func (s *Runtime) Stats() (tunnel.Stats, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ctx.Err() != nil {
		return tunnel.Stats{}, errors.New("VPN runtime closed")
	}
	out, ok := s.box.Outbound().Outbound("vpn")
	if !ok {
		return tunnel.Stats{}, errors.New("VPN outbound unavailable")
	}
	transport, ok := out.(tunnel.Statistics)
	if !ok {
		return tunnel.Stats{}, errors.New("VPN statistics unsupported")
	}
	return transport.Stats()
}
func (s *Runtime) Diagnostics() DiagnosticSnapshot { return s.diagnostics.Snapshot() }
func (s *Runtime) Close() error {
	s.once.Do(func() {
		s.cancel() // Cancels a health dial/read before waiting for its read lock.
		s.mu.Lock()
		defer s.mu.Unlock()
		s.closeErr = s.box.Close()
	})
	return s.closeErr
}
