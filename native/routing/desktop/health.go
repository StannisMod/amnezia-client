//go:build (linux && !android) || windows

package desktop

import (
	"context"
	"net/netip"
)

func (s *Session) ProbeTunnelHealth(ctx context.Context, address netip.AddrPort, request []byte) ([]byte, error) {
	return s.core.ProbeTunnelHealth(ctx, address, request)
}
