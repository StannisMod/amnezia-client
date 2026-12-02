package engine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// ProbeTunnelHealth exchanges a single fixed two-hop health challenge through
// the selected VPN outbound itself. It deliberately bypasses application/site
// rules, FakeIP, host DNS and DIRECT. It does not decide readiness: the common
// client gate must verify the pinned exit signature and session/request nonce.
func (s *Runtime) ProbeTunnelHealth(ctx context.Context, address netip.AddrPort, request []byte) ([]byte, error) {
	if !address.IsValid() || !address.Addr().Is4() || !address.Addr().IsPrivate() || address.Port() == 0 ||
		len(request) != 36 || !bytes.Equal(request[:4], []byte("AMZC")) {
		return nil, errors.New("invalid VPN health request")
	}
	ctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	stopRuntimeCancel := context.AfterFunc(s.ctx, cancel)
	defer stopRuntimeCancel()
	s.lifecycle.Lock()
	defer s.lifecycle.Unlock()
	if s.closed || ctx.Err() != nil || s.ctx.Err() != nil {
		return nil, errors.New("VPN health exchange cancelled")
	}
	out, ok := s.box.Outbound().Outbound("vpn")
	if !ok {
		return nil, errors.New("VPN health transport unavailable")
	}
	connection, err := out.DialContext(ctx, "tcp", M.Socksaddr{Addr: address.Addr(), Port: address.Port()})
	if err != nil {
		return nil, errors.New("VPN health dial failed")
	}
	defer connection.Close()
	stopRead := context.AfterFunc(ctx, func() { connection.Close() })
	defer stopRead()
	deadline, _ := ctx.Deadline()
	if connection.SetDeadline(deadline) != nil {
		return nil, errors.New("VPN health deadline failed")
	}
	if _, err = io.Copy(connection, bytes.NewReader(request)); err != nil {
		return nil, errors.New("VPN health write failed")
	}
	response := make([]byte, 101)
	if _, err = io.ReadFull(connection, response); err != nil || ctx.Err() != nil {
		return nil, errors.New("VPN health response failed")
	}
	return response, nil
}
