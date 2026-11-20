//go:build linux && !android

// Package serverbridge provides only the TUN -> loopback SOCKS5 adapter used by
// a server-side second hop. It does not reuse or change device routing policy.
package serverbridge

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	boxservice "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/hosts"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/tun"
	SJ "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

type Config struct {
	Interface string
	Address   netip.Prefix
	MTU       uint32
	SOCKSPort uint16
}

var interfaceName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,14}$`)

func (c Config) Validate() error {
	if !interfaceName.MatchString(c.Interface) || c.Interface == "lo" {
		return errors.New("invalid bridge interface")
	}
	if !c.Address.IsValid() || !c.Address.Addr().Is4() || !c.Address.Addr().IsPrivate() ||
		c.Address.Bits() < 24 || c.Address.Bits() > 30 {
		return errors.New("bridge requires a private IPv4 transit prefix")
	}
	if c.MTU < 576 || c.MTU > 1500 || c.SOCKSPort == 0 {
		return errors.New("invalid bridge MTU or loopback SOCKS port")
	}
	return nil
}

func (c Config) Compile() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{
		"log": map[string]any{"disabled": true},
		"inbounds": []any{map[string]any{
			"type": "tun", "tag": "transit", "interface_name": c.Interface,
			"address": []string{c.Address.String()}, "mtu": c.MTU,
			"auto_route": false, "auto_redirect": false, "dns_mode": "disabled", "stack": "gvisor",
		}},
		"outbounds": []any{map[string]any{
			"type": "socks", "tag": "hop-client", "server": "127.0.0.1",
			"server_port": c.SOCKSPort, "version": "5",
		}},
		"route": map[string]any{"final": "hop-client"},
		// TUN delivers IP destinations and forwards ordinary DNS as UDP/TCP.
		// A non-network empty hosts resolver prevents the SDK from creating
		// its implicit host-local DNS fallback during startup.
		"dns": map[string]any{
			"servers": []any{map[string]any{"type": "hosts", "tag": "no-local-dns"}},
			"final":   "no-local-dns",
		},
	})
}

// New has no direct outbound registry, arbitrary raw configuration, network-DNS
// fallback or OS auto-routing. The namespace owner installs fail-closed routes
// before allowing any entry listener to accept users.
func New(ctx context.Context, config Config) (*box.Box, error) {
	raw, err := config.Compile()
	if err != nil {
		return nil, err
	}
	ctx = service.ContextWithDefaultRegistry(ctx)
	in := inbound.NewRegistry()
	tun.RegisterInbound(in)
	out := outbound.NewRegistry()
	outbound.Register[option.SOCKSOutboundOptions](out, "socks", newLoopbackSOCKS)
	dnsRegistry := dns.NewTransportRegistry()
	hosts.RegisterTransport(dnsRegistry)
	ctx = box.Context(ctx, in, out, endpoint.NewRegistry(), dnsRegistry,
		boxservice.NewRegistry(), certificate.NewRegistry())
	var options option.Options
	if err := SJ.UnmarshalContext(ctx, raw, &options); err != nil {
		return nil, errors.New("invalid server bridge configuration")
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return nil, errors.New("server bridge initialization failed")
	}
	return instance, nil
}
