//go:build linux && !android

// Package desktop owns an OS packet tunnel inside the privileged Amnezia
// service's child process. It never runs beside a legacy AWG packet reader.
package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/StannisMod/amnezia-client/native/routing/dnspolicy"
	"github.com/StannisMod/amnezia-client/native/routing/engine"
	"github.com/StannisMod/amnezia-client/native/routing/mobile"
	"github.com/StannisMod/amnezia-client/native/routing/rules"
	"github.com/StannisMod/amnezia-client/native/routing/tunnel"
	"github.com/sagernet/netlink"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"golang.org/x/sys/unix"
)

const InterfaceName = "amnrouting0"
const routeTable = 20313
const rulePriority = 1 // after the kernel local table, before native policy
const socketMark = uint32(0x40000000)

type Session struct {
	nativeStats  func() (tunnel.Stats, error)
	closed       atomic.Bool
	core         *mobile.Session
	routes       []netlink.Route
	rules        []*netlink.Rule
	manageDNS    bool
	dns          *resolvedLink
	captureOwned bool
	source       *sourceMarker
	sourceError  error
	recovery     *underlayRecovery
	once         sync.Once
}

func command(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := exec.CommandContext(ctx, "resolvectl", args...).Run(); err != nil {
		return errors.New("systemd-resolved link configuration failed")
	}
	return nil
}

// preflight refuses reserved-route conflicts and mark policies that would be
// altered by our exemption bit. No existing OS rule or route is overwritten.
func preflight() error {
	if table, err := findCaptureTable(); err != nil {
		return err
	} else if table != nil {
		return errors.New("reserved packet marking table is occupied; explicit recovery is required")
	}
	if _, err := net.InterfaceByName(InterfaceName); err == nil {
		return errors.New("routing interface already exists")
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := netlink.RuleList(family)
		if err != nil {
			return errors.New("native policy routing inventory unavailable")
		}
		for _, r := range rules {
			if r.Priority == rulePriority || r.Table == routeTable {
				return errors.New("reserved routing rule is occupied; explicit recovery is required")
			}
			// The pinned netlink RuleList decoder restores Mark/Mask but does
			// not set MarkSet. A decoded mask still identifies a mark policy.
			if r.MarkSet || r.Mask >= 0 || r.Mark != 0 {
				mask := uint32(0xffffffff)
				if r.Mask >= 0 {
					mask = uint32(r.Mask)
				}
				if mask&(socketMark|captureMark) != 0 {
					return errors.New("native mark policy uses the reserved VPN exemption bit")
				}
			}
		}
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: routeTable}, netlink.RT_FILTER_TABLE)
		if err != nil || len(routes) != 0 {
			return errors.New("reserved routing table is occupied; explicit recovery is required")
		}
	}
	return nil
}

// Recover is invoked only by an explicit service stop/restart while holding
// the helper's exclusive ownership lock. Never flush an arbitrary route table.
func Recover() error {
	if _, err := net.InterfaceByName(InterfaceName); err == nil {
		return errors.New("cannot recover a live routing interface")
	}
	table, err := ownedCaptureTable()
	if err != nil {
		return err
	}
	var ownedRules []*netlink.Rule
	var ownedRoutes []netlink.Route
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := netlink.RuleList(family)
		if err != nil {
			return err
		}
		for _, r := range rules {
			if r.Table != routeTable && r.Priority != rulePriority {
				continue
			}
			legacy := r.Mark == socketMark && r.Invert && (r.IifName == "" || r.IifName == "lo")
			current := r.Mark == 0 && !r.Invert && r.IifName == "lo"
			marked := r.Mark == captureMark && r.Mask == int(captureMark) && !r.Invert && r.IifName == ""
			previous := r.Mask == int(socketMark) && (legacy || current)
			if r.Table != routeTable || r.Priority != rulePriority || (!previous && !marked) {
				return errors.New("refusing recovery of an unrecognized policy rule")
			}
			copy := r
			copy.MarkSet = true // encode the restored zero/nonzero mark on delete
			ownedRules = append(ownedRules, &copy)
		}
		routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: routeTable}, netlink.RT_FILTER_TABLE)
		if err != nil {
			return err
		}
		for _, r := range routes {
			prefix := 0
			if r.Dst != nil {
				prefix, _ = r.Dst.Mask.Size()
			}
			if r.Type != unix.RTN_BLACKHOLE || r.Priority != 32760 || r.Protocol != unix.RTPROT_STATIC || prefix != 0 {
				return errors.New("refusing recovery of an unrecognized routing entry")
			}
			// Kernel dumps omit RTA_DST for a default route, but this pinned
			// netlink encoder requires an explicit destination even on delete.
			if r.Dst == nil {
				destination := "0.0.0.0/0"
				if family == unix.AF_INET6 {
					destination = "::/0"
				}
				_, r.Dst, _ = net.ParseCIDR(destination)
			}
			ownedRoutes = append(ownedRoutes, r)
		}
	}
	if err := removeCaptureTable(table); err != nil {
		return err
	}
	for _, r := range ownedRules {
		if err := netlink.RuleDel(r); err != nil {
			return err
		}
	}
	for _, r := range ownedRoutes {
		if err := netlink.RouteDel(&r); err != nil {
			return err
		}
	}
	return nil
}

func Start(ctx context.Context, raw []byte, manageDNS bool) (*Session, error) {
	return start(ctx, raw, manageDNS, nil)
}

// StartNativeTunnel shares capture, DNS and rollback with in-process transports.
// The launcher must exempt the native child's outer sockets from capture before
// calling this entry point. The selected tunnel remains owned by that child.
func StartNativeTunnel(ctx context.Context, raw []byte, manageDNS bool, owner *OwnedTUN) (*Session, error) {
	var config engine.SessionConfig
	if err := json.Unmarshal(raw, &config); err != nil {
		return nil, errors.New("invalid native tunnel session")
	}
	transport, err := config.Transport()
	if err != nil || transport.Type != "native-tunnel" {
		return nil, errors.New("native tunnel session requires explicit transport")
	}
	if _, err := transport.Capabilities(); err != nil {
		return nil, err
	}
	sockets, err := owner.Sockets()
	if err != nil {
		return nil, err
	}
	session, err := start(ctx, raw, manageDNS, &sockets)
	if err != nil {
		return nil, err
	}
	session.nativeStats = owner.Stats
	return session, nil
}

func start(ctx context.Context, raw []byte, manageDNS bool, nativeTunnel *engine.Underlay) (*Session, error) {
	var effective engine.SessionConfig
	if err := json.Unmarshal(raw, &effective); err != nil {
		return nil, errors.New("invalid prepared routing session")
	}
	if err := preflight(); err != nil {
		return nil, err
	}
	if manageDNS {
		if err := command(ctx, "status"); err != nil {
			return nil, err
		}
	}
	s := &Session{manageDNS: manageDNS}
	underlay, err := linuxUnderlay("")
	if err != nil {
		return nil, err
	}
	hooks := mobile.Hooks{
		Underlay:             &underlay,
		NativeTunnel:         nativeTunnel,
		InitializeInterfaces: true,
		Protect:              func(fd int) error { return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(socketMark)) },
		Interfaces: func() ([]adapter.NetworkInterface, error) {
			rows, err := net.Interfaces()
			if err != nil {
				return nil, err
			}
			var result []adapter.NetworkInterface
			for _, row := range rows {
				addresses, err := row.Addrs()
				if err != nil {
					return nil, err
				}
				var prefixes []netip.Prefix
				for _, address := range addresses {
					p, err := netip.ParsePrefix(address.String())
					if err == nil {
						prefixes = append(prefixes, p)
					}
				}
				result = append(result, adapter.NetworkInterface{Interface: control.Interface{Index: row.Index, Name: row.Name, MTU: row.MTU, Flags: row.Flags, Addresses: prefixes}})
			}
			return result, nil
		},
		Open: func(opts *tun.Options) (tun.Tun, error) {
			opts.FileDescriptor = 0
			opts.Name = InterfaceName
			opts.AutoRoute = false
			opts.EXP_ExternalConfiguration = true // this owner installs only tracked OS state
			t, err := tun.New(*opts)
			if err != nil {
				return nil, errors.New("native TUN creation failed")
			}
			link, err := netlink.LinkByName(InterfaceName)
			if err != nil {
				t.Close()
				return nil, err
			}
			// Only our TUN needs loose reverse-path checking for proxied replies.
			// Existing physical-interface rp_filter policy is left untouched.
			if err = os.WriteFile("/proc/sys/net/ipv4/conf/"+InterfaceName+"/rp_filter", []byte("2"), 0600); err != nil {
				t.Close()
				return nil, errors.New("capture reverse-path configuration failed")
			}
			// Only our proxy-return packets receive captureMark in PREROUTING.
			// Include it in this TUN's reverse lookup so a missing physical
			// default route does not reject valid inner replies. Physical RPF
			// and global sysctls remain unchanged.
			if err = os.WriteFile("/proc/sys/net/ipv4/conf/"+InterfaceName+"/src_valid_mark", []byte("1"), 0600); err != nil {
				t.Close()
				return nil, errors.New("capture reverse-path configuration failed")
			}
			for _, p := range append(opts.Inet4Address, opts.Inet6Address...) {
				address, err := netlink.ParseAddr(p.String())
				if err != nil {
					t.Close()
					return nil, err
				}
				if err = netlink.AddrAdd(link, address); err != nil {
					t.Close()
					return nil, err
				}
			}
			return t, nil
		},
	}
	platform, err := mobile.New(-1, hooks)
	if err != nil {
		return nil, err
	}
	s.core, err = mobile.StartWithNetworkDNS(ctx, platform, raw)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()
	link, err := netlink.LinkByName(InterfaceName)
	if err != nil {
		return nil, err
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		// If the helper crashes, its kernel TUN disappears. The lower-priority
		prefix := "0.0.0.0/0"
		if family == unix.AF_INET6 {
			prefix = "::/0"
		}
		_, destination, _ := net.ParseCIDR(prefix)
		// blackhole stays in the owned table, so captured traffic fails closed.
		for _, route := range []netlink.Route{
			{Family: family, Dst: destination, Table: routeTable, Type: unix.RTN_BLACKHOLE, Priority: 32760, Protocol: unix.RTPROT_STATIC},
			{Family: family, Dst: destination, Table: routeTable, Type: unix.RTN_UNICAST, LinkIndex: link.Attrs().Index, Scope: netlink.SCOPE_LINK, Priority: 1, Protocol: unix.RTPROT_STATIC},
		} {
			if err := netlink.RouteAdd(&route); err != nil {
				return nil, fmt.Errorf("capture route installation failed (family %d, type %d): %w", family, route.Type, err)
			}
			s.routes = append(s.routes, route)
		}
		r := netlink.NewRule()
		r.Family = family
		// OUTPUT marks distinguish local capture from physical ingress/RPF lookups.
		r.Priority = rulePriority
		r.Table = routeTable
		// Only the private OUTPUT hook sets this bit; protected sockets bypass it.
		r.Mark = captureMark
		r.MarkSet = true
		r.Mask = int(captureMark)
		if family == unix.AF_INET6 {
			// IPv6 has no fib_validate_source rp_filter lookup. Keep its
			// initial local route through the TUN even on IPv4-only uplinks:
			// without any IPv6 route a packet cannot reach the OUTPUT hook.
			r.IifName = "lo"
			r.Mark = 0
			r.Mask = int(socketMark)
		}
		if err := netlink.RuleAdd(r); err != nil {
			return nil, errors.New("capture policy installation failed")
		}
		s.rules = append(s.rules, r)
	}
	// Install before managed DNS/capture become visible to applications. The
	// TCP connect hook marks before the kernel chooses its local source, while
	// protected backend sockets keep the native-route exemption.
	s.source, s.sourceError = attachStableTCPSource("/sys/fs/cgroup")
	if manageDNS {
		// A resolver/network outage retires DNS work, not the TCP owner.
		recovery := &networkDNSRecovery{nativeInventory: effective.DNS != nil && effective.DNS.NeedsNetwork(), fingerprint: effective.DNSNetworkFingerprint, suspend: s.core.SuspendNetworkDNS, reload: func(links []networkDNSLink) error { return s.core.ReloadNetworkDNS(linuxDNSSnapshot(links)) }}
		s.dns, err = startResolvedLinkWithRecovery(ctx, link.Attrs().Index, effective.DNSNetworkFingerprint, recovery)
		if err != nil {
			return nil, err
		}
	}
	if err := installCaptureMark(); err != nil {
		return nil, err
	}
	s.captureOwned = true
	stale := 15 * time.Second
	probeWait := 5 * time.Second
	if transport, e := effective.Transport(); e == nil && transport.AWG != nil {
		for _, name := range []string{"rekey_after_time", "reject_after_time"} {
			parts := strings.Split(transport.AWG.Parameters[name], "-")
			seconds, e := strconv.ParseInt(parts[len(parts)-1], 10, 64)
			baseline := int64(120)
			if name == "reject_after_time" {
				baseline = 180
			}
			if e == nil && seconds > baseline && seconds <= 86400 {
				if wait := time.Duration(seconds*2+30) * time.Second; wait > stale {
					stale = wait
				}
			}
		}
	}
	if transport, e := effective.Transport(); e == nil && transport.AWG != nil {
		parts := strings.Split(transport.AWG.Parameters["rekey_timeout"], "-")
		if seconds, e := strconv.ParseInt(parts[len(parts)-1], 10, 64); e == nil && seconds > 5 && seconds <= 86400 {
			probeWait = time.Duration(seconds) * time.Second
		}
	}
	var discover func(context.Context, netip.AddrPort) (netip.AddrPort, error)
	if effective.EndpointHost != "" {
		hostname, e := rules.NormalizeDomain(effective.EndpointHost)
		if e != nil || hostname != effective.EndpointHost {
			return nil, errors.New("invalid VPN endpoint hostname")
		}
		attempt := 0
		discover = func(ctx context.Context, current netip.AddrPort) (netip.AddrPort, error) {
			resolvers := []string{"1.1.1.1:53", "[2606:4700:4700::1111]:53", "8.8.8.8:53", "[2001:4860:4860::8888]:53"}
			start := attempt
			attempt++
			for i := 0; i < len(resolvers) && ctx.Err() == nil; i++ {
				resolver := netip.MustParseAddrPort(resolvers[(start+i)%len(resolvers)])
				if _, e := protectedRouteFingerprint(resolver); e != nil {
					continue
				}
				addresses, e := lookupEndpoint(ctx, hostname, underlay, resolver)
				if e != nil {
					continue
				}
				for n := 0; n < len(addresses) && ctx.Err() == nil; n++ {
					candidate := netip.AddrPortFrom(addresses[(n+start)%len(addresses)], current.Port())
					if candidate == current {
						continue
					}
					if _, e := protectedRouteFingerprint(candidate); e == nil {
						return candidate, nil
					}
				}
			}
			return netip.AddrPort{}, errors.New("VPN endpoint discovery unavailable")
		}
	}
	s.recovery = startUnderlayRecovery(ctx, effective.PeerEndpoint(), stale, probeWait, s.core.Stats, func() {
		if s.dns != nil {
			s.dns.networkChanged()
		} else {
			// --no-system-dns is confined to fixtures; explicit policies still
			// need fresh real caches after a route epoch changes.
			s.core.ReloadNetworkDNS(dnspolicy.NetworkSnapshot{})
		}
	}, s.core.ProbeUnderlay, s.core.RefreshUnderlay, discover)
	ok = true
	return s, nil
}

func (s *Session) Stats() (tunnel.Stats, error) {
	if s.closed.Load() {
		return tunnel.Stats{}, errors.New("VPN runtime closed")
	}
	if s.dns != nil {
		if err := s.dns.Err(); err != nil {
			return tunnel.Stats{}, err
		}
	}
	if s.nativeStats != nil {
		return s.nativeStats()
	}
	return s.core.Stats()
}
func (s *Session) CaptureID() string     { return InterfaceName }
func (s *Session) RevokeVPN()            { s.core.RevokeVPN() }
func (s *Session) StableTCPSource() bool { return s.source != nil }

func (s *Session) RefreshUnderlay(remote netip.AddrPort) error {
	if s.recovery != nil && remote.IsValid() && remote.Port() > 0 && remote.Addr().Zone() == "" && !remote.Addr().IsUnspecified() && !remote.Addr().IsMulticast() {
		s.recovery.hint(remote)
	}
	return s.core.RefreshUnderlay(remote)
}

func (s *Session) HintUnderlayNetwork() bool {
	if s.recovery == nil {
		return false
	}
	s.recovery.hint(netip.AddrPort{})
	return true
}
func (s *Session) RecoveryDiagnostics() map[string]uint64 {
	if s.recovery == nil {
		return nil
	}
	return s.recovery.diagnostics()
}

func (s *Session) Close() error {
	return s.close(false)
}

// Abort closes the engine/TUN but keeps the owned blackhole/rules after the
// service's command pipe disappears unexpectedly. Only an explicit recovery
// may release that state.
func (s *Session) Abort() error { return s.close(true) }

func (s *Session) close(preserve bool) error {
	var errs []error
	s.once.Do(func() {
		s.closed.Store(true)
		if s.recovery != nil {
			s.recovery.close()
		}
		if s.dns != nil {
			s.dns.Close()
		}
		if s.manageDNS {
			errs = append(errs, command(context.Background(), "revert", InterfaceName))
		}
		if s.core != nil {
			errs = append(errs, s.core.Close())
		}
		if s.source != nil {
			errs = append(errs, s.source.Close())
		}
		if preserve {
			return
		}
		if s.captureOwned {
			// Validate again in case an administrator changed our private table.
			table, err := ownedCaptureTable()
			if err != nil {
				errs = append(errs, err)
				return
			}
			if err = removeCaptureTable(table); err != nil {
				errs = append(errs, err)
				return
			}
		}
		// Do not remove native policies or flush shared tables. These exact
		// entries were added by this successful/partially-started session only.
		for i := len(s.rules) - 1; i >= 0; i-- {
			errs = append(errs, netlink.RuleDel(s.rules[i]))
		}
		for i := len(s.routes) - 1; i >= 0; i-- {
			err := netlink.RouteDel(&s.routes[i])
			if !errors.Is(err, unix.ESRCH) && !errors.Is(err, unix.ENODEV) {
				errs = append(errs, err)
			}
		}
	})
	return errors.Join(errs...)
}

func (s *Session) Diagnostics() engine.DiagnosticSnapshot { return s.core.Diagnostics() }
