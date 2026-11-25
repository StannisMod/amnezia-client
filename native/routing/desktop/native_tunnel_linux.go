//go:build linux && !android

package desktop

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/StannisMod/amnezia-client/native/routing/engine"
	"github.com/StannisMod/amnezia-client/native/routing/tunnel"
	"github.com/sagernet/netlink"
)

// ProfileNativeTunnel deliberately does not parse private OpenVPN material.
// The service's existing native process owns it; this profile carries policies.
func ProfileNativeTunnel(raw []byte) (engine.SessionConfig, error) {
	return profileSession(raw, true, false)
}

// SnapshotServiceOwnedTUN rejects arbitrary PID selection at the private helper
// boundary. The transport and helper must be children of the same live service.
func SnapshotServiceOwnedTUN(pid int) (*OwnedTUN, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil || len(data) > 8192 {
		return nil, errors.New("native service child unavailable")
	}
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return nil, errors.New("invalid native service child")
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) < 2 || fields[1] != strconv.Itoa(os.Getppid()) || os.Getppid() <= 1 {
		return nil, errors.New("native tunnel is not a sibling service child")
	}
	owner, err := SnapshotOwnedTUN(pid)
	if err != nil {
		return nil, err
	}
	owner.parent = os.Getppid()
	if err := owner.check(); err != nil {
		return nil, err
	}
	return owner, nil
}

// OwnedTUN is a process-lifetime snapshot, not a user-supplied interface name.
// Only the privileged native launcher may supply its own child's PID.
// It does not open/read TUN packets or compete with the VPN process.
type OwnedTUN struct {
	pid       int
	start     string
	namespace string
	name      string
	index     int
	parent    int
}

type ownedConn struct {
	net.Conn
	owner *OwnedTUN
}

func (conn *ownedConn) Read(buffer []byte) (int, error) {
	if err := conn.owner.check(); err != nil {
		return 0, err
	}
	return conn.Conn.Read(buffer)
}

func (conn *ownedConn) Write(buffer []byte) (int, error) {
	if err := conn.owner.check(); err != nil {
		return 0, err
	}
	return conn.Conn.Write(buffer)
}

type ownedPacketConn struct {
	net.PacketConn
	owner *OwnedTUN
}

func (conn *ownedPacketConn) ReadFrom(buffer []byte) (int, net.Addr, error) {
	if err := conn.owner.check(); err != nil {
		return 0, nil, err
	}
	return conn.PacketConn.ReadFrom(buffer)
}

func (conn *ownedPacketConn) WriteTo(buffer []byte, address net.Addr) (int, error) {
	if err := conn.owner.check(); err != nil {
		return 0, err
	}
	return conn.PacketConn.WriteTo(buffer, address)
}

func processStart(pid int) (string, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil || len(data) > 8192 {
		return "", errors.New("native tunnel owner unavailable")
	}
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return "", errors.New("invalid native tunnel owner identity")
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) < 20 {
		return "", errors.New("invalid native tunnel owner identity")
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 || fields[0] == "Z" {
		return "", errors.New("invalid native tunnel owner lifetime")
	}
	return fields[19], nil
}

func ownedTUNName(pid int) (string, error) {
	base := "/proc/" + strconv.Itoa(pid)
	entries, err := os.ReadDir(base + "/fdinfo")
	if err != nil {
		return "", errors.New("native tunnel descriptors unavailable")
	}
	var name string
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(base, "fd", entry.Name()))
		if err != nil || target != "/dev/net/tun" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(base, "fdinfo", entry.Name()))
		if err != nil || len(data) > 8192 {
			return "", errors.New("native tunnel descriptor changed")
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 || fields[0] != "iff:" {
				continue
			}
			candidate := fields[1]
			if len(candidate) > 15 || candidate == "lo" || strings.ContainsAny(candidate, "/\x00") {
				return "", errors.New("invalid owned tunnel interface")
			}
			if name != "" && name != candidate {
				return "", errors.New("ambiguous native tunnel owner")
			}
			name = candidate
		}
	}
	if name == "" {
		return "", errors.New("native owner has no userspace TUN")
	}
	return name, nil
}

func SnapshotOwnedTUN(pid int) (*OwnedTUN, error) {
	if pid <= 0 {
		return nil, errors.New("invalid native tunnel owner PID")
	}
	start, err := processStart(pid)
	if err != nil {
		return nil, err
	}
	namespace, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/ns/net")
	local, localErr := os.Readlink("/proc/self/ns/net")
	if err != nil || localErr != nil || namespace != local {
		return nil, errors.New("native tunnel owner namespace mismatch")
	}
	name, err := ownedTUNName(pid)
	if err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Index <= 0 || iface.Flags&net.FlagUp == 0 {
		return nil, errors.New("native tunnel interface unavailable")
	}
	owner := &OwnedTUN{pid: pid, start: start, namespace: namespace, name: name, index: iface.Index}
	if err := owner.check(); err != nil {
		return nil, err
	}
	return owner, nil
}

func (owner *OwnedTUN) check() error {
	if owner == nil {
		return errors.New("missing native tunnel owner")
	}
	if owner.parent != 0 {
		data, err := os.ReadFile("/proc/" + strconv.Itoa(owner.pid) + "/stat")
		end := strings.LastIndexByte(string(data), ')')
		if err != nil || end < 0 || len(data) > 8192 || os.Getppid() != owner.parent {
			return errors.New("native service ownership changed")
		}
		fields := strings.Fields(string(data[end+1:]))
		if len(fields) < 2 || fields[1] != strconv.Itoa(owner.parent) {
			return errors.New("native service ownership changed")
		}
	}
	start, err := processStart(owner.pid)
	namespace, nsErr := os.Readlink("/proc/" + strconv.Itoa(owner.pid) + "/ns/net")
	local, localErr := os.Readlink("/proc/self/ns/net")
	if err != nil || nsErr != nil || localErr != nil || start != owner.start ||
		namespace != owner.namespace || namespace != local {
		return errors.New("native tunnel owner lifetime changed")
	}
	name, err := ownedTUNName(owner.pid)
	iface, ifaceErr := net.InterfaceByName(owner.name)
	if err != nil || ifaceErr != nil || name != owner.name || iface.Index != owner.index ||
		iface.Flags&net.FlagUp == 0 {
		return errors.New("native tunnel interface ownership changed")
	}
	return nil
}

// Stats reports kernel transport counters, never a fabricated WG handshake.
// Failure is also the helper's periodic owner-loss signal.
func (owner *OwnedTUN) Stats() (tunnel.Stats, error) {
	if err := owner.check(); err != nil {
		return tunnel.Stats{}, err
	}
	link, err := netlink.LinkByIndex(owner.index)
	if err != nil || link.Attrs().Statistics == nil {
		return tunnel.Stats{}, errors.New("native tunnel statistics unavailable")
	}
	stats := *link.Attrs().Statistics
	if err := owner.check(); err != nil {
		return tunnel.Stats{}, err
	}
	return tunnel.Stats{RXBytes: stats.RxBytes, TXBytes: stats.TxBytes}, nil
}

func (owner *OwnedTUN) source(ipv6 bool) (net.IP, error) {
	iface, err := net.InterfaceByName(owner.name)
	if err != nil {
		return nil, errors.New("native tunnel source unavailable")
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, errors.New("native tunnel addresses unavailable")
	}
	var selected netip.Addr
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil {
			continue
		}
		ip := prefix.Addr()
		if ip.Is6() != ipv6 || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() {
			continue
		}
		if selected.IsValid() && selected != ip {
			return nil, errors.New("ambiguous native tunnel source address")
		}
		selected = ip
	}
	if !selected.IsValid() {
		return nil, errors.New("native tunnel has no source for destination family")
	}
	return net.IP(selected.AsSlice()), nil
}

// Sockets reuses the desktop host's SO_MARK + SO_BINDTODEVICE helpers. Each
// allocation is authorized before and after creation; failures never use DIRECT.
// No hostname resolution is permitted here: the shared DNS router owns it.
func (owner *OwnedTUN) Sockets() (engine.Underlay, error) {
	if err := owner.check(); err != nil {
		return engine.Underlay{}, err
	}
	bound, err := linuxUnderlay(owner.name)
	if err != nil {
		return engine.Underlay{}, err
	}
	return engine.Underlay{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" && network != "tcp4" && network != "tcp6" &&
				network != "udp" && network != "udp4" && network != "udp6" {
				return nil, errors.New("unsupported native tunnel socket network")
			}
			target, err := netip.ParseAddrPort(address)
			if err != nil || target.Port() == 0 || target.Addr().Zone() != "" {
				return nil, errors.New("native tunnel requires a numeric destination")
			}
			if err := owner.check(); err != nil {
				return nil, err
			}
			source, err := owner.source(target.Addr().Is6())
			if err != nil {
				return nil, err
			}
			var local net.Addr = &net.TCPAddr{IP: source}
			if strings.HasPrefix(network, "udp") {
				local = &net.UDPAddr{IP: source}
			}
			dial := net.Dialer{Control: linuxSocketControl(owner.name), LocalAddr: local}
			conn, err := dial.DialContext(ctx, network, address)
			if err != nil {
				return nil, errors.New("native tunnel destination unavailable")
			}
			if err := owner.check(); err != nil {
				conn.Close()
				return nil, err
			}
			return &ownedConn{Conn: conn, owner: owner}, nil
		},
		ListenPacket: func(ctx context.Context, network, address string) (net.PacketConn, error) {
			local, err := netip.ParseAddrPort(address)
			if err != nil || !local.Addr().IsUnspecified() || local.Port() != 0 ||
				(network != "udp" && network != "udp4" && network != "udp6") {
				return nil, errors.New("native tunnel requires an ephemeral UDP socket")
			}
			if err := owner.check(); err != nil {
				return nil, err
			}
			source, err := owner.source(local.Addr().Is6())
			if err != nil {
				return nil, err
			}
			conn, err := bound.ListenPacket(ctx, network, net.JoinHostPort(source.String(), "0"))
			if err != nil {
				return nil, errors.New("native tunnel UDP socket unavailable")
			}
			if err := owner.check(); err != nil {
				conn.Close()
				return nil, err
			}
			return &ownedPacketConn{PacketConn: conn, owner: owner}, nil
		},
	}, nil
}
