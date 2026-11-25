//go:build linux && !android

package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/StannisMod/amnezia-client/native/routing/engine"
	"github.com/StannisMod/amnezia-client/native/routing/tunnel"
	"github.com/sagernet/netlink"
)

func ProfileLocalSOCKS(raw []byte) (engine.SessionConfig, error) {
	return profileSession(raw, false, true)
}

// OwnedProxy binds capture to the process owning the authenticated IPv4
// loopback listener. The service passes its own child's PID, never profile JSON.
type OwnedProxy struct {
	pid       int
	start     string
	parent    int
	port      uint16
	namespace string
	inode     string
}

func SnapshotServiceOwnedProxy(pid int, port uint16) (*OwnedProxy, error) {
	start, err := processStart(pid)
	if err != nil || port == 0 {
		return nil, errors.New("native proxy owner unavailable")
	}
	namespace, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return nil, errors.New("native proxy namespace unavailable")
	}
	owner := &OwnedProxy{pid: pid, start: start, parent: os.Getppid(), port: port, namespace: namespace}
	if err := owner.check(); err != nil {
		return nil, err
	}
	return owner, nil
}

func (owner *OwnedProxy) check() error {
	start, err := processStart(owner.pid)
	if err != nil || start != owner.start || owner.parent <= 1 || owner.parent != os.Getppid() {
		return errors.New("native proxy owner changed")
	}
	base := "/proc/" + strconv.Itoa(owner.pid)
	data, err := os.ReadFile(base + "/stat")
	if err != nil {
		return errors.New("native proxy process unavailable")
	}
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return errors.New("invalid native proxy process")
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) < 2 || (owner.pid != owner.parent && fields[1] != strconv.Itoa(owner.parent)) {
		return errors.New("native proxy is not a sibling service child")
	}
	if namespace, err := os.Readlink(base + "/ns/net"); err != nil || namespace != owner.namespace {
		return errors.New("native proxy namespace changed")
	}
	entries, err := os.ReadDir(base + "/fd")
	if err != nil {
		return errors.New("native proxy sockets unavailable")
	}
	inodes := make(map[string]bool)
	for _, entry := range entries {
		if target, err := os.Readlink(filepath.Join(base, "fd", entry.Name())); err == nil &&
			strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
			inodes[strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")] = true
		}
	}
	data, err = os.ReadFile(base + "/net/tcp")
	if err != nil || len(data) > 4<<20 {
		return errors.New("native proxy listener inventory unavailable")
	}
	address := fmt.Sprintf("0100007F:%04X", owner.port)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 9 && fields[1] == address && fields[3] == "0A" && inodes[fields[9]] {
			if owner.inode == "" {
				owner.inode = fields[9]
			} else if owner.inode != fields[9] {
				return errors.New("native proxy listener changed")
			}
			return nil
		}
	}
	return errors.New("native proxy listener is not owned")
}

func StartLocalSOCKS(ctx context.Context, raw []byte, manageDNS bool, owner *OwnedProxy) (*Session, error) {
	var config engine.SessionConfig
	if err := json.Unmarshal(raw, &config); err != nil {
		return nil, errors.New("invalid local SOCKS session")
	}
	transport, err := config.Transport()
	if err != nil || transport.Type != "local-socks" || transport.LocalSOCKS == nil ||
		owner == nil || transport.LocalSOCKS.Port != owner.port {
		return nil, errors.New("local SOCKS session requires owned listener")
	}
	if err := owner.check(); err != nil {
		return nil, err
	}
	session, err := start(ctx, raw, manageDNS, nil)
	if err != nil {
		return nil, err
	}
	// Readiness here is only process ownership. Signed health remains mandatory.
	// The periodic helper snapshot aborts capture if the listener owner changes.
	session.nativeStats = func() (tunnel.Stats, error) {
		if err := owner.check(); err != nil {
			return tunnel.Stats{}, err
		}
		link, err := netlink.LinkByName(InterfaceName)
		if err != nil || link.Attrs().Statistics == nil {
			return tunnel.Stats{}, errors.New("proxy capture statistics unavailable")
		}
		stats := link.Attrs().Statistics
		return tunnel.Stats{RXBytes: stats.RxBytes, TXBytes: stats.TxBytes}, nil
	}
	return session, nil
}
