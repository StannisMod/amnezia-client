//go:build linux && !android

package desktop

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/StannisMod/amnezia-client/native/routing/engine"
	"golang.org/x/sys/unix"
)

func DefaultCacheDir() string { return "/var/lib/amneziavpn/domain-routing" }

func PreparePrivateCache(path string) (io.Closer, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("routing cache requires a private absolute path")
	}
	if filepath.Clean(path) != path {
		return nil, errors.New("routing cache path is not canonical")
	}
	for parent := path; parent != "/"; parent = filepath.Dir(parent) {
		info, err := os.Lstat(parent)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("routing cache ancestry is unsafe")
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (owner.Uid != 0 && owner.Uid != uint32(os.Geteuid())) ||
			(info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0) {
			return nil, errors.New("routing cache ancestry is writable or foreign")
		}
		if parent == path && owner.Uid != uint32(os.Geteuid()) {
			return nil, errors.New("routing cache owner changed")
		}
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0700); err != nil {
		return nil, err
	}
	fd, err := unix.Open(filepath.Join(path, "owner.lock"),
		unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "routing-owner-lock")
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Mode&unix.S_IFMT != unix.S_IFREG ||
		info.Uid != uint32(os.Geteuid()) || info.Nlink != 1 || info.Mode&07777 != 0600 {
		file.Close()
		return nil, errors.New("routing owner lock is unsafe")
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func PrepareResolver(config *engine.SessionConfig) error {
	if config.DNS != nil {
		return prepareNetworkDNS(config)
	} // split DNS upstreams are validated by the shared compiler
	if !config.Resolver.Addr().IsLoopback() {
		return nil
	}
	// Resolve the pre-VPN systemd stub to its numeric native upstream before
	// assigning our link DNS. The OS stub itself remains local and untouched.
	data, err := os.ReadFile("/run/systemd/resolve/resolv.conf")
	if err == nil && config.Resolver.Addr().String() == "127.0.0.53" {
		for _, line := range strings.Split(string(data), "\n") {
			parts := strings.Fields(line)
			if len(parts) >= 2 && parts[0] == "nameserver" {
				address, err := netip.ParseAddr(parts[1])
				if err == nil && !address.IsLoopback() {
					config.Resolver = netip.AddrPortFrom(address, 53)
					return nil
				}
			}
		}
	}
	return errors.New("cannot bootstrap a local DNS stub; select a numeric upstream DNS server")
}
