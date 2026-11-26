//go:build linux && !android

package desktop

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const PersistentOwnerGuardian = true

func ProtectOwnerPipeLoss() { signal.Ignore(syscall.SIGPIPE) }

// OwnerGuardian never grants VPN authority. Once the service pipe is lost, the
// caller must revoke VPN first; only then may an explicit root recovery request
// close the surviving DIRECT classifier and release its owned capture state.
type OwnerGuardian struct {
	listener *net.UnixListener
	path     string
	inode    os.FileInfo
	orphan   atomic.Bool
	recover  chan struct{}
	once     sync.Once
}

func guardianPath(cache string) (string, error) {
	if os.Geteuid() != 0 || !filepath.IsAbs(cache) || filepath.Clean(cache) != cache {
		return "", errors.New("routing guardian requires a root private cache")
	}
	for path := cache; path != "/"; path = filepath.Dir(path) {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("routing guardian cache ancestry unavailable")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || (info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0) {
			return "", errors.New("routing guardian cache ancestry is not root-owned")
		}
		if path == cache && info.Mode().Perm() != 0700 {
			return "", errors.New("routing guardian cache is not private")
		}
	}
	return filepath.Join(cache, "owner-control.sock"), nil
}

func rootPeer(connection *net.UnixConn) bool {
	raw, err := connection.SyscallConn()
	if err != nil {
		return false
	}
	var credentials *unix.Ucred
	var peerError error
	if err = raw.Control(func(fd uintptr) {
		credentials, peerError = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return false
	}
	return peerError == nil && credentials != nil && credentials.Uid == 0
}

func NewOwnerGuardian(cache string) (*OwnerGuardian, error) {
	path, err := guardianPath(cache)
	if err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
			return nil, errors.New("routing guardian refuses a foreign control path")
		}
		// Caller already holds owner.lock: a live classifier cannot be replaced.
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(false)
	if err = os.Chmod(path, 0600); err != nil {
		listener.Close()
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		listener.Close()
		return nil, err
	}
	guardian := &OwnerGuardian{listener: listener, path: path, inode: info, recover: make(chan struct{}, 1)}
	go guardian.serve()
	return guardian, nil
}

func (g *OwnerGuardian) AllowRecovery()            { g.orphan.Store(true) }
func (g *OwnerGuardian) Recovery() <-chan struct{} { return g.recover }

func (g *OwnerGuardian) serve() {
	for {
		connection, err := g.listener.AcceptUnix()
		if err != nil {
			return
		}
		connection.SetDeadline(time.Now().Add(2 * time.Second))
		if rootPeer(connection) {
			request, err := bufio.NewReader(io.LimitReader(connection, 32)).ReadString('\n')
			if err == nil && request == "recover-orphan\n" && g.orphan.Load() {
				connection.Write([]byte("stopping\n"))
				select {
				case g.recover <- struct{}{}:
				default:
				}
			} else {
				connection.Write([]byte("denied\n"))
			}
		}
		connection.Close()
	}
}

func (g *OwnerGuardian) Close() error {
	var err error
	g.once.Do(func() {
		err = g.listener.Close()
		if current, statErr := os.Lstat(g.path); statErr == nil && os.SameFile(g.inode, current) {
			if removeErr := os.Remove(g.path); err == nil {
				err = removeErr
			}
		}
	})
	return err
}

func PrepareRecoveryCache(cache string) (io.Closer, error) {
	// First try the exclusive lock. If it is free, no live classifier exists.
	lock, err := PreparePrivateCache(cache)
	if err == nil {
		return lock, nil
	}
	if !errors.Is(err, unix.EWOULDBLOCK) {
		return nil, err
	}
	path, err := guardianPath(cache)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		return nil, errors.New("routing orphan control unavailable")
	}
	rawConnection, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer rawConnection.Close()
	connection, ok := rawConnection.(*net.UnixConn)
	if !ok {
		return nil, errors.New("routing orphan control is not a Unix socket")
	}
	connection.SetDeadline(time.Now().Add(2 * time.Second))
	if !rootPeer(connection) {
		return nil, errors.New("routing orphan peer is not root")
	}
	if _, err = connection.Write([]byte("recover-orphan\n")); err != nil {
		return nil, err
	}
	response, err := bufio.NewReader(io.LimitReader(connection, 32)).ReadString('\n')
	if err != nil || response != "stopping\n" {
		return nil, errors.New("routing recovery refuses a live service owner")
	}
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-deadline.C:
			return nil, errors.New("routing orphan did not release ownership")
		case <-ticker.C:
			lock, err = PreparePrivateCache(cache)
			if err == nil || !errors.Is(err, unix.EWOULDBLOCK) {
				return lock, err
			}
		}
	}
}
