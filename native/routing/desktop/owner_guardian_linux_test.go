//go:build linux && !android

package desktop

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestOwnerGuardianRefusesLiveOwnerAndRecoversOnlyRevokedOrphan(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root private owner-control fixture")
	}
	cache := t.TempDir()
	lock, err := PreparePrivateCache(cache)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	guardian, err := NewOwnerGuardian(cache)
	if err != nil {
		t.Fatal(err)
	}
	defer guardian.Close()
	if second, err := PrepareRecoveryCache(cache); err == nil {
		second.Close()
		t.Fatal("recovery displaced a live service owner")
	}
	select {
	case <-guardian.Recovery():
		t.Fatal("live owner received a recovery event")
	default:
	}
	guardian.AllowRecovery() // Production calls this only AFTER VPN revocation.
	result := make(chan error, 1)
	go func() {
		recovered, err := PrepareRecoveryCache(cache)
		if err == nil {
			recovered.Close()
		}
		result <- err
	}()
	select {
	case <-guardian.Recovery():
	case <-time.After(3 * time.Second):
		t.Fatal("root orphan recovery request was not delivered")
	}
	guardian.Close()
	lock.Close()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("orphan ownership was not released")
	}
}

func TestOwnerGuardianPreservesForeignControlPath(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root private owner-control fixture")
	}
	for _, kind := range []string{"file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			cache := t.TempDir()
			lock, err := PreparePrivateCache(cache)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Close()
			path := filepath.Join(cache, "owner-control.sock")
			foreign := filepath.Join(cache, "foreign")
			if err := os.WriteFile(foreign, []byte("preserve"), 0600); err != nil {
				t.Fatal(err)
			}
			if kind == "file" {
				err = os.WriteFile(path, []byte("preserve"), 0600)
			} else {
				err = os.Symlink(foreign, path)
			}
			if err != nil {
				t.Fatal(err)
			}
			if guardian, err := NewOwnerGuardian(cache); err == nil {
				guardian.Close()
				t.Fatal("guardian adopted a foreign control path")
			}
			raw, err := os.ReadFile(path)
			if err != nil || string(raw) != "preserve" {
				t.Fatal("guardian changed foreign bytes", err)
			}
		})
	}
}
