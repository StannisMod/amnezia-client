//go:build linux && !android

package desktop

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrivateCacheRefusesUnsafeLockWithoutChangingForeignBytes(t *testing.T) {
	for _, kind := range []string{"symlink", "hardlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			cache := t.TempDir()
			foreign := filepath.Join(t.TempDir(), "private")
			if err := os.WriteFile(foreign, []byte("preserve"), 0600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(cache, "owner.lock")
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(foreign, path)
			case "hardlink":
				err = os.Link(foreign, path)
			case "fifo":
				err = unix.Mkfifo(path, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if lock, err := PreparePrivateCache(cache); err == nil {
				lock.Close()
				t.Fatal("unsafe owner lock accepted")
			}
			raw, err := os.ReadFile(foreign)
			if err != nil || string(raw) != "preserve" {
				t.Fatal("private cache touched foreign bytes", err)
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatal("unsafe owner lock was removed", err)
			}
		})
	}
}

func TestPrivateCacheRefusesWritableOrSymlinkAncestry(t *testing.T) {
	parent := t.TempDir()
	if err := os.Chmod(parent, 0777); err != nil {
		t.Fatal(err)
	}
	if lock, err := PreparePrivateCache(filepath.Join(parent, "cache")); err == nil {
		lock.Close()
		t.Fatal("world-writable non-sticky ancestor accepted")
	}
	if _, err := os.Lstat(filepath.Join(parent, "cache")); !os.IsNotExist(err) {
		t.Fatal("unsafe ancestry caused filesystem effects", err)
	}
	os.Chmod(parent, 0700)
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(t.TempDir(), alias); err != nil {
		t.Fatal(err)
	}
	if lock, err := PreparePrivateCache(filepath.Join(alias, "cache")); err == nil {
		lock.Close()
		t.Fatal("symlink ancestor accepted")
	}
}
