//go:build linux && !android

package twohophealth

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func readIdentity(path, pairID string) (*Identity, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 ||
		info.Size() > 8192 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("unsafe private identity file")
	}
	var value Identity
	decoder := json.NewDecoder(io.LimitReader(file, 8193))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF || value.Validate(pairID) != nil {
		return nil, errors.New("invalid stored pair identity")
	}
	return &value, nil
}

// LoadOrCreateIdentity atomically publishes a complete owner-only identity and
// never replaces existing keys. A lost reply/retry returns the same identity.
// Protocol-specific configuration must be generated separately from this file.
func LoadOrCreateIdentity(path, pairID string) (*Identity, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("unsafe identity path")
	}
	directory := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil || resolved != directory {
		return nil, errors.New("unsafe identity directory")
	}
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("unsafe identity directory")
	}
	for parent := filepath.Dir(directory); ; parent = filepath.Dir(parent) {
		info, err := os.Stat(parent)
		if err != nil || !info.IsDir() {
			return nil, errors.New("unsafe identity ancestor")
		}
		uid := info.Sys().(*syscall.Stat_t).Uid
		if (uid != 0 && uid != uint32(os.Geteuid())) ||
			(info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0) {
			return nil, errors.New("unsafe identity ancestor")
		}
		if parent == filepath.Dir(parent) {
			break
		}
	}
	syncDirectory := func() error {
		file, err := os.Open(directory)
		if err != nil {
			return err
		}
		defer file.Close()
		return file.Sync()
	}
	if value, err := readIdentity(path, pairID); err == nil {
		if err := syncDirectory(); err != nil {
			return nil, errors.New("identity durability check failed")
		}
		return value, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("stored pair identity unavailable")
	}
	value, err := NewIdentity(pairID)
	if err != nil {
		return nil, err
	}
	temporary, err := os.CreateTemp(directory, ".identity-pending-")
	if err != nil {
		return nil, errors.New("identity staging failed")
	}
	defer os.Remove(temporary.Name())
	defer temporary.Close()
	if json.NewEncoder(temporary).Encode(value) != nil || temporary.Sync() != nil {
		return nil, errors.New("identity staging failed")
	}
	if err := temporary.Close(); err != nil {
		return nil, errors.New("identity staging failed")
	}
	// Hard-link publication is exclusive, unlike rename: concurrent workers
	// cannot overwrite the winner's signing identity.
	if err := os.Link(temporary.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, errors.New("identity publication failed")
	}
	published, err := readIdentity(path, pairID)
	if err != nil || syncDirectory() != nil {
		return nil, errors.New("identity publication verification failed")
	}
	return published, nil
}
