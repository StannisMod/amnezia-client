//go:build windows

package desktop

import "io"

const PersistentOwnerGuardian = false

func ProtectOwnerPipeLoss() {}

// Persistent DIRECT classification after owner loss is currently a Linux
// service integration. Windows retains its existing crash guard behavior.
type OwnerGuardian struct{}

func NewOwnerGuardian(string) (*OwnerGuardian, error) { return &OwnerGuardian{}, nil }
func (*OwnerGuardian) AllowRecovery()                 {}
func (*OwnerGuardian) Recovery() <-chan struct{}      { return nil }
func (*OwnerGuardian) Close() error                   { return nil }
func PrepareRecoveryCache(path string) (io.Closer, error) {
	return PreparePrivateCache(path)
}
