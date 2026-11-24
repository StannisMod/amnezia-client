//go:build linux && !android

package desktop

import (
	"context"
	"os"
	"testing"
)

func TestOwnedTUNRejectsAbsentAndUnownedProcesses(t *testing.T) {
	for _, pid := range []int{-1, 0, os.Getpid()} {
		if owner, err := SnapshotOwnedTUN(pid); err == nil {
			t.Fatalf("unowned process accepted: %v", owner)
		}
	}
	var missing *OwnedTUN
	if _, err := missing.Sockets(); err == nil {
		t.Fatal("missing owner accepted")
	}
	stale := &OwnedTUN{pid: os.Getpid(), start: "invalid-lifetime"}
	if _, err := stale.Sockets(); err == nil {
		t.Fatal("stale owner lifetime accepted")
	}
}

func TestNativeDesktopStartRejectsBeforeCapture(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte(`{}`),
		[]byte(`{"vpn":{"type":"native-tunnel","native_tunnel":true}}`),
	} {
		if session, err := StartNativeTunnel(context.Background(), raw, false, nil); err == nil {
			session.Close()
			t.Fatal("native capture started without an authorized owner")
		}
	}
}
