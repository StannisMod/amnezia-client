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
		if _, err := SnapshotServiceOwnedTUN(pid); err == nil {
			t.Fatalf("non-service transport accepted: %d", pid)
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

func TestNativeTunnelProfileRequiresExplicitNativeEntry(t *testing.T) {
	raw := []byte(`{"protocol":"openvpn","dns1":"10.202.0.1","sing_box_routing":{"version":2,"default":"direct","rules":[{"kind":"cidr","value":"192.0.2.0/24","action":"vpn","network":"udp","ports":"23000"}]},"appSplitTunnelType":1,"splitTunnelApps":["/opt/app"]}`)
	if _, err := ProfileSession(raw); err == nil {
		t.Fatal("native transport entered through unowned legacy entry point")
	}
	profile, err := ProfileNativeTunnel(raw)
	if err != nil || profile.VPN == nil || !profile.VPN.NativeTunnel ||
		len(profile.Rules.Rules) != 1 || profile.Applications == nil {
		t.Fatalf("native routing policies not preserved: %v", err)
	}
	if profile.ResolverAction != "vpn" {
		t.Fatal("native resolver did not retain VPN policy")
	}
	for _, raw := range []string{
		`{"protocol":"wireguard","dns1":"10.202.0.1"}`,
		`{"protocol":"openvpn","dns1":"10.202.0.1","wireguard_config_data":{}}`,
		`{"protocol":"openvpn","dns1":"10.202.0.1","awg_config_data":{}}`,
	} {
		if _, err := ProfileNativeTunnel([]byte(raw)); err == nil {
			t.Fatal("ambiguous native profile accepted")
		}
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
