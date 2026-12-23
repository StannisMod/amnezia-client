package awg

import (
	"net/netip"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

// TestAndroidSettingsWithHeaderProtectionAccepted proves that the pinned AWG
// 3.1 library accepts the settings string the Android Awg protocol layer
// emits for a two-hop amnezia-awg2 entry profile. Those profiles carry
// Jc/Jmin/Jmax, S1-S4 padding and HeaderProtectionKey, and no H1-H4:
// amnezia-wg treats every obfuscation parameter as optional and defaults the
// header ranges to the standard WireGuard message types.
//
// The string below is byte-identical to the emission pinned by
// client/android/awg/src/test/kotlin/org/amnezia/vpn/protocol/awg/
// AwgConfigRoundTripTest.kt. The Android bridge (amneziawg-android
// awgTurnOn) hands it to device.IpcSet unchanged, which is exactly the code
// path exercised here through NewConfiguredDevice. Regression context:
// "VPN config format error: Parameter h1 is undefined" was produced by the
// Kotlin-side validation, never by this library.
func TestAndroidSettingsWithHeaderProtectionAccepted(t *testing.T) {
	settings := "private_key=1111111111111111111111111111111111111111111111111111111111111111\n" +
		"jc=4\n" +
		"jmin=40\n" +
		"jmax=70\n" +
		"s1=160\n" +
		"s2=104\n" +
		"s3=76\n" +
		"s4=44\n" +
		"header_protection_key=4444444444444444444444444444444444444444444444444444444444444444\n" +
		"replace_peers=true\n" +
		"public_key=2222222222222222222222222222222222222222222222222222222222222222\n" +
		"allowed_ip=0.0.0.0/0\n" +
		"endpoint=192.0.2.2:51820\n" +
		"persistent_keepalive_interval=15\n" +
		"preshared_key=3333333333333333333333333333333333333333333333333333333333333333\n"

	flowTun, _, err := NewFlowTUN([]netip.Addr{netip.MustParseAddr("10.201.0.9")}, 1280)
	if err != nil {
		t.Fatal(err)
	}
	device, err := NewConfiguredDevice(flowTun, conn.NewStdNetBind(), settings)
	if err != nil {
		t.Fatalf("AWG 3.1 library rejected the Android settings string: %v", err)
	}
	device.Close()
}
