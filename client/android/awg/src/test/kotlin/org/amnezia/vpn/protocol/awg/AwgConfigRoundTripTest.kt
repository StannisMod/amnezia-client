package org.amnezia.vpn.protocol.awg

import org.amnezia.vpn.protocol.wireguard.WireguardConfig
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Round-trip of the config the Qt core emits for a two-hop amnezia-awg2
 * (AWG 3.1) entry leg through the real Android Awg parser.
 *
 * The server-side pair material (client/server_scripts/two_hop
 * exit_protocol_data.create_wireguard with the headerProtection policy)
 * emits Jc/Jmin/Jmax plus S1-S4 padding and HeaderProtectionKey, and no
 * H1-H4: amneziawg-go v3 treats every obfuscation parameter as optional and
 * defaults the header ranges to the standard WireGuard message types.
 * The desktop daemon (client/daemon/interfaceconfig.cpp) already passes such
 * profiles through by omitting absent parameters; this test pins the Android
 * parser to the same semantics (regression: "VPN config format error:
 * Parameter h1 is undefined" when sharing a two-hop AWG3.1 profile by QR).
 */
class AwgConfigRoundTripTest {

    // 32 bytes of 0x11 / 0x22 / 0x33 / 0x44, base64 and hex forms.
    private val privB64 = "ERERERERERERERERERERERERERERERERERERERERERE="
    private val privHex = "1111111111111111111111111111111111111111111111111111111111111111"
    private val pubB64 = "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI="
    private val pubHex = "2222222222222222222222222222222222222222222222222222222222222222"
    private val pskB64 = "MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM="
    private val pskHex = "3333333333333333333333333333333333333333333333333333333333333333"
    private val hpkB64 = "REREREREREREREREREREREREREREREREREREREREREQ="
    private val hpkHex = "4444444444444444444444444444444444444444444444444444444444444444"

    /** Exposes the protected production entry point without changing it. */
    private class ExposedAwg : Awg() {
        public override fun parseConfig(config: JSONObject): WireguardConfig =
            super.parseConfig(config)
    }

    private fun twoHopAwg31Config(): JSONObject {
        // Mirrors ImportController::extractWireGuardConfig output for the
        // pair-issued native profile, after the ProtocolConfig round-trip in
        // ConnectionController::createConnectionConfiguration.
        val configData = JSONObject()
            .put("client_ip", "10.201.0.9/32")
            .put("hostName", "192.0.2.2")
            .put("port", 51820)
            .put("mtu", "1280")
            .put("allowed_ips", JSONArray(listOf("0.0.0.0/0")))
            .put("persistent_keep_alive", "15")
            .put("client_priv_key", privB64)
            .put("server_pub_key", pubB64)
            .put("psk_key", pskB64)
            .put("Jc", "4")
            .put("Jmin", "40")
            .put("Jmax", "70")
            .put("S1", "160")
            .put("S2", "104")
            .put("S3", "76")
            .put("S4", "44")
            .put("HeaderProtectionKey", hpkB64)
        return JSONObject().put("protocol", "awg").put("awg_config_data", configData)
    }

    @Test
    fun twoHopAwg31ProfileWithoutMagicHeadersParsesAndEmitsUapi() {
        val config = ExposedAwg().parseConfig(twoHopAwg31Config())

        val uapi = config.toWgUserspaceString()
        // The exact settings string handed to GoBackend.awgTurnOn and then to
        // amneziawg-go v3 device.IpcSet (which has no required obfuscation
        // parameters and defaults headers to standard WireGuard types).
        val expected = listOf(
            "private_key=$privHex",
            "jc=4",
            "jmin=40",
            "jmax=70",
            "s1=160",
            "s2=104",
            "s3=76",
            "s4=44",
            "header_protection_key=$hpkHex",
            "replace_peers=true",
            "public_key=$pubHex",
            "allowed_ip=0.0.0.0/0",
            "endpoint=192.0.2.2:51820",
            "persistent_keepalive_interval=15",
            "preshared_key=$pskHex",
        ).joinToString(separator = "\n", postfix = "\n")
        assertEquals(expected, uapi)
    }

    @Test
    fun twoHopAwg31ProfileNeverEmitsNullParameters() {
        val uapi = ExposedAwg().parseConfig(twoHopAwg31Config()).toWgUserspaceString()

        // Absent H1-H4 must stay absent; "h1=null" would be rejected by the
        // Go UAPI parser ("failed to parse H1").
        assertFalse(uapi.contains("h1="))
        assertFalse(uapi.contains("h2="))
        assertFalse(uapi.contains("h3="))
        assertFalse(uapi.contains("h4="))
        assertFalse(uapi.contains("null"))
    }

    @Test
    fun legacyAwgProfileWithFullParameterSetKeepsEmittingIt() {
        // Old amnezia-awg shares carry the complete junk parameter set;
        // they must keep reaching the tunnel unchanged.
        val configData = JSONObject()
            .put("client_ip", "10.201.0.9/32")
            .put("hostName", "192.0.2.2")
            .put("port", 51820)
            .put("mtu", "1280")
            .put("allowed_ips", JSONArray(listOf("0.0.0.0/0")))
            .put("client_priv_key", privB64)
            .put("server_pub_key", pubB64)
            .put("Jc", "3")
            .put("Jmin", "30")
            .put("Jmax", "60")
            .put("S1", "0")
            .put("S2", "0")
            .put("H1", "1")
            .put("H2", "2")
            .put("H3", "3")
            .put("H4", "4")
            .put("I1", "3")
        val config = JSONObject().put("protocol", "awg").put("awg_config_data", configData)

        val uapi = ExposedAwg().parseConfig(config).toWgUserspaceString()

        assertTrue(uapi.contains("jc=3\n"))
        assertTrue(uapi.contains("jmin=30\n"))
        assertTrue(uapi.contains("jmax=60\n"))
        assertTrue(uapi.contains("s1=0\n"))
        assertTrue(uapi.contains("s2=0\n"))
        assertTrue(uapi.contains("h1=1\n"))
        assertTrue(uapi.contains("h2=2\n"))
        assertTrue(uapi.contains("h3=3\n"))
        assertTrue(uapi.contains("h4=4\n"))
        assertTrue(uapi.contains("i1=3\n"))
        // No PSK in this profile: the line must be omitted entirely.
        assertFalse(uapi.contains("preshared_key="))
        assertFalse(uapi.contains("persistent_keepalive_interval="))
    }
}
