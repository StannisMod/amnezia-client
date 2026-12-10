import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../Controls2"

ColumnLayout {
    id: root
    property string title
    property bool locked: false
    property bool protocolLocked: false
    property bool protocolSettingsLocked: root.locked || root.protocolLocked
    property string protocol: ["amnezia-wireguard", "amnezia-awg2", "amnezia-openvpn", "amnezia-openvpn", "amnezia-ssxray", "amnezia-xray"][protocolBox.currentIndex]
    readonly property string openVpnTransport: protocolBox.currentIndex === 3 ? "tcp" : "udp"
    readonly property bool headerProtection: root.protocol === "amnezia-awg2" && headerProtectionBox.checked
    // Normalized endpoint exactly as credentials() would submit it
    // ("host:port" split, empty or invalid port -> 22), so wizard pages can
    // compare the typed hosts against saved pair endpoints live.
    readonly property string endpointHost: {
        var hostText = host.textField.text.trim()
        var colon = hostText.lastIndexOf(":")
        if (colon > 0) {
            var tail = Number(hostText.slice(colon + 1))
            if (tail >= 1 && tail <= 65535)
                hostText = hostText.slice(0, colon)
        }
        return hostText
    }
    readonly property int endpointPort: {
        var hostText = host.textField.text.trim()
        var port = Number(sshPort.textField.text.trim())
        var colon = hostText.lastIndexOf(":")
        if (colon > 0) {
            var tail = Number(hostText.slice(colon + 1))
            if (tail >= 1 && tail <= 65535)
                port = tail
        }
        return (port >= 1 && port <= 65535) ? port : 22
    }
    property int vpnPort: Number(vpnPortField.textField.text)

    function credentials() {
        var hostText = host.textField.text.trim()
        var userText = user.textField.text.trim()
        var port = Number(sshPort.textField.text.trim())
        // The first wizard screen accepts "host:port"; keep the same format
        // working here instead of silently failing the resume comparison.
        var colon = hostText.lastIndexOf(":")
        if (colon > 0) {
            var tail = Number(hostText.slice(colon + 1))
            if (tail >= 1 && tail <= 65535) {
                hostText = hostText.slice(0, colon)
                port = tail
            }
        }
        // Empty login means the root default (same as the credentials page);
        // an empty or invalid port field means the SSH default 22.
        if (userText === "")
            userText = "root"
        if (!(port >= 1 && port <= 65535))
            port = 22
        return {hostName: hostText, userName: userText,
                port: port, secretData: secret.textField.text}
    }
    function clearSecret() { secret.textField.text = "" }
    function setCredentials(credentials) {
        host.textField.text = credentials.hostName || ""
        user.textField.text = credentials.userName || ""
        sshPort.textField.text = String(credentials.port || 22)
        secret.textField.text = credentials.secretData || ""
    }
    function restorePublic(review, spec) {
        if (!review || !spec) return
        host.textField.text = review.hostName || ""
        user.textField.text = review.userName || ""
        sshPort.textField.text = String(review.port || 22)
        vpnPortField.textField.text = String(spec.port || 51820)
        protocolBox.currentIndex = spec.protocol === "amnezia-awg2" ? 1
                                  : spec.protocol === "amnezia-openvpn" ? (spec.transport === "tcp" ? 3 : 2)
                                  : spec.protocol === "amnezia-ssxray" ? 4
                                  : spec.protocol === "amnezia-xray" ? 5 : 0
        headerProtectionBox.checked = spec.headerProtection === true
    }

    spacing: 12
    Label { text: root.title; font.bold: true }
    TextFieldType {
        id: host
        Layout.fillWidth: true
        enabled: !root.locked
        headerText: qsTr("SSH host")
        textField.placeholderText: "203.0.113.10"
    }
    TextFieldType {
        id: user
        Layout.fillWidth: true
        enabled: !root.locked
        headerText: qsTr("SSH username")
        textField.text: "root"
    }
    TextFieldType {
        id: sshPort
        Layout.fillWidth: true
        enabled: !root.locked
        headerText: qsTr("SSH port")
        textField.text: "22"
        textField.validator: IntValidator { bottom: 1; top: 65535 }
    }
    TextFieldType {
        id: secret
        Layout.fillWidth: true
        enabled: !root.locked
        headerText: qsTr("Password or SSH private key")
        passwordToggle: true
    }
    Label { text: qsTr("VPN protocol") }
    ComboBox {
        id: protocolBox
        objectName: "twoHopProtocolSelector"
        Layout.fillWidth: true
        enabled: !root.protocolSettingsLocked
        model: ["WireGuard", "AmneziaWG 2", "OpenVPN (UDP)", "OpenVPN (TCP)", "Shadowsocks (Xray, TCP/UDP)", "VLESS (Reality, TCP)"]
    }
    CheckBox {
        id: headerProtectionBox
        objectName: "twoHopHeaderProtection"
        Layout.fillWidth: true
        visible: root.protocol === "amnezia-awg2"
        enabled: !root.protocolSettingsLocked
        text: qsTr("Generate AWG 3 header protection key (compatible clients required)")
    }
    TextFieldType {
        id: vpnPortField
        Layout.fillWidth: true
        enabled: !root.protocolSettingsLocked
        headerText: qsTr("VPN port")
        textField.text: "51820"
        textField.validator: IntValidator { bottom: 1; top: 65535 }
    }
}
