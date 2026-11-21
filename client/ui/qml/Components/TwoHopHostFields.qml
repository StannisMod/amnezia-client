import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../Controls2"

ColumnLayout {
    id: root
    property string title
    property bool locked: false
    property string protocol: protocolBox.currentIndex === 1 ? "amnezia-awg2" : "amnezia-wireguard"
    property int vpnPort: Number(vpnPortField.textField.text)

    function credentials() {
        return {hostName: host.textField.text.trim(), userName: user.textField.text.trim(),
                port: Number(sshPort.textField.text), secretData: secret.textField.text}
    }
    function clearSecret() { secret.textField.text = "" }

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
        Layout.fillWidth: true
        enabled: !root.locked
        model: ["WireGuard", "AmneziaWG 2"]
    }
    TextFieldType {
        id: vpnPortField
        Layout.fillWidth: true
        enabled: !root.locked
        headerText: qsTr("VPN UDP port")
        textField.text: "51820"
        textField.validator: IntValidator { bottom: 1; top: 65535 }
    }
}
