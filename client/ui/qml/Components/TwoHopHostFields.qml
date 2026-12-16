import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Style 1.0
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

    // The wizard offers to move this node's SSH listener off the scanner-
    // exposed port 22 once the chain completes (measured 2026-12-16: scanner
    // noise correlated with hour-long new-flow blackholes). The target is
    // user-editable and prefilled with a random suggestion; a node already
    // on a non-standard port is respected and never offered a move.
    property bool offerPortMove: false
    readonly property bool portMoveApplies: root.offerPortMove && root.endpointPort === 22

    // 0 = no move for this node, -1 = invalid target (the wizard must show
    // an error instead of silently skipping a checked feature), otherwise
    // the target port.
    function sshPortMoveTarget() {
        if (!root.portMoveApplies)
            return 0
        var port = Number(portMoveTargetField.textField.text.trim())
        return (port >= 1024 && port <= 65535) ? port : -1
    }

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
    // The app forces the Basic Quick Controls style in C++ and hardcodes its
    // dark palette on the custom *Type components. Plain Controls elements
    // (Label/ComboBox/CheckBox) follow the SYSTEM palette instead, which
    // renders them white-on-dark or black-on-dark depending on the session:
    // measured unreadable on the test stand. Every plain element here carries
    // explicit AmneziaStyle colors like the rest of the page.
    Label {
        text: root.title
        font.bold: true
        font.pixelSize: 16
        color: AmneziaStyle.color.textPrimary
    }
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
        id: portMoveTargetField
        objectName: "twoHopPortMoveTarget"
        Layout.fillWidth: true
        visible: root.portMoveApplies
        enabled: !root.locked
        headerText: qsTr("New SSH port (after setup)")
        helperText: qsTr("SSH moves to this port once the chain is installed, so scanners on port 22 stop mattering.")
        textField.validator: IntValidator { bottom: 1024; top: 65535 }
        Component.onCompleted: textField.text = String(20000 + Math.floor(Math.random() * 40000))
    }
    TextFieldType {
        id: secret
        Layout.fillWidth: true
        enabled: !root.locked
        headerText: qsTr("Password or SSH private key")
        passwordToggle: true
    }
    Label {
        text: qsTr("VPN protocol")
        font.pixelSize: 14
        color: AmneziaStyle.color.textSecondary
    }
    ComboBox {
        id: protocolBox
        objectName: "twoHopProtocolSelector"
        Layout.fillWidth: true
        Layout.preferredHeight: 56
        enabled: !root.protocolSettingsLocked
        model: ["WireGuard", "AmneziaWG 2", "OpenVPN (UDP)", "OpenVPN (TCP)", "Shadowsocks (Xray, TCP/UDP)", "VLESS (Reality, TCP)"]

        // Styled to match the neighboring TextFieldType fields: a plain
        // Basic-style ComboBox follows the system palette (a white block on
        // the dark page when the session palette is light).
        font.pixelSize: 16
        font.family: "PT Root UI VF"
        contentItem: Text {
            leftPadding: 16
            rightPadding: 44
            verticalAlignment: Text.AlignVCenter
            text: protocolBox.displayText
            color: AmneziaStyle.color.textPrimary
            font: protocolBox.font
            elide: Text.ElideRight
        }
        background: Rectangle {
            radius: 16
            color: AmneziaStyle.color.bgSurfaceAlt
            border.width: protocolBox.activeFocus ? 2 : 1
            border.color: protocolBox.activeFocus ? AmneziaStyle.color.borderFocus
                                                  : AmneziaStyle.color.borderBold
        }
        indicator: Text {
            x: protocolBox.width - width - 14
            y: (protocolBox.height - height) / 2
            text: "▾"
            font.pixelSize: 18
            color: AmneziaStyle.color.textTertiary
        }
        popup: Popup {
            y: protocolBox.height + 4
            width: protocolBox.width
            padding: 8
            background: Rectangle {
                radius: 16
                color: AmneziaStyle.color.bgSheet
                border.color: AmneziaStyle.color.borderSoft
            }
            contentItem: ListView {
                clip: true
                implicitHeight: contentHeight
                model: protocolBox.popup.visible ? protocolBox.delegateModel : null
                currentIndex: protocolBox.highlightedIndex
            }
        }
        delegate: ItemDelegate {
            id: protocolDelegate
            width: protocolBox.width - 16
            height: 48
            required property int index
            required property var modelData
            text: protocolDelegate.modelData
            font: protocolBox.font
            highlighted: protocolBox.highlightedIndex === protocolDelegate.index
            contentItem: Text {
                leftPadding: 12
                verticalAlignment: Text.AlignVCenter
                text: protocolDelegate.text
                color: protocolDelegate.highlighted ? AmneziaStyle.color.textStaticWhite
                                                    : AmneziaStyle.color.textPrimary
                font: protocolDelegate.font
                elide: Text.ElideRight
            }
            background: Rectangle {
                radius: 12
                color: protocolDelegate.highlighted ? AmneziaStyle.color.bgPanel : "transparent"
            }
        }
    }
    CheckBoxType {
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
