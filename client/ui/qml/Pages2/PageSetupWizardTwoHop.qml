import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../Controls2"
import "../Components"

PageType {
    id: root
    property bool automatic: false
    property string localError: ""
    readonly property bool hasPair: TwoHopInstallController.pairId.length > 0
    readonly property bool terminal: TwoHopInstallController.phase === "complete"
                                     || TwoHopInstallController.phase === "removed"

    Component.onDestruction: {
        entry.clearSecret()
        exit.clearSecret()
        TwoHopInstallController.clearCredentials()
    }
    Timer {
        interval: 1500
        running: root.automatic && root.hasPair && !root.terminal
                 && !TwoHopInstallController.busy && TwoHopInstallController.error.length === 0
        repeat: true
        onTriggered: TwoHopInstallController.advance()
    }
    FlickableType {
        anchors.fill: parent
        contentHeight: content.implicitHeight + 24
        ColumnLayout {
            id: content
            width: parent.width
            spacing: 16
            NavigationBarType {
                Layout.fillWidth: true
                title: qsTr("Two-hop installation")
                description: qsTr("Use two independent SSH logins. Verify both fingerprints before approving installation.")
            }
            NotificationType {
                Layout.fillWidth: true
                Layout.margins: 16
                text: qsTr("In development: deployment currently supports WireGuard and AmneziaWG 2 on prepared Linux servers. Automatic prerequisite installation and other protocols are not yet available.")
            }
            TwoHopHostFields {
                id: entry
                Layout.fillWidth: true
                Layout.margins: 16
                title: qsTr("Entry server")
                locked: TwoHopInstallController.busy || root.hasPair
                        || TwoHopInstallController.review.length > 0
            }
            TwoHopHostFields {
                id: exit
                Layout.fillWidth: true
                Layout.margins: 16
                title: qsTr("Exit server")
                locked: entry.locked
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: !root.hasPair
                enabled: !TwoHopInstallController.busy
                text: qsTr("Review SSH fingerprints")
                onClicked: {
                    root.localError = ""
                    TwoHopInstallController.discover(entry.credentials(), exit.credentials())
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.margins: 16
                textFormat: Text.PlainText
                wrapMode: Text.WrapAnywhere
                text: TwoHopInstallController.review
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: !root.hasPair && TwoHopInstallController.review.length > 0
                enabled: !TwoHopInstallController.busy
                text: qsTr("Approve both keys and install")
                onClicked: {
                    if (TwoHopInstallController.approveNative(entry.protocol, exit.protocol,
                                                              entry.vpnPort, exit.vpnPort, "eth0")) {
                        root.automatic = true
                        entry.clearSecret()
                        exit.clearSecret()
                    } else {
                        root.localError = qsTr("Cannot save this installation. Check the selected settings.")
                    }
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: !root.hasPair && TwoHopInstallController.resumePairId.length > 0
                enabled: !TwoHopInstallController.busy
                text: qsTr("Resume saved pair with these SSH logins")
                onClicked: {
                    if (TwoHopInstallController.recover(TwoHopInstallController.resumePairId,
                                                       entry.credentials(), exit.credentials())) {
                        root.localError = ""
                        root.automatic = true
                        entry.clearSecret()
                        exit.clearSecret()
                    } else {
                        root.localError = qsTr("The logins do not match the saved pair.")
                    }
                }
            }
            Label {
                Layout.fillWidth: true
                Layout.margins: 16
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                text: root.terminal
                      ? qsTr("Installation state: %1. VPN Connected is verified separately through the exit.").arg(TwoHopInstallController.phase)
                      : qsTr("Saved pair: %1\nStep: %2").arg(TwoHopInstallController.pairId).arg(TwoHopInstallController.phase)
            }
            NotificationType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.localError.length > 0 || TwoHopInstallController.error.length > 0
                text: root.localError || TwoHopInstallController.error
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.hasPair && !root.terminal
                enabled: !TwoHopInstallController.busy
                text: qsTr("Retry current step")
                onClicked: {
                    root.automatic = true
                    TwoHopInstallController.advance()
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.hasPair && TwoHopInstallController.phase !== "removed"
                enabled: !TwoHopInstallController.busy
                text: qsTr("Stop pair: entry first, then exit")
                onClicked: {
                    if (TwoHopInstallController.requestRemoval()) {
                        root.automatic = true
                        TwoHopInstallController.advance()
                    } else {
                        root.localError = qsTr("Reconcile the pending step before stopping the pair.")
                    }
                }
            }
        }
    }
}
