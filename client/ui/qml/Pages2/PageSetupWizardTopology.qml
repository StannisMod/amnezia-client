import QtQuick
import QtQuick.Layouts
import PageEnum 1.0
import "../Controls2"

PageType {
    ColumnLayout {
        anchors.fill: parent
        NavigationBarType {
            Layout.fillWidth: true
            title: qsTr("Choose VPN topology")
            description: qsTr("Standard uses one server. Two-hop routes through an entry server and a separate exit server.")
        }
        BasicCardType {
            Layout.fillWidth: true
            Layout.margins: 16
            text: qsTr("Standard")
            subtitle: qsTr("Choose a protocol for one server")
            onClicked: PageController.goToPage(PageEnum.PageSetupWizardProtocols)
        }
        BasicCardType {
            Layout.fillWidth: true
            Layout.margins: 16
            text: qsTr("Two-hop")
            subtitle: qsTr("Device → entry → exit, with no direct fallback through entry")
            onClicked: {
                // The wizard is an installation flow: never resurrect the
                // previously selected pair, only an explicit resume may.
                TwoHopInstallController.beginNewSetup()
                PageController.goToPage(PageEnum.PageSetupWizardTwoHop)
            }
        }
        Item { Layout.fillHeight: true }
    }
}
