import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import SortFilterProxyModel 0.2

import PageEnum 1.0
import Style 1.0

import "../Controls2"
import "../Controls2/TextTypes"
import "../Components"
import "../Config"

PageType {
    id: root

    signal lastItemTabClickedSignal()

    property bool isServerWithWriteAccess: ServersUiController.isProcessedServerHasWriteAccess()

    Connections {
        target: InstallController

        function onScanServerFinished(isInstalledContainerFound) {
            var message = ""
            if (isInstalledContainerFound) {
                message = qsTr("All installed containers have been added to the application")
            } else {
                message = qsTr("No new installed containers found")
            }

            PageController.showErrorMessage(message)
        }

        function onRebootServerFinished(finishedMessage) {
            PageController.showNotificationMessage(finishedMessage)
        }
    }

    Connections {
        target: SettingsController
        function onChangeSettingsFinished(finishedMessage) {
            PageController.showNotificationMessage(finishedMessage)
        }
    }

    Connections {
        target: ServersUiController

        function onProcessedServerIdChanged() {
            root.isServerWithWriteAccess = ServersUiController.isProcessedServerHasWriteAccess()
        }
    }

    ListViewType {
        id: listView

        anchors.fill: parent

        model: serverActions

        delegate: ColumnLayout {
            width: listView.width

            ListItemType {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                visible: isVisible

                text: title
                subtitle: description
                destructive: isDestructive

                onClicked: {
                    clickedHandler()
                }
            }
        }

        footer: Item {
            width: listView.width
            height: 16 + PageController.safeAreaBottomMargin
        }
    }

    property list<QtObject> serverActions: [
        twoHopManagement,
        migrateServer,
        connectionUpdatesSetup,
        connectionUpdatesRefresh,
        check,
        reboot,
        remove,
        clear,
        reset,
    ]
    QtObject {
        id: twoHopManagement
        readonly property bool isVisible: TwoHopInstallController.canManagePair(ServersUiController.processedServerId)
        readonly property string title: qsTr("Manage two-hop pair")
        readonly property string description: qsTr("Both nodes, entry users, private profiles and safe ordered removal")
        readonly property bool isDestructive: false
        readonly property var clickedHandler: function() {
            if (TwoHopInstallController.selectPair(ServersUiController.processedServerId))
                PageController.goToPage(PageEnum.PageSetupWizardTwoHop)
        }
    }

    ServerMigrationDialog {
        id: migrationDialog
        parent: Overlay.overlay
        selectedServerId: ServersUiController.processedServerId
    }

    QtObject {
        id: migrateServer
        property bool isVisible: root.isServerWithWriteAccess
        readonly property string title: qsTr("Move server")
        readonly property string description: qsTr("Keep WireGuard/AWG users, DNS, subscriptions and the existing domain")
        readonly property bool isDestructive: false
        readonly property var clickedHandler: function() { migrationDialog.open() }
    }

    QtObject {
        id: connectionUpdatesSetup
        property bool isVisible: root.isServerWithWriteAccess
        readonly property string title: qsTr("Set up connection updates")
        readonly property string description: qsTr("Share profiles that can receive signed settings from your server. Uses TCP port 8443.")
        readonly property bool isDestructive: false
        readonly property var clickedHandler: function() {
            showQuestionDrawer(qsTr("Enable connection updates?"),
                qsTr("Install the update service on your VPS using SSH. Allow TCP port 8443 in the VPS firewall. Existing VPN connections will be kept."),
                qsTr("Enable"), qsTr("Cancel"), function() {
                    PageController.showBusyIndicator(true)
                    ConnectionUpdatesController.install(ServersUiController.processedServerId)
                }, function() {})
        }
    }

    QtObject {
        id: connectionUpdatesRefresh
        property bool isVisible: !root.isServerWithWriteAccess && ConnectionUpdatesController.updatableServers.indexOf(ServersUiController.processedServerId) >= 0
        readonly property string title: qsTr("Update connection")
        readonly property string description: qsTr("Keep the device key and local routing settings")
        readonly property bool isDestructive: false
        readonly property var clickedHandler: function() {
            PageController.showBusyIndicator(true)
            ConnectionUpdatesController.refresh(ServersUiController.processedServerId)
        }
    }

    QtObject {
        id: check

        property bool isVisible: root.isServerWithWriteAccess
        readonly property string title: qsTr("Check the server for previously installed Amnezia services")
        readonly property string description: qsTr("Add them to the application if they were not displayed")
        readonly property bool isDestructive: false
        readonly property var clickedHandler: function() {
            PageController.showBusyIndicator(true)
            InstallController.scanServerForInstalledContainers(ServersUiController.processedServerId)
            PageController.showBusyIndicator(false)
        }
    }

    QtObject {
        id: reboot

        property bool isVisible: root.isServerWithWriteAccess
        readonly property string title: qsTr("Reboot server")
        readonly property string description: ""
        readonly property bool isDestructive: true
        readonly property var clickedHandler: function() {
            var headerText = qsTr("Do you want to reboot the server?")
            var descriptionText = qsTr("The reboot process may take approximately 30 seconds. Are you sure you wish to proceed?")
            var yesButtonText = qsTr("Continue")
            var noButtonText = qsTr("Cancel")

            var yesButtonFunction = function() {
                if (ServersUiController.isDefaultServerCurrentlyProcessed() && ConnectionController.isConnected) {
                    PageController.showNotificationMessage(qsTr("Cannot reboot server during active connection"))
                } else {
                    PageController.showBusyIndicator(true)
                    InstallController.rebootServer(ServersUiController.processedServerId)
                    PageController.showBusyIndicator(false)
                }
            }
            var noButtonFunction = function() {

            }

            showQuestionDrawer(headerText, descriptionText, yesButtonText, noButtonText, yesButtonFunction, noButtonFunction)
        }
    }

    QtObject {
        id: remove

        property bool isVisible: true
        readonly property string title: qsTr("Remove server from application")
        readonly property string description: ""
        readonly property bool isDestructive: true
        readonly property var clickedHandler: function() {
            var headerText = qsTr("Do you want to remove the server from application?")
            var descriptionText = qsTr("All installed AmneziaVPN services will still remain on the server.")
            var yesButtonText = qsTr("Continue")
            var noButtonText = qsTr("Cancel")

            var yesButtonFunction = function() {
                if (ServersUiController.isDefaultServerCurrentlyProcessed() && ConnectionController.isConnected) {
                    PageController.showNotificationMessage(qsTr("Cannot remove server during active connection"))
                } else {
                    PageController.showBusyIndicator(true)
                    InstallController.removeServer(ServersUiController.processedServerId)
                    PageController.showBusyIndicator(false)
                }
            }
            var noButtonFunction = function() {

            }

            showQuestionDrawer(headerText, descriptionText, yesButtonText, noButtonText, yesButtonFunction, noButtonFunction)
        }
    }

    QtObject {
        id: clear

        property bool isVisible: root.isServerWithWriteAccess
        readonly property string title: qsTr("Clear server from Amnezia software")
        readonly property string description: ""
        readonly property bool isDestructive: true
        readonly property var clickedHandler: function() {
            var headerText = qsTr("Do you want to clear server from Amnezia software?")
            var descriptionText = qsTr("All users whom you shared a connection with will no longer be able to connect to it.")
            var yesButtonText = qsTr("Continue")
            var noButtonText = qsTr("Cancel")

            var yesButtonFunction = function() {
                if (ServersUiController.isDefaultServerCurrentlyProcessed() && ConnectionController.isConnected) {
                    PageController.showNotificationMessage(qsTr("Cannot clear server from Amnezia software during active connection"))
                } else {
                    PageController.goToPage(PageEnum.PageDeinstalling)
                    InstallController.removeAllContainers(ServersUiController.processedServerId)
                }
            }
            var noButtonFunction = function() {

            }

            showQuestionDrawer(headerText, descriptionText, yesButtonText, noButtonText, yesButtonFunction, noButtonFunction)
        }
    }

    QtObject {
        id: reset

        property bool isVisible: ServersUiController.isServerFromApi(ServersUiController.processedServerId)
        readonly property string title: qsTr("Reset API config")
        readonly property string description: ""
        readonly property bool isDestructive: true
        readonly property var clickedHandler: function() {
            var headerText = qsTr("Do you want to reset API config?")
            var descriptionText = ""
            var yesButtonText = qsTr("Continue")
            var noButtonText = qsTr("Cancel")

            var yesButtonFunction = function() {
                if (ServersUiController.isDefaultServerCurrentlyProcessed() && ConnectionController.isConnected) {
                    PageController.showNotificationMessage(qsTr("Cannot reset API config during active connection"))
                } else {
                    PageController.showBusyIndicator(true)
                    SubscriptionUiController.removeApiConfig(ServersUiController.processedServerId)
                    PageController.showBusyIndicator(false)
                }
            }
            var noButtonFunction = function() {

            }

            showQuestionDrawer(headerText, descriptionText, yesButtonText, noButtonText, yesButtonFunction, noButtonFunction)
        }
    }

}
