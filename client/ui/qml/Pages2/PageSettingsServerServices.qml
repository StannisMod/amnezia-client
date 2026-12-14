import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

import SortFilterProxyModel 0.2

import PageEnum 1.0
import ContainerProps 1.0
import ContainersModelFilters 1.0
import Style 1.0

import "./"
import "../Controls2"
import "../Controls2/TextTypes"
import "../Config"
import "../Components"

PageType {
    id: root

    property var installedServicesCount

    // canManagePair alone is the two-hop test: the pair's server entry is a
    // connection profile without SSH logins (write access false), but its
    // logins live in the pair credential store — the same gating that hid
    // the home Share tab for pairs (fixed 2026-12-10).
    readonly property bool isTwoHopPair: TwoHopInstallController.canManagePair(ServersUiController.processedServerId)

    function syncPairSelection() {
        if (root.isTwoHopPair)
            TwoHopInstallController.selectPair(ServersUiController.processedServerId)
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        SettingsContainersListView {
            id: settingsContainersListView

            Layout.fillWidth: true
            Layout.fillHeight: true

            Connections {
                target: ServersUiController

                function onProcessedServerIdChanged() {
                    settingsContainersListView.updateContainersModelFilters()
                    root.syncPairSelection()
                }
            }

            function updateContainersModelFilters() {
                if (ServersUiController.isProcessedServerHasWriteAccess()) {
                    proxyContainersModel.filters = ContainersModelFilters.getWriteAccessServicesListFilters()
                } else {
                    proxyContainersModel.filters = ContainersModelFilters.getReadAccessServicesListFilters()
                }
                root.installedServicesCount = proxyContainersModel.count
            }

            model: SortFilterProxyModel {
                id: proxyContainersModel
                sourceModel: ContainersModel
                sorters: [
                    RoleSorter { roleName: "isInstalled"; sortOrder: Qt.DescendingOrder }
                ]
            }

            Component.onCompleted: {
                settingsContainersListView.interactive = true
                updateContainersModelFilters()
                root.syncPairSelection()
            }
        }

        // AmneziaDNS for two-hop chains: resolver on the exit node plus a
        // caching forwarder on the transit node. Reachable from Services only.
        ColumnLayout {
            Layout.fillWidth: true
            visible: root.isTwoHopPair
            spacing: 0

            ListItemType {
                Layout.fillWidth: true
                Layout.topMargin: 8
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                text: TwoHopInstallController.dnsBusy
                      ? (TwoHopInstallController.dnsEnabled
                         ? qsTr("Removing AmneziaDNS…")
                         : qsTr("Installing AmneziaDNS…"))
                      : (TwoHopInstallController.dnsEnabled
                         ? qsTr("Remove AmneziaDNS from the chain")
                         : qsTr("Install AmneziaDNS on the chain"))
                subtitle: qsTr("Resolver on the exit node and a caching forwarder on the transit node. DNS queries do not leave the chain.")
                showSeparator: false
                interactive: !TwoHopInstallController.dnsBusy

                BusyIndicator {
                    Layout.preferredWidth: 24
                    Layout.preferredHeight: 24

                    running: TwoHopInstallController.dnsBusy
                    visible: TwoHopInstallController.dnsBusy
                }

                onClicked: {
                    // Pair logins live only in the pair credential store; a
                    // device without them must be routed to the management
                    // unlock, never left with a silent no-op click.
                    if (!TwoHopInstallController.hasCredentials) {
                        if (TwoHopInstallController.selectPair(ServersUiController.processedServerId))
                            PageController.goToPage(PageEnum.PageChainManagement)
                        return
                    }
                    if (TwoHopInstallController.dnsEnabled) {
                        var headerText = qsTr("Remove AmneziaDNS from the chain?")
                        var yesButtonFunction = function() { TwoHopInstallController.disableDns() }
                        showQuestionDrawer(headerText, "", qsTranslate("PageServiceDnsSettings", "Continue"), qsTranslate("PageServiceDnsSettings", "Cancel"), yesButtonFunction, function() {})
                    } else {
                        TwoHopInstallController.enableDns()
                    }
                }
            }

            CaptionTextType {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.bottomMargin: 16 + PageController.safeAreaBottomMargin
                visible: TwoHopInstallController.dnsError.length > 0
                text: TwoHopInstallController.dnsError
                color: AmneziaStyle.color.statusDestructive
            }

            Item {
                Layout.preferredHeight: 16 + PageController.safeAreaBottomMargin
                visible: TwoHopInstallController.dnsError.length === 0
            }
        }
    }
}
