import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Dialogs

import SortFilterProxyModel 0.2

import PageEnum 1.0
import ContainerProps 1.0
import Style 1.0

import "./"
import "../Controls2"
import "../Controls2/TextTypes"
import "../Components"
import "../Config"


PageType {
    id: root

    enum ConfigType {
        AmneziaConnection,
        OpenVpn,
        WireGuard,
        Awg,
        Xray
    }

    Connections {
        target: ExportController

        function onRevokeConfigFinished() {
            PageController.showBusyIndicator(false)
            PageController.showNotificationMessage(qsTr("Config revoked"))
        }

        function onGenerateConfig(type) {
            PageController.showBusyIndicator(true)

            var configCaption
            var configExtension
            var configFileName

            var containerIndex = ServersUiController.processedContainerIndex
            var serverId = ServersUiController.processedServerId

            switch (type) {
            case PageShare.ConfigType.AmneziaConnection: {
                ExportController.generateConnectionConfig(serverId, containerIndex, clientNameTextField.textField.text, updatableConnection.visible && updatableConnection.checked);
                configCaption = qsTr("Save AmneziaVPN config")
                configExtension = ".vpn"
                configFileName = "amnezia_config"
                break;
            }
            case PageShare.ConfigType.OpenVpn: {
                ExportController.generateOpenVpnConfig(serverId, clientNameTextField.textField.text)
                configCaption = qsTr("Save OpenVPN config")
                configExtension = ".ovpn"
                configFileName = "amnezia_for_openvpn"
                break
            }
            case PageShare.ConfigType.WireGuard: {
                ExportController.generateWireGuardConfig(serverId, clientNameTextField.textField.text)
                configCaption = qsTr("Save WireGuard config")
                configExtension = ".conf"
                configFileName = "amnezia_for_wireguard"
                break
            }
            case PageShare.ConfigType.Awg: {
                ExportController.generateAwgConfig(serverId, containerIndex, clientNameTextField.textField.text)
                configCaption = qsTr("Save AmneziaWG config")
                configExtension = ".conf"
                configFileName = "amnezia_for_awg"
                break
            }
            case PageShare.ConfigType.Xray: {
                ExportController.generateXrayConfig(serverId, clientNameTextField.textField.text)
                configCaption = qsTr("Save XRay config")
                configExtension = ".json"
                configFileName = "amnezia_for_xray"
                break
            }
            }

            PageController.showBusyIndicator(false)
            
            var headerText = qsTr("Connection to ") + serverSelector.text
            var configContentHeaderText = qsTr("File with connection settings to ") + serverSelector.text
            PageController.goToShareConnectionPage(headerText, configContentHeaderText, configCaption, configExtension, configFileName)
        }

        function onExportErrorOccurred(error) {
            PageController.showBusyIndicator(false)
            PageController.showErrorMessage(error)
        }
    }

    Connections {
        target: TwoHopInstallController

        function onUserProfileReady(profile) {
            if (!root.twoHopSharePending) return
            root.twoHopSharePending = false
            PageController.showBusyIndicator(false)
            if (typeof ExportController !== "undefined" && ExportController)
                ExportController.setTwoHopUserProfile(profile)
            PageController.goToShareConnectionPage(qsTr("Two-hop connection"), qsTr("Private two-hop profile"),
                                                   qsTr("Save AmneziaVPN config"), ".vpn", "amnezia_two_hop")
        }

        function onChanged() {
            // A terminal error must always close the share spinner: the
            // failed operation's pending record deliberately stays saved
            // for the Retry button, so pending flags must not gate this.
            if (root.twoHopSharePending && !TwoHopInstallController.busy
                    && TwoHopInstallController.error !== "") {
                root.twoHopSharePending = false
                PageController.showBusyIndicator(false)
                PageController.showErrorMessage(TwoHopInstallController.error)
            }
        }
    }

    property bool isSearchBarVisible: false
    property bool showContent: false
    // A two-hop pair issues a fresh revocable entry user per shared profile
    // instead of re-exporting one static credential set.
    readonly property bool isTwoHopPair: ServersUiController.processedServerId !== ""
            && TwoHopInstallController.canManagePair(ServersUiController.processedServerId)
    property bool twoHopSharePending: false
    property bool shareButtonEnabled: true
    property list<QtObject> connectionTypesModel: [
        amneziaConnectionFormat
    ]

    QtObject {
        id: amneziaConnectionFormat
        readonly property string name: qsTr("For the AmneziaVPN app")
        readonly property int type: PageShare.ConfigType.AmneziaConnection
    }
    QtObject {
        id: openVpnConnectionFormat
        readonly property string name: qsTr("OpenVPN native format")
        readonly property int type: PageShare.ConfigType.OpenVpn
    }
    QtObject {
        id: wireGuardConnectionFormat
        readonly property string name: qsTr("WireGuard native format")
        readonly property int type: PageShare.ConfigType.WireGuard
    }
    QtObject {
        id: awgConnectionFormat
        readonly property string name: qsTr("AmneziaWG native format")
        readonly property int type: PageShare.ConfigType.Awg
    }
    QtObject {
        id: xrayConnectionFormat
        readonly property string name: qsTr("XRay native format")
        readonly property int type: PageShare.ConfigType.Xray
    }

    ShareClientInfoSheet {
        id: clientInfoDrawer

        property int clientIndex: -1
        property string clientId

        parent: root

        function show(index, data) {
            clientInfoDrawer.clientIndex = index
            clientInfoDrawer.clientId = data.clientId || ""
            clientInfoDrawer.clientName = data.clientName || ""
            clientInfoDrawer.creationDate = data.creationDate || ""
            clientInfoDrawer.latestHandshake = data.latestHandshake || ""
            clientInfoDrawer.dataReceived = data.dataReceived || ""
            clientInfoDrawer.dataSent = data.dataSent || ""
            clientInfoDrawer.allowedIps = data.allowedIps || ""
            clientInfoDrawer.open()
        }

        updatesAvailable: ConnectionUpdatesController.enabledServers.indexOf(ServersUiController.processedServerId) >= 0
                          && ["awg", "wireguard"].indexOf(ContainerProps.containerTypeToString(ServersUiController.processedContainerIndex)) >= 0
        onShareUpdatesRequested: {
            clientInfoDrawer.close()
            PageController.showBusyIndicator(true)
            var success = ExportController.generateConnectionUpdates(ServersUiController.processedServerId,
                ServersUiController.processedContainerIndex, clientInfoDrawer.clientId)
            PageController.showBusyIndicator(false)
            if (success) PageController.goToShareConnectionPage(qsTr("Connection updates"),
                qsTr("Send this link to the user who already has the VPN profile. Their existing device key will be kept."),
                qsTr("Save update invitation"), ".vpn", "amnezia_updates")
        }

        onRevokeUpdatesRequested: {
            var key = clientInfoDrawer.clientId
            showQuestionDrawer(qsTr("Revoke update token?"), qsTr("This stops future settings updates. VPN access stays active until you revoke the user."),
                qsTr("Revoke"), qsTr("Cancel"), function() {
                    clientInfoDrawer.close()
                    PageController.showBusyIndicator(true)
                    ConnectionUpdatesController.revoke(ServersUiController.processedServerId,
                        ServersUiController.processedContainerIndex, key)
                }, function() {})
        }

        onRenameRequested: function(newName) {
            clientsListView.freezeFilter = true
            PageController.showBusyIndicator(true)
            ExportController.renameClient(proxyClientManagementModel.mapToSource(clientInfoDrawer.clientIndex),
                                          newName,
                                          ServersUiController.processedServerId,
                                          ServersUiController.processedContainerIndex)
            PageController.showBusyIndicator(false)
            Qt.callLater(function(){ clientsListView.freezeFilter = false })
            clientInfoDrawer.clientName = newName
        }

        onRevokeRequested: {
            var headerText = qsTr("Revoke the config for a user - %1?").arg(clientInfoDrawer.clientName)
            var descriptionText = qsTr("The user will no longer be able to connect to your server.")
            var yesButtonText = qsTr("Continue")
            var noButtonText = qsTr("Cancel")

            var yesButtonFunction = function() {
                clientInfoDrawer.close()
                PageController.showBusyIndicator(true)
                ExportController.revokeConfig(proxyClientManagementModel.mapToSource(clientInfoDrawer.clientIndex),
                                              ServersUiController.processedServerId,
                                              ServersUiController.processedContainerIndex)
            }
            var noButtonFunction = function() {
            }

            if (ConnectionController.isRevokeBlockedDuringActiveConnection(
                    ServersUiController.processedServerId,
                    ServersUiController.processedContainerIndex,
                    clientInfoDrawer.clientId)) {
                PageController.showNotificationMessage("Unable to revoke current config during active connection")
            } else {
                showQuestionDrawer(headerText, descriptionText, yesButtonText, noButtonText, yesButtonFunction, noButtonFunction)
            }
        }
    }

    SheetType {
        id: shareFullAccessDrawer

        parent: root

        expandedHeight: shareFullAccessDrawerContent.implicitHeight + 16 + PageController.safeAreaBottomMargin

        ColumnLayout {
            id: shareFullAccessDrawerContent

            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: parent.right
            anchors.topMargin: 16

            spacing: 0

            SectionHeaderType {
                Layout.fillWidth: true
                Layout.bottomMargin: 24
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                headerText: qsTr("Share full access to the server and VPN")
                descriptionText: qsTr("Use for your own devices, or share with those you trust to manage the server.")
            }

            ListItemType {
                id: shareFullAccessButton

                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                text: qsTr("Share")
                trailingIconSource: "qrc:/images/controls/chevron-right.svg"

                onClicked: {
                    PageController.goToPage(PageEnum.PageShareFullAccess)
                    shareFullAccessDrawer.close()
                }
            }
        }
    }

    Timer {
        // Auto-retry of interrupted two-hop user operations; the Share page
        // owns two-hop users now (the chain pages are install/management
        // surfaces).
        interval: 1500
        running: TwoHopInstallController.usersPending && !TwoHopInstallController.busy
                 && !TwoHopInstallController.sharedRotationLocalConflict
                 && TwoHopInstallController.error.length === 0
                 && TwoHopInstallController.hasCredentials
        repeat: true
        onTriggered: TwoHopInstallController.retryUserAction()
    }

    FlickableType {
        id: flickable

        anchors.top: parent.top
        anchors.bottom: parent.bottom

        contentHeight: content.implicitHeight

        ColumnLayout {
            id: content

            anchors.top: parent.top
            anchors.left: parent.left
            anchors.right: parent.right

            spacing: 0

            NavigationBarType {
                id: header

                Layout.fillWidth: true

                backButtonVisible: false
                title: qsTr("Share VPN Access")

                IconButtonType {
                    size: IconButtonType.Small
                    icon.source: "qrc:/images/controls/more-vertical.svg"

                    onClicked: shareFullAccessDrawer.open()
                }
            }

            SegmentedControlType {
                id: accessTypeSelector

                Layout.fillWidth: true
                Layout.topMargin: 16
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                model: [qsTr("Connection"), qsTr("Users")]

                onActivated: function(index) {
                    if (index === 1) {
                        if (root.isTwoHopPair) {
                            if (TwoHopInstallController.selectPair(ServersUiController.processedServerId)
                                    && TwoHopInstallController.hasCredentials) {
                                TwoHopInstallController.refreshUsers()
                            }
                            return
                        }
                        PageController.showBusyIndicator(true)
                        ExportController.updateClientManagementModel(ServersUiController.processedServerId,
                                                                     ServersUiController.processedContainerIndex)
                        PageController.showBusyIndicator(false)
                    }
                }
            }

            BodyTextType {
                Layout.fillWidth: true
                Layout.topMargin: 24
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                visible: accessTypeSelector.currentIndex === 0

                text: qsTr("Share VPN access without the ability to manage the server")
                color: AmneziaStyle.color.textTertiary
            }

            TextFieldType {
                id: clientNameTextField

                Layout.fillWidth: true
                Layout.topMargin: 24
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                visible: accessTypeSelector.currentIndex === 0

                headerText: qsTr("User name")
                textField.text: "New client"
                textField.maximumLength: 20

                checkEmptyText: true
            }

            SwitchType {
                id: updatableConnection
                // two-hop profiles are always plain issued configs

                Layout.fillWidth: true
                Layout.topMargin: 16
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                visible: accessTypeSelector.currentIndex === 0
                         && root.connectionTypesModel[exportTypeSelector.currentIndex].type === PageShare.ConfigType.AmneziaConnection
                         && ["awg", "wireguard"].indexOf(ContainerProps.containerTypeToString(ServersUiController.processedContainerIndex)) >= 0
                         && ConnectionUpdatesController.enabledServers.indexOf(ServersUiController.processedServerId) >= 0
                text: qsTr("Allow connection updates")
                descriptionText: qsTr("The recipient keeps their device key and local routing settings. Requires a compatible Amnezia app.")
            }

            DropDownType {
                id: serverSelector

                signal serverSelectorIndexChanged
                property int currentIndex: -1

                Layout.fillWidth: true
                Layout.topMargin: 12
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                drawerHeight: 0.4375

                descriptionText: qsTr("Server")
                headerText: qsTr("Server")

                listView: RadioListType {
                    id: serverSelectorListView

                    model: SortFilterProxyModel {
                        id: proxyServersModel
                        sourceModel: ServersModel
                        filters: [
                            // Two-hop pairs are administered through the pair
                            // journal (SSH logins live there, not in the server
                            // record), so hasWriteAccess alone hides them.
                            ExpressionFilter {
                                expression: ServersUiController.isServerManageable(model.serverId)
                                            && model.hasInstalledContainers === true
                            }
                        ]
                    }

                    onActivated: {
                        handler()

                        if (serverSelector.currentIndex !== serverSelectorListView.selectedIndex) {
                            serverSelector.currentIndex = serverSelectorListView.selectedIndex
                            serverSelector.serverSelectorIndexChanged()
                        }

                        serverSelector.close()
                    }

                    Component.onCompleted: {
                        var defaultId = ServersUiController.defaultServerId
                        var defaultManageable = ServersUiController.isServerManageable(defaultId)
                        if (defaultManageable
                            && ServersUiController.serverHasInstalledContainers(defaultId)) {
                            serverSelectorListView.selectedIndex =
                                proxyServersModel.mapFromSource(ServersUiController.getServerIndexById(defaultId))
                        } else {
                            serverSelectorListView.selectedIndex = 0
                        }

                        serverSelectorListView.positionViewAtIndex(selectedIndex, ListView.Beginning)
                        serverSelectorListView.triggerCurrentItem()
                    }

                    function handler() {
                        serverSelector.text = selectedText
                        ServersUiController.setProcessedServerId(ServersUiController.getServerId(proxyServersModel.mapToSource(selectedIndex)))
                    }
                }
            }

            DropDownType {
                id: containerSelector

                signal containerSelectorTextChanged

                Layout.fillWidth: true
                Layout.topMargin: 12
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                drawerHeight: 0.5

                descriptionText: qsTr("Protocol")
                headerText: qsTr("Protocol")

                listView: RadioListType {
                    id: containerSelectorListView

                    model: SortFilterProxyModel {
                        id: proxyContainersModel
                        sourceModel: ContainersModel
                        filters: [
                            ValueFilter {
                                roleName: "isInstalled"
                                value: true
                            },
                            ValueFilter {
                                roleName: "isShareable"
                                value: true
                            },
                            ValueFilter {
                                roleName: "isUnsupportedContainer"
                                value: false
                            }
                        ]
                    }

                    onActivated: {
                        handler()

                        containerSelector.close()
                    }

                    Connections {
                        target: serverSelector

                        function onServerSelectorIndexChanged() {
                            if (!proxyContainersModel.count) {
                                root.shareButtonEnabled = false
                                return
                            }

                            var defaultContainer = proxyContainersModel.mapFromSource(
                                        ServersUiController.serverDefaultContainer(ServersUiController.processedServerId))
                            if (defaultContainer < 0) {
                                defaultContainer = 0
                            }

                            containerSelectorListView.selectedIndex = defaultContainer
                            containerSelectorListView.positionViewAtIndex(defaultContainer, ListView.Beginning)
                            containerSelectorListView.triggerCurrentItem()
                        }
                    }

                    function handler() {
                        if (!proxyContainersModel.count) {
                            root.shareButtonEnabled = false
                            return
                        } else {
                            root.shareButtonEnabled = true
                        }

                        containerSelector.text = selectedText

                        ServersUiController.processedContainerIndex = proxyContainersModel.mapToSource(selectedIndex)

                        fillConnectionTypeModel()

                        if (accessTypeSelector.currentIndex === 1) {
                            PageController.showBusyIndicator(true)
                            ExportController.updateClientManagementModel(ServersUiController.processedServerId,
                                                                         ServersUiController.processedContainerIndex)
                            PageController.showBusyIndicator(false)
                        }

                        containerSelector.containerSelectorTextChanged()
                    }

                    function fillConnectionTypeModel() {
                        root.connectionTypesModel = [amneziaConnectionFormat]

                        var index = proxyContainersModel.mapToSource(selectedIndex)

                        if (index === ContainerProps.containerFromString("amnezia-openvpn")) {
                            root.connectionTypesModel.push(openVpnConnectionFormat)
                        } else if (index === ContainerProps.containerFromString("amnezia-wireguard")) {
                            root.connectionTypesModel.push(wireGuardConnectionFormat)
                        } else if (index === ContainerProps.containerFromString("amnezia-awg")) {
                            root.connectionTypesModel.push(awgConnectionFormat)
                        } else if (index === ContainerProps.containerFromString("amnezia-awg2")) {
                            root.connectionTypesModel.push(awgConnectionFormat)
                        } else if (index === ContainerProps.containerFromString("amnezia-xray")) {
                            root.connectionTypesModel.push(xrayConnectionFormat)
                        }
                    }
                }
            }

            DropDownType {
                id: exportTypeSelector

                property int currentIndex: 0

                Layout.fillWidth: true
                Layout.topMargin: 12
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                drawerHeight: 0.4375

                visible: accessTypeSelector.currentIndex === 0 && !root.isTwoHopPair
                enabled: root.connectionTypesModel.length > 1

                descriptionText: qsTr("Connection format")
                headerText: qsTr("Connection format")

                listView: RadioListType {
                    id: exportTypeSelectorListView

                    onCurrentIndexChanged: {
                        exportTypeSelector.currentIndex = exportTypeSelectorListView.selectedIndex
                        exportTypeSelector.text = exportTypeSelectorListView.selectedText
                    }

                    onModelChanged: {
                        if (exportTypeSelector.currentIndex >= model.length || exportTypeSelector.currentIndex < 0) {
                            exportTypeSelector.currentIndex = 0
                        }
                        selectedIndex = exportTypeSelector.currentIndex
                        if (model.length > 0 && model[selectedIndex] && model[selectedIndex].name !== undefined) {
                            exportTypeSelectorListView.selectedText = model[selectedIndex].name
                            exportTypeSelector.text = model[selectedIndex].name
                        } else {
                            exportTypeSelectorListView.selectedText = ""
                            exportTypeSelector.text = ""
                        }
                    }

                    model: root.connectionTypesModel
                    currentIndex: 0

                    Connections {
                        target: containerSelector

                        function onContainerSelectorTextChanged() {
                            if (exportTypeSelector.currentIndex >= root.connectionTypesModel.length) {
                                exportTypeSelectorListView.selectedIndex = 0
                                exportTypeSelector.currentIndex = 0
                                exportTypeSelector.text = root.connectionTypesModel[0].name
                            }
                        }
                    }

                    onActivated: {
                        exportTypeSelector.text = exportTypeSelectorListView.selectedText
                        exportTypeSelector.currentIndex = exportTypeSelectorListView.selectedIndex
                        exportTypeSelector.close()
                    }
                }
            }

            ButtonType {
                id: shareButton

                Layout.fillWidth: true
                Layout.topMargin: 24
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.bottomMargin: 16

                enabled: shareButtonEnabled
                visible: accessTypeSelector.currentIndex === 0

                text: qsTr("Share")
                leftImageSource: "qrc:/images/controls/share-2.svg"

                onClicked: {
                    if (clientNameTextField.textField.text === "") {
                        return
                    }
                    if (root.isTwoHopPair) {
                        if (!TwoHopInstallController.selectPair(ServersUiController.processedServerId)) {
                            return
                        }
                        // Credentials live only in the pair page; shared-password
                        // pairs have no per-user issuance at all.
                        if (!TwoHopInstallController.hasCredentials || TwoHopInstallController.sharedUsers) {
                            PageController.goToPage(PageEnum.PageChainManagement)
                            return
                        }
                        if (TwoHopInstallController.issueAndExport(clientNameTextField.textField.text)) {
                            root.twoHopSharePending = true
                            PageController.showBusyIndicator(true)
                        }
                        return
                    }
                    ExportController.generateConfig(root.connectionTypesModel[exportTypeSelector.currentIndex].type)
                }
            }

            SectionHeaderType {
                id: usersHeader

                Layout.fillWidth: true
                Layout.topMargin: 24
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.bottomMargin: 12

                visible: accessTypeSelector.currentIndex === 1 && !root.isSearchBarVisible

                headerText: qsTr("Users")
                actionButtonImage: "qrc:/images/controls/search.svg"

                onActionClicked: {
                    root.isSearchBarVisible = true
                }
            }

            RowLayout {
                Layout.fillWidth: true
                Layout.topMargin: 24
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.bottomMargin: 12

                visible: accessTypeSelector.currentIndex === 1 && root.isSearchBarVisible

                spacing: 16

                SearchFieldType {
                    id: searchTextField

                    Layout.fillWidth: true

                    Keys.onEscapePressed: {
                        searchTextField.text = ""
                        root.isSearchBarVisible = false
                    }

                    function navigateTo() {
                        if (searchTextField.text === "") {
                            root.isSearchBarVisible = false
                        }
                    }

                    onActiveFocusChanged: {
                        if (!searchTextField.activeFocus) {
                            searchTextField.navigateTo()
                        }
                    }

                    Keys.onEnterPressed: { navigateTo() }
                    Keys.onReturnPressed: { navigateTo() }
                }

                IconButtonType {
                    id: closeSearchButton

                    icon.source: "qrc:/images/controls/close.svg"

                    function clickedFunc() {
                        searchTextField.text = ""
                        root.isSearchBarVisible = false
                    }

                    onClicked: clickedFunc()
                }
            }

            ListView {
                id: clientsListView

                Layout.fillWidth: true
                Layout.preferredHeight: contentHeight
                Layout.bottomMargin: 16

                visible: accessTypeSelector.currentIndex === 1 && !root.isTwoHopPair

                function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') }

                property bool freezeFilter: false

                model: SortFilterProxyModel {
                    id: proxyClientManagementModel
                    sourceModel: ClientManagementModel
                    filters: RegExpFilter {
                        roleName: "clientName"
                        enabled: !clientsListView.freezeFilter
                        pattern: ".*" + clientsListView.escapeRe(searchTextField.text) + ".*"
                        caseSensitivity: Qt.CaseInsensitive
                    }
                }

                clip: true
                interactive: false
                reuseItems: true

                delegate: Item {
                    id: clientDelegate

                    required property int index
                    required property var model

                    implicitWidth: clientsListView.width
                    implicitHeight: clientFocusItem.implicitHeight

                    ListItemType {
                        id: clientFocusItem

                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.leftMargin: 16
                        anchors.rightMargin: 16

                        text: clientDelegate.model.clientName
                        trailingIconSource: "qrc:/images/controls/chevron-right.svg"

                        onClicked: clientInfoDrawer.show(clientDelegate.index, clientDelegate.model)
                    }
                }
            }

            ButtonType {
                Layout.fillWidth: true
                Layout.topMargin: 16
                Layout.leftMargin: 16
                Layout.rightMargin: 16

                visible: accessTypeSelector.currentIndex === 1 && root.isTwoHopPair
                        && !TwoHopInstallController.hasCredentials

                text: qsTr("Manage two-hop pair")

                onClicked: {
                    if (TwoHopInstallController.selectPair(ServersUiController.processedServerId)) {
                        PageController.goToPage(PageEnum.PageChainManagement)
                    }
                }
            }

            ColumnLayout {
                // Two-hop pair users live on the Share page: an installed
                // pair has no editable settings, but its intermediate-node
                // users are a real shareable resource.
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                Layout.bottomMargin: 16
                visible: accessTypeSelector.currentIndex === 1 && root.isTwoHopPair
                        && TwoHopInstallController.hasCredentials
                enabled: !TwoHopInstallController.busy
                Label {
                    text: qsTranslate("PageSetupWizardTwoHop", "Intermediate node users")
                    font.bold: true
                    color: AmneziaStyle.color.textPrimary
                }
                ButtonType {
                    Layout.fillWidth: true
                    text: qsTranslate("PageSetupWizardTwoHop", "Refresh users")
                    onClicked: TwoHopInstallController.refreshUsers()
                }
                NotificationType {
                    Layout.fillWidth: true
                    visible: TwoHopInstallController.sharedUsers
                    text: qsTranslate("PageSetupWizardTwoHop", "Shadowsocks uses one shared password. Rotating it revokes every old copy, not an individual user. This device is updated only after verified application; every other device needs a new profile.")
                }
                TextFieldType {
                    id: twoHopUserName
                    Layout.fillWidth: true
                    visible: !TwoHopInstallController.sharedUsers
                    headerText: qsTranslate("PageSetupWizardTwoHop", "User name")
                    textField.maximumLength: 128
                }
                ButtonType {
                    Layout.fillWidth: true
                    visible: !TwoHopInstallController.sharedUsers
                    enabled: !TwoHopInstallController.usersPending && twoHopUserName.textField.text.trim().length > 0
                    text: qsTranslate("PageSetupWizardTwoHop", "Add user")
                    onClicked: TwoHopInstallController.createUser(twoHopUserName.textField.text.trim())
                }
                ButtonType {
                    Layout.fillWidth: true
                    visible: TwoHopInstallController.sharedUsers
                    enabled: !TwoHopInstallController.usersPending && TwoHopInstallController.users.length > 0
                    text: qsTranslate("PageSetupWizardTwoHop", "Rotate shared password and revoke all old profiles")
                    onClicked: twoHopSharedRotation.open()
                }
                ButtonType {
                    Layout.fillWidth: true
                    visible: TwoHopInstallController.usersPending
                    text: qsTranslate("PageSetupWizardTwoHop", "Retry saved user operation")
                    onClicked: TwoHopInstallController.retryUserAction()
                }
                ButtonType {
                    Layout.fillWidth: true
                    visible: TwoHopInstallController.userExportPending
                    enabled: !TwoHopInstallController.busy
                    text: qsTranslate("PageSetupWizardTwoHop", "Cancel saved profile export")
                    onClicked: TwoHopInstallController.cancelUserExport()
                }
                ButtonType {
                    Layout.fillWidth: true
                    visible: TwoHopInstallController.sharedRotationLocalConflict
                    enabled: !TwoHopInstallController.busy
                    text: qsTranslate("PageSetupWizardTwoHop", "Keep edited local settings and retry rotation")
                    onClicked: twoHopSharedRotationRebase.open()
                }
            }
            ListView {
                id: twoHopUsersListView

                Layout.fillWidth: true
                Layout.preferredHeight: contentHeight
                Layout.bottomMargin: 16

                visible: accessTypeSelector.currentIndex === 1 && root.isTwoHopPair
                        && TwoHopInstallController.hasCredentials

                clip: true
                interactive: false
                reuseItems: true

                model: TwoHopInstallController.users

                delegate: Item {
                    id: twoHopUserDelegate

                    required property var modelData

                    implicitWidth: twoHopUsersListView.width
                    implicitHeight: twoHopUserColumn.implicitHeight

                    ColumnLayout {
                        id: twoHopUserColumn

                        anchors.left: parent.left
                        anchors.right: parent.right
                        anchors.leftMargin: 16
                        anchors.rightMargin: 16

                        ListItemType {
                            Layout.fillWidth: true
                            text: twoHopUserDelegate.modelData.name
                                    + (twoHopUserDelegate.modelData.revoked ? qsTr(" (revoked)") : "")
                            onClicked: {}
                        }

                        RowLayout {
                            Layout.fillWidth: true
                            visible: !twoHopUserDelegate.modelData.revoked

                            ButtonType {
                                Layout.fillWidth: true
                                enabled: !TwoHopInstallController.usersPending && !TwoHopInstallController.userExportPending
                                text: qsTr("Share")
                                onClicked: {
                                    root.twoHopSharePending = true
                                    PageController.showBusyIndicator(true)
                                    TwoHopInstallController.exportUser(twoHopUserDelegate.modelData.id)
                                }
                            }

                            ButtonType {
                                Layout.fillWidth: true
                                enabled: !TwoHopInstallController.usersPending
                                text: qsTr("Revoke")
                                onClicked: TwoHopInstallController.revokeUser(twoHopUserDelegate.modelData.id)
                            }
                        }
                    }
                }
            }
        }
    }
    Dialog {
        id: twoHopSharedRotationRebase
        anchors.centerIn: parent
        modal: true
        title: qsTranslate("PageSetupWizardTwoHop", "Keep your local changes?")
        standardButtons: Dialog.Ok | Dialog.Cancel
        Label {
            width: Math.min(root.width - 64, 480)
            wrapMode: Text.Wrap
            color: AmneziaStyle.color.textPrimary
            text: qsTranslate("PageSetupWizardTwoHop", "Retry the saved password rotation while preserving the current name and DNS settings. The endpoint, credentials and exit identity must be unchanged. This does not start another rotation.")
        }
        onAccepted: TwoHopInstallController.retrySharedRotationWithCurrentSettings()
    }
    Dialog {
        id: twoHopSharedRotation
        anchors.centerIn: parent
        modal: true
        title: qsTranslate("PageSetupWizardTwoHop", "Revoke every shared profile?")
        standardButtons: Dialog.Ok | Dialog.Cancel
        Label {
            width: Math.min(root.width - 64, 480)
            wrapMode: Text.Wrap
            color: AmneziaStyle.color.textPrimary
            text: qsTranslate("PageSetupWizardTwoHop", "Every device using the current Shadowsocks password will lose access. This device will save the verified new profile; share new profiles with the other devices after rotation.")
        }
        onAccepted: TwoHopInstallController.rotateSharedIdentity()
    }

}
