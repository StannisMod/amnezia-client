import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import Style 1.0
import "../Controls2"
import "../Components"

PageType {
    id: root
    property bool automatic: false
    property string localError: ""
    property bool editingReplacement: false
    function diagnosticText(code) {
        switch (code) {
        case "ready": return qsTranslate("PageSetupWizardTwoHop", "Fresh hop readiness confirmed. This is not the device VPN Connected check.")
        case "entry-unreachable": return qsTranslate("PageSetupWizardTwoHop", "Intermediate node SSH control channel is unreachable. Transit and exit state are unknown.")
        case "exit-readiness-failed": return qsTranslate("PageSetupWizardTwoHop", "The exit authenticated a failed readiness check. Its configured Internet probes failed.")
        case "transit-unconfirmed": return qsTranslate("PageSetupWizardTwoHop", "No authenticated hop response. Transit, exit availability or filtering may be responsible.")
        case "adapter-unavailable": return qsTranslate("PageSetupWizardTwoHop", "The entry transit adapter is unavailable.")
        case "stale": return qsTranslate("PageSetupWizardTwoHop", "Diagnostic observation expired. Refresh to check again.")
        default: return qsTranslate("PageSetupWizardTwoHop", "Diagnostic state is unknown. No current readiness is inferred.")
        }
    }
    readonly property bool replacementAllowed: !TwoHopInstallController.busy
                                              && !TwoHopInstallController.usersPending
                                              && !TwoHopInstallController.replacementQueued
                                              && !ConnectionController.isConnected
                                              && !ConnectionController.isConnectionInProgress
    readonly property bool hasPair: TwoHopInstallController.pairId.length > 0
    readonly property bool terminal: TwoHopInstallController.phase === "complete"
                                     || TwoHopInstallController.phase === "removed"
    function restorePublicPair() {
        if (root.hasPair && !root.editingReplacement && !TwoHopInstallController.hasCredentials) {
            const saved = TwoHopInstallController.publicPair
            entry.restorePublic(saved.entry, saved.entrySpec)
            exit.restorePublic(saved.exit, saved.exitSpec)
            if (saved.resolvers) exitReadiness.textField.text = saved.resolvers.join(", ")
        }
    }
    function prefillExitFromFirstScreen() {
        if (root.hasPair || exit.credentials().hostName.length > 0) return
        if (typeof InstallController === "undefined" || !InstallController) return
        const saved = InstallController.processedServerCredentials()
        if (!saved || !saved.hostName || saved.hostName.length === 0) return
        exit.setCredentials(saved)
    }
    // Same endpoint-match rule as the setup wizard page: the saved unfinished
    // chain only competes with resume when the typed endpoints are its two
    // servers (either side assignment).
    function matchesSavedUnfinishedPair() {
        const saved = TwoHopInstallController.resumableEndpoints
        if (!saved || saved.entry === undefined || saved.exit === undefined)
            return false
        const eh = entry.endpointHost, ep = entry.endpointPort
        const xh = exit.endpointHost, xp = exit.endpointPort
        if (eh.length === 0 || xh.length === 0)
            return false
        const direct = eh === saved.entry.hostName && ep === saved.entry.port
                     && xh === saved.exit.hostName && xp === saved.exit.port
        const swapped = eh === saved.exit.hostName && ep === saved.exit.port
                     && xh === saved.entry.hostName && xp === saved.entry.port
        return direct || swapped
    }
    Component.onCompleted: {
        restorePublicPair()
        prefillExitFromFirstScreen()
    }

    Component.onDestruction: {
        entry.clearSecret()
        exit.clearSecret()
        TwoHopInstallController.clearCredentials()
    }
    Timer {
        interval: 1000
        running: root.hasPair
        repeat: true
        onTriggered: TwoHopInstallController.expireDiagnostic()
    }
    Timer {
        // Keep the readiness observation live while the pair is unlocked;
        // without SSH credentials the check cannot run and the block is hidden.
        interval: 60000
        running: root.hasPair && TwoHopInstallController.hasCredentials
                 && !TwoHopInstallController.busy
        repeat: true
        triggeredOnStart: true
        onTriggered: TwoHopInstallController.refreshDiagnostic()
    }
    Timer {
        interval: 1500
        running: root.automatic && root.hasPair && !root.terminal
                  && !TwoHopInstallController.busy && TwoHopInstallController.error.length === 0
                  && !ConnectionController.isConnected && !ConnectionController.isConnectionInProgress
        repeat: true
        onTriggered: TwoHopInstallController.advance()
    }
    Timer {
        interval: 1500
        running: TwoHopInstallController.usersPending && !TwoHopInstallController.busy
                 && !TwoHopInstallController.sharedRotationLocalConflict
                 && TwoHopInstallController.error.length === 0
                 && TwoHopInstallController.hasCredentials
        repeat: true
        onTriggered: TwoHopInstallController.retryUserAction()
    }
    Connections {
        target: TwoHopInstallController
        function onChanged() { root.restorePublicPair() }
        // Mirror the standard installer (goToPageHome + notification): the
        // completed chain is announced instead of a silently finished
        // progress screen.
        function onOperationCompleted() {
            PageController.showNotificationMessage(qsTranslate("PageSetupWizardTwoHop", "The two-hop chain is installed. Connect to the entry server to use it."))
        }
        function onUserProfileReady(profile) {
            if (typeof ExportController !== "undefined" && ExportController)
                ExportController.setTwoHopUserProfile(profile)
            PageController.goToShareConnectionPage(qsTranslate("PageSetupWizardTwoHop", "Two-hop connection"), qsTranslate("PageSetupWizardTwoHop", "Private two-hop profile"),
                                                   qsTranslate("PageSetupWizardTwoHop", "Save AmneziaVPN config"), ".vpn", "amnezia_two_hop")
        }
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
                title: qsTranslate("PageSetupWizardTwoHop", "Chain management")
                description: qsTranslate("PageSetupWizardTwoHop", "The server you entered on the previous screen is the exit node. Add the intermediate node and choose protocols for both legs.")
            }
            NotificationType {
                Layout.fillWidth: true
                Layout.margins: 16
                text: qsTranslate("PageSetupWizardTwoHop", "In development: two-hop deployment requires two Linux x86-64 servers. The full protocol, platform and Internet acceptance matrix is not yet complete. Do not use for production.")
            }
            ColumnLayout {
                // Orphaned pair: manageable journal exists but this device has
                // no profile/server entry (e.g. the server entry was deleted).
                Layout.fillWidth: true
                Layout.margins: 16
                visible: !root.hasPair && TwoHopInstallController.orphanPairIds().length > 0
                spacing: 8
                NotificationType {
                    Layout.fillWidth: true
                    text: qsTranslate("PageSetupWizardTwoHop", "A previously installed chain was found that this device cannot connect through yet. Restore it to issue a profile for this device, or forget it.")
                }
                ButtonType {
                    Layout.fillWidth: true
                    enabled: !TwoHopInstallController.busy
                    text: qsTranslate("PageSetupWizardTwoHop", "Restore chain and issue a profile")
                    onClicked: {
                        var orphans = TwoHopInstallController.orphanPairIds()
                        if (orphans.length > 0) {
                            const refusal = TwoHopInstallController.restoreOrphan(orphans[0])
                            if (refusal.length > 0)
                                root.localError = refusal
                        }
                    }
                }
                ButtonType {
                    Layout.fillWidth: true
                    enabled: !TwoHopInstallController.busy
                    text: qsTranslate("PageSetupWizardTwoHop", "Forget the saved chain")
                    onClicked: {
                        var orphans = TwoHopInstallController.orphanPairIds()
                        if (orphans.length > 0 && TwoHopInstallController.selectPair(orphans[0])) {
                            if (!TwoHopInstallController.forgetSavedPair())
                                root.localError = qsTranslate("PageSetupWizardTwoHop", "Cannot clear the saved chain records right now (an action is running). Retry.")
                        }
                    }
                }
            }
            NotificationType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.hasPair && !TwoHopInstallController.hasCredentials
                text: qsTranslate("PageSetupWizardTwoHop", "Enter the SSH logins of both nodes below to manage this pair: sharing profiles, users and removal.")
            }
            TwoHopHostFields {
                id: entry
                objectName: "twoHopEntryFields"
                Layout.fillWidth: true
                Layout.margins: 16
                title: qsTranslate("PageSetupWizardTwoHop", "Intermediate node")
                protocolLocked: root.hasPair
                protocolSettingsLocked: TwoHopInstallController.busy || (root.hasPair && !root.editingReplacement)
                locked: TwoHopInstallController.busy || (root.hasPair && TwoHopInstallController.hasCredentials)
                        || (!root.hasPair && TwoHopInstallController.review.length > 0)
            }
            TwoHopHostFields {
                id: exit
                objectName: "twoHopExitFields"
                Layout.fillWidth: true
                Layout.margins: 16
                title: qsTranslate("PageSetupWizardTwoHop", "Exit node")
                protocolLocked: root.hasPair
                protocolSettingsLocked: entry.protocolSettingsLocked
                locked: entry.locked
            }
            TextFieldType {
                id: exitReadiness
                objectName: "twoHopReadinessDns"
                Layout.fillWidth: true
                Layout.margins: 16
                enabled: !TwoHopInstallController.busy && (!root.hasPair || root.editingReplacement)
                headerText: qsTranslate("PageSetupWizardTwoHop", "Exit readiness DNS servers (1–4 IPv4 addresses)")
                helperText: qsTranslate("PageSetupWizardTwoHop", "Checked through the exit using both UDP and TCP. Device DNS and split tunneling remain local settings.")
                textField.text: "1.1.1.1, 8.8.8.8"
                textField.maximumLength: 128
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                objectName: "twoHopReplacePairButton"
                visible: TwoHopInstallController.phase === "complete" && TwoHopInstallController.hasCredentials
                         && !TwoHopInstallController.replacementQueued && !root.editingReplacement
                enabled: root.replacementAllowed
                text: qsTranslate("PageSetupWizardTwoHop", "Change protocols or rebuild pair")
                onClicked: root.editingReplacement = true
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: TwoHopInstallController.replacementQueued
                         && (TwoHopInstallController.phase === "complete" || TwoHopInstallController.phase === "removed")
                enabled: !TwoHopInstallController.busy && TwoHopInstallController.hasCredentials
                         && !ConnectionController.isConnected && !ConnectionController.isConnectionInProgress
                text: qsTranslate("PageSetupWizardTwoHop", "Retry saved replacement")
                onClicked: {
                    root.automatic = true
                    TwoHopInstallController.advance()
                }
            }
            NotificationType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.editingReplacement
                text: qsTranslate("PageSetupWizardTwoHop", "Choose new protocols, ports or exit readiness DNS above. Replacing or rebuilding removes the old entry first, then the exit. All old profiles stop working; every device needs a new profile. This is not a seamless update and has no automatic rollback.")
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.editingReplacement
                enabled: root.replacementAllowed
                text: qsTranslate("PageSetupWizardTwoHop", "Review destructive replacement")
                objectName: "twoHopReviewReplacementButton"
                onClicked: replacePair.open()
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.editingReplacement
                text: qsTranslate("PageSetupWizardTwoHop", "Cancel settings changes")
                onClicked: {
                    root.editingReplacement = false
                    const saved = TwoHopInstallController.publicPair
                    entry.restorePublic(saved.entry, saved.entrySpec)
                    exit.restorePublic(saved.exit, saved.exitSpec)
                    exitReadiness.textField.text = saved.resolvers.join(", ")
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                // Same rule as the wizard page: an unfinished saved chain for
                // these same endpoints only offers resume/forget.
                visible: !root.hasPair && !root.matchesSavedUnfinishedPair()
                enabled: !TwoHopInstallController.busy
                text: qsTranslate("PageSetupWizardTwoHop", "Install")
                onClicked: {
                    const resolvers = exitReadiness.textField.text.split(",").map(function(value) {
                        return value.trim()
                    }).filter(function(value) { return value.length > 0 })
                    if (resolvers.length < 1 || resolvers.length > 4) {
                        root.localError = qsTranslate("PageSetupWizardTwoHop", "Enter one to four exit readiness DNS IPv4 addresses.")
                        return
                    }
                    if (TwoHopInstallController.installWithCredentials(entry.credentials(), exit.credentials(),
                              entry.protocol, exit.protocol, entry.vpnPort, exit.vpnPort, "eth0",
                              entry.openVpnTransport, exit.openVpnTransport,
                              entry.headerProtection, exit.headerProtection, resolvers)) {
                        root.localError = ""
                        root.automatic = true
                        entry.clearSecret()
                        exit.clearSecret()
                    } else {
                        // Prefer the controller's specific refusal (invalid
                        // credentials, duplicate saved chain); the generic
                        // hint only when nothing better was set.
                        root.localError = TwoHopInstallController.error.length > 0
                                          ? "" : qsTranslate("PageSetupWizardTwoHop", "Cannot save this installation. Check the selected settings.")
                    }
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                // Re-attach to a pair that is already deployed on these servers
                // (fresh app install, another admin device). Read-only on the
                // servers; restores the local journal from the public record.
                visible: !root.hasPair && !root.matchesSavedUnfinishedPair()
                enabled: !TwoHopInstallController.busy
                text: qsTranslate("PageSetupWizardTwoHop", "Attach to an existing pair on these servers")
                onClicked: {
                    const refusal = TwoHopInstallController.attach(entry.credentials(), exit.credentials())
                    if (refusal.length > 0) {
                        root.localError = refusal
                    } else {
                        root.localError = ""
                        entry.clearSecret()
                        exit.clearSecret()
                    }
                }
            }
            ColumnLayout {
                // Live installation progress: exit node, intermediate node,
                // verification. Replaces the previously frozen-looking screen.
                Layout.fillWidth: true
                Layout.margins: 16
                visible: TwoHopInstallController.installProgress.length > 0
                spacing: 12
                Repeater {
                    model: TwoHopInstallController.installProgress
                    delegate: ColumnLayout {
                        required property var modelData
                        Layout.fillWidth: true
                        spacing: 4
                        Label {
                            text: modelData.title
                            font.bold: true
                            color: AmneziaStyle.color.textPrimary
                            opacity: modelData.state === "pending" ? 0.5 : 1
                        }
                        ProgressBarType {
                            Layout.fillWidth: true
                            indeterminate: modelData.state === "active" && modelData.progress === undefined
                            value: modelData.state === "done" ? 1
                                  : (modelData.progress !== undefined ? modelData.progress : 0)
                        }
                        Label {
                            visible: text.length > 0
                            Layout.fillWidth: true
                            wrapMode: Text.Wrap
                            opacity: 0.7
                            color: modelData.state === "failed" ? AmneziaStyle.color.statusDestructive
                                                               : AmneziaStyle.color.textTertiary
                            text: modelData.state === "failed" ? qsTranslate("PageSetupWizardTwoHop", "Failed: %1").arg(TwoHopInstallController.error)
                                                               : modelData.detail
                        }
                    }
                }
            }
            NotificationType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: !root.hasPair && root.matchesSavedUnfinishedPair()
                text: qsTranslate("PageSetupWizardTwoHop", "This device has an unfinished saved chain for these servers. Continue it, or forget it to start over.")
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: !root.hasPair && root.matchesSavedUnfinishedPair()
                enabled: !TwoHopInstallController.busy
                text: qsTranslate("PageSetupWizardTwoHop", "Forget the saved chain and start over")
                onClicked: {
                    if (!TwoHopInstallController.forgetSavedPair())
                        root.localError = qsTranslate("PageSetupWizardTwoHop", "Cannot clear the saved chain records right now (an action is running). Retry.")
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                // A selected pair without credentials always offers the login
                // form (management unlock); a fresh page only offers resume
                // when the typed endpoints are the saved pair's servers.
                visible: root.hasPair ? !TwoHopInstallController.hasCredentials
                                      : root.matchesSavedUnfinishedPair()
                enabled: !TwoHopInstallController.busy
                text: qsTranslate("PageSetupWizardTwoHop", "Resume saved pair with these SSH logins")
                onClicked: {
                    const refusal = TwoHopInstallController.recover(root.hasPair ? TwoHopInstallController.pairId
                                                                                : TwoHopInstallController.resumablePairId,
                                                                     entry.credentials(), exit.credentials())
                    if (refusal.length === 0) {
                        root.localError = ""
                        root.automatic = true
                        entry.clearSecret()
                        exit.clearSecret()
                        if (TwoHopInstallController.phase === "complete")
                            TwoHopInstallController.refreshUsers()
                    } else {
                        // Exact refusal reason from the controller: which
                        // node, what endpoint was expected, or what record
                        // is damaged. Never a generic mismatch sentence.
                        root.localError = refusal
                    }
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                // Escape hatch for the locked-fields state: saved logins that
                // stopped working (rotated password, changed key) must always
                // be re-enterable without leaving the page.
                visible: root.hasPair && TwoHopInstallController.hasCredentials
                enabled: !TwoHopInstallController.busy
                text: qsTranslate("PageSetupWizardTwoHop", "Change SSH logins")
                onClicked: {
                    TwoHopInstallController.clearCredentials()
                    root.localError = ""
                }
            }
            Label {
                // Technical journal line, not a user status: hidden while the
                // progress bars and diagnostics carry the human-readable state.
                Layout.fillWidth: true
                Layout.margins: 16
                visible: TwoHopInstallController.error.length > 0
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                opacity: 0.6
                color: AmneziaStyle.color.textQuaternary
                text: qsTranslate("PageSetupWizardTwoHop", "Saved pair: %1\nStep: %2").arg(TwoHopInstallController.pairId).arg(TwoHopInstallController.phase)
            }
            Label {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.hasPair && TwoHopInstallController.hasCredentials
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                color: AmneziaStyle.color.textPrimary
                text: root.diagnosticText(TwoHopInstallController.diagnostic)
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.hasPair && TwoHopInstallController.hasCredentials
                enabled: !TwoHopInstallController.busy
                text: qsTranslate("PageSetupWizardTwoHop", "Refresh intermediate node and hop diagnostics")
                onClicked: TwoHopInstallController.refreshDiagnostic()
            }
            NotificationType {
                Layout.fillWidth: true
                Layout.margins: 16
                variant: NotificationType.Error
                selectable: true
                // Both the local action refusal and the controller error are
                // shown; neither masks the other.
                visible: root.localError.length > 0 || TwoHopInstallController.error.length > 0
                text: root.localError.length > 0 && TwoHopInstallController.error.length > 0
                      ? root.localError + "\n" + TwoHopInstallController.error
                      : (root.localError.length > 0 ? root.localError : TwoHopInstallController.error)
            }
            ColumnLayout {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: TwoHopInstallController.phase === "complete" && TwoHopInstallController.hasCredentials
                enabled: !TwoHopInstallController.busy
                Label { text: qsTranslate("PageSetupWizardTwoHop", "Intermediate node users"); font.bold: true; color: AmneziaStyle.color.textPrimary }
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
                    id: userName
                    Layout.fillWidth: true
                    visible: !TwoHopInstallController.sharedUsers
                    headerText: qsTranslate("PageSetupWizardTwoHop", "User name")
                    textField.maximumLength: 128
                }
                ButtonType {
                    Layout.fillWidth: true
                    visible: !TwoHopInstallController.sharedUsers
                    enabled: !TwoHopInstallController.usersPending && userName.textField.text.trim().length > 0
                    text: qsTranslate("PageSetupWizardTwoHop", "Add user")
                    onClicked: TwoHopInstallController.createUser(userName.textField.text.trim())
                }
                ButtonType {
                    Layout.fillWidth: true
                    visible: TwoHopInstallController.sharedUsers
                    enabled: !TwoHopInstallController.usersPending && TwoHopInstallController.users.length > 0
                    text: qsTranslate("PageSetupWizardTwoHop", "Rotate shared password and revoke all old profiles")
                    onClicked: sharedRotation.open()
                }
                Repeater {
                    model: TwoHopInstallController.users
                    delegate: RowLayout {
                        required property var modelData
                        Layout.fillWidth: true
                        Label {
                            Layout.fillWidth: true
                            wrapMode: Text.Wrap
                            textFormat: Text.PlainText
                            color: AmneziaStyle.color.textPrimary
                            text: modelData.name + (modelData.revoked ? qsTranslate("PageSetupWizardTwoHop", " (revoked)") : "")
                        }
                        ButtonType {
                            size: ButtonType.Small
                            variant: ButtonType.Surface
                            enabled: !modelData.revoked && !TwoHopInstallController.usersPending
                            text: qsTranslate("PageSetupWizardTwoHop", "Share")
                            onClicked: TwoHopInstallController.exportUser(modelData.id)
                        }
                        ButtonType {
                            size: ButtonType.Small
                            variant: ButtonType.Destructive
                            visible: !TwoHopInstallController.sharedUsers
                            enabled: !modelData.revoked && !TwoHopInstallController.usersPending
                            text: qsTranslate("PageSetupWizardTwoHop", "Revoke")
                            onClicked: TwoHopInstallController.revokeUser(modelData.id)
                        }
                    }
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
                    onClicked: sharedRotationRebase.open()
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.hasPair && !root.terminal
                enabled: !TwoHopInstallController.busy
                         && !ConnectionController.isConnected && !ConnectionController.isConnectionInProgress
                text: qsTranslate("PageSetupWizardTwoHop", "Retry current step")
                onClicked: {
                    root.automatic = true
                    TwoHopInstallController.advance()
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.hasPair && TwoHopInstallController.phase !== "removed"
                objectName: "twoHopStopPairButton"
                enabled: TwoHopInstallController.phase !== "remove-entry"
                         && TwoHopInstallController.phase !== "remove-exit"
                         && (!TwoHopInstallController.busy || TwoHopInstallController.phase !== "complete")
                text: root.terminal ? qsTranslate("PageSetupWizardTwoHop", "Remove the installation from both servers")
                                    : qsTranslate("PageSetupWizardTwoHop", "Cancel installation")
                onClicked: {
                    const refusal = TwoHopInstallController.requestRemoval()
                    if (refusal.length === 0) {
                        root.automatic = true
                        TwoHopInstallController.advance()
                    } else {
                        root.localError = refusal
                    }
                }
            }
        }
    }
    Dialog {
        id: replacePair
        objectName: "twoHopReplacementConfirmation"
        anchors.centerIn: parent
        modal: true
        title: qsTranslate("PageSetupWizardTwoHop", "Replace the pair and revoke all profiles?")
        standardButtons: Dialog.Ok | Dialog.Cancel
        Label {
            width: Math.min(root.width - 64, 480)
            wrapMode: Text.Wrap
            color: AmneziaStyle.color.textPrimary
            text: qsTranslate("PageSetupWizardTwoHop", "The old pair will be removed entry-first, exit-second before installing the new settings. New keys and an exit identity will be generated. Redistribute profiles to every device. Keep SSH access to both nodes until completion.")
        }
        onAccepted: {
            // VPN or pending-operation state can change while the modal is open.
            if (!root.replacementAllowed) {
                root.localError = qsTranslate("PageSetupWizardTwoHop", "Disconnect the VPN and finish any pending operation before replacing the pair.")
                return
            }
            const resolvers = exitReadiness.textField.text.split(",").map(function(value) {
                return value.trim()
            }).filter(function(value) { return value.length > 0 })
            if (resolvers.length < 1 || resolvers.length > 4) {
                root.localError = qsTranslate("PageSetupWizardTwoHop", "Enter one to four exit readiness DNS IPv4 addresses.")
                return
            }
            if (TwoHopInstallController.approveNative(entry.protocol, exit.protocol,
                    entry.vpnPort, exit.vpnPort, "eth0", entry.openVpnTransport, exit.openVpnTransport,
                    entry.headerProtection, exit.headerProtection, resolvers, true)) {
                root.editingReplacement = false
                root.automatic = true
                TwoHopInstallController.advance()
            } else {
                root.localError = qsTranslate("PageSetupWizardTwoHop", "Cannot save the replacement. The old pair is not replaced; retry any saved operation.")
            }
        }
    }
    Dialog {
        id: sharedRotationRebase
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
        id: sharedRotation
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
