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
    readonly property bool hasPair: TwoHopInstallController.pairId.length > 0
    readonly property bool terminal: TwoHopInstallController.phase === "complete"
                                     || TwoHopInstallController.phase === "removed"
    // Live port-move state from the controller (re-read on every changed()).
    readonly property var sshPortMove: TwoHopInstallController.sshPortMoveStatus
    function sshPortMoveLineText() {
        const status = root.sshPortMove
        if (!status || status.pairId === undefined)
            return ""
        if (status.running === true)
            return qsTranslate("PageSetupWizardTwoHop", "Moving the nodes' SSH ports to high ports…")
        if (status.allFinalized === true)
            return qsTranslate("PageSetupWizardTwoHop", "SSH ports moved off 22: intermediate node %1, exit node %2.")
                .arg(status.entry.to).arg(status.exit.to)
        const describe = function(node, role) {
            if (!node || !node.enabled)
                return ""
            if (node.state === "failed")
                return qsTranslate("PageSetupWizardTwoHop", "%1: %2").arg(role)
                    .arg(TwoHopInstallController.sshPortMoveErrorText(node.failure))
            if (node.state === "finalized")
                return qsTranslate("PageSetupWizardTwoHop", "%1 moved to port %2.").arg(role).arg(node.to)
            return qsTranslate("PageSetupWizardTwoHop", "%1 will move to port %2 after the chain completes.")
                .arg(role).arg(node.to)
        }
        const parts = []
        const entryText = describe(status.entry, qsTranslate("PageSetupWizardTwoHop", "Intermediate node"))
        const exitText = describe(status.exit, qsTranslate("PageSetupWizardTwoHop", "Exit node"))
        if (entryText.length > 0) parts.push(entryText)
        if (exitText.length > 0) parts.push(exitText)
        return parts.join("\n")
    }
    function restorePublicPair() {
        if (root.hasPair && !TwoHopInstallController.hasCredentials) {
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
    // Human-readable protocol of a saved leg spec — same names as the
    // wizard selector model.
    function protocolName(spec) {
        if (!spec) return ""
        if (spec.protocol === "amnezia-awg2") return "AmneziaWG 2"
        if (spec.protocol === "amnezia-openvpn") return spec.transport === "tcp" ? "OpenVPN (TCP)" : "OpenVPN (UDP)"
        if (spec.protocol === "amnezia-ssxray") return "Shadowsocks (Xray, TCP/UDP)"
        if (spec.protocol === "amnezia-xray") return "VLESS (Reality, TCP)"
        return "WireGuard"
    }
    // Same rule as the setup wizard page: the saved unfinished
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
        // Purely in-memory staleness check; the diagnostic property itself
        // goes "stale" after a minute, this marker expires it after two.
        interval: 15000
        running: root.hasPair
        repeat: true
        onTriggered: TwoHopInstallController.expireDiagnostic()
    }
    Timer {
        // One observation when the page opens (or when credentials appear):
        // no periodic re-refresh loop. The check runs under its own
        // diagnosticPending flag and never disables the management buttons;
        // further observations are the user's Refresh click.
        interval: 60000
        running: root.hasPair && TwoHopInstallController.hasCredentials
                 && !TwoHopInstallController.busy
        repeat: false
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
    Connections {
        target: TwoHopInstallController
        function onChanged() { root.restorePublicPair() }
        // Mirror the standard installer (goToPageHome + notification): the
        // completed chain is announced instead of a silently finished
        // progress screen.
        function onOperationCompleted() {
            PageController.showNotificationMessage(qsTranslate("PageSetupWizardTwoHop", "The two-hop chain is installed. Connect to the entry server to use it."))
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
                description: root.hasPair
                    ? qsTranslate("PageSetupWizardTwoHop", "Read-only summary of the installed chain. Sharing and users live on the Share page; destructive changes use the buttons below.")
                    : qsTranslate("PageSetupWizardTwoHop", "The server you entered on the previous screen is the exit node. Add the intermediate node and choose protocols for both legs.")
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
            ColumnLayout {
                // Read-only installed-chain summary. A completed pair cannot
                // change its endpoints, SSH logins, keys or protocols in
                // place: editable-looking fields belong to the fresh wizard
                // and the explicit destructive replacement flow only. The
                // data comes from the reviewed journal record.
                id: installedSummary
                objectName: "twoHopInstalledSummary"
                Layout.fillWidth: true
                Layout.margins: 16
                spacing: 8
                visible: root.hasPair && TwoHopInstallController.hasCredentials
                Label {
                    Layout.fillWidth: true
                    font.bold: true
                    font.pixelSize: 16
                    color: AmneziaStyle.color.textPrimary
                    text: qsTranslate("PageSetupWizardTwoHop", "Installed chain")
                }
                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    color: AmneziaStyle.color.textSecondary
                    text: qsTranslate("PageSetupWizardTwoHop", "Intermediate node") + ": "
                          + TwoHopInstallController.publicPair.entry.hostName + ":"
                          + TwoHopInstallController.publicPair.entry.port + " ("
                          + TwoHopInstallController.publicPair.entry.userName + "), "
                          + qsTranslate("PageSetupWizardTwoHop", "VPN protocol") + " — "
                          + root.protocolName(TwoHopInstallController.publicPair.entrySpec) + ", "
                          + qsTranslate("PageSetupWizardTwoHop", "VPN port") + " "
                          + TwoHopInstallController.publicPair.entrySpec.port
                }
                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    color: AmneziaStyle.color.textSecondary
                    text: qsTranslate("PageSetupWizardTwoHop", "Exit node") + ": "
                          + TwoHopInstallController.publicPair.exit.hostName + ":"
                          + TwoHopInstallController.publicPair.exit.port + " ("
                          + TwoHopInstallController.publicPair.exit.userName + "), "
                          + qsTranslate("PageSetupWizardTwoHop", "VPN protocol") + " — "
                          + root.protocolName(TwoHopInstallController.publicPair.exitSpec) + ", "
                          + qsTranslate("PageSetupWizardTwoHop", "VPN port") + " "
                          + TwoHopInstallController.publicPair.exitSpec.port
                }
                Label {
                    Layout.fillWidth: true
                    wrapMode: Text.Wrap
                    color: AmneziaStyle.color.textSecondary
                    visible: TwoHopInstallController.publicPair.resolvers !== undefined
                    text: qsTranslate("PageSetupWizardTwoHop", "Exit readiness DNS") + ": "
                          + TwoHopInstallController.publicPair.resolvers.join(", ")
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
                // The credential/protocol fields exist for the fresh wizard
                // and the management unlock (missing SSH logins) only — never
                // as a pseudo-editable view of a completed pair: a completed
                // pair cannot change endpoints, logins, keys or protocols
                // in place (the read-only summary replaces the fields).
                visible: !root.hasPair || !TwoHopInstallController.hasCredentials
                title: qsTranslate("PageSetupWizardTwoHop", "Intermediate node")
                protocolLocked: root.hasPair
                protocolSettingsLocked: TwoHopInstallController.busy || root.hasPair
                locked: TwoHopInstallController.busy || (root.hasPair && TwoHopInstallController.hasCredentials)
                        || (!root.hasPair && TwoHopInstallController.review.length > 0)
            }
            TwoHopHostFields {
                id: exit
                objectName: "twoHopExitFields"
                Layout.fillWidth: true
                Layout.margins: 16
                visible: entry.visible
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
                visible: !root.hasPair
                enabled: !TwoHopInstallController.busy && !root.hasPair
                headerText: qsTranslate("PageSetupWizardTwoHop", "Exit readiness DNS servers (1–4 IPv4 addresses)")
                helperText: qsTranslate("PageSetupWizardTwoHop", "Checked through the exit using both UDP and TCP. Device DNS and split tunneling remain local settings.")
                textField.text: "1.1.1.1, 8.8.8.8"
                textField.maximumLength: 128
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
                id: progressStages
                // Live installation progress: exit node, intermediate node,
                // verification. Replaces the previously frozen-looking screen.
                Layout.fillWidth: true
                Layout.margins: 16
                visible: TwoHopInstallController.installProgress.length > 0 && !root.terminal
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
                            // See PageSetupWizardTwoHop: the bar's own visible
                            // tracks the column so a hidden column stops the
                            // indeterminate sweep animation for good.
                            visible: progressStages.visible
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
                variant: ButtonType.Secondary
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
                         && TwoHopInstallController.diagnostic !== "unknown"
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                color: AmneziaStyle.color.textPrimary
                text: root.diagnosticText(TwoHopInstallController.diagnostic)
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.hasPair && TwoHopInstallController.hasCredentials
                enabled: !TwoHopInstallController.busy && !TwoHopInstallController.diagnosticPending
                text: qsTranslate("PageSetupWizardTwoHop", "Refresh intermediate node and hop diagnostics")
                onClicked: TwoHopInstallController.refreshDiagnostic()
            }
            Label {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.hasPair && TwoHopInstallController.hasCredentials
                         && root.sshPortMoveLineText().length > 0
                textFormat: Text.PlainText
                wrapMode: Text.Wrap
                color: AmneziaStyle.color.textPrimary
                text: root.sshPortMoveLineText()
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                objectName: "twoHopPortMoveButton"
                // Offered exactly while a reviewed port is still the
                // scanner-exposed 22 and no finalized plan covers it; a
                // failed move stays retryable here (never a dead end).
                visible: root.hasPair && TwoHopInstallController.hasCredentials
                         && (root.sshPortMove.offered === true || root.sshPortMove.running === true)
                enabled: !TwoHopInstallController.busy && !TwoHopInstallController.sshPortMoveRunning
                text: root.sshPortMove.running === true
                      ? qsTranslate("PageSetupWizardTwoHop", "Moving SSH ports…")
                      : (root.sshPortMove.entry !== undefined
                         ? qsTranslate("PageSetupWizardTwoHop", "Retry the SSH port move")
                         : qsTranslate("PageSetupWizardTwoHop", "Move SSH ports off 22"))
                onClicked: {
                    if (!TwoHopInstallController.requestSshPortMove(0, 0))
                        root.localError = TwoHopInstallController.error.length > 0
                                          ? "" : qsTranslate("PageSetupWizardTwoHop", "Cannot start the SSH port move now. Retry.")
                }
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
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                // The removal is acknowledged but the servers still hold the
                // pair's leftover files; Finish deletes them (idempotent).
                // Without saved logins the controller asks for them first.
                visible: TwoHopInstallController.phase === "removed"
                         && TwoHopInstallController.purgePending
                enabled: !TwoHopInstallController.busy
                text: qsTranslate("PageSetupWizardTwoHop", "Finish the chain removal")
                onClicked: {
                    root.automatic = true
                    TwoHopInstallController.advance()
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                // Removal finished on the servers AND its leftovers are
                // deleted: the only meaningful local action left is clearing
                // the saved records. Never a dead end, and never an escape
                // hatch that orphans server residue (Finish comes first).
                visible: TwoHopInstallController.phase === "removed"
                         && !TwoHopInstallController.purgePending
                enabled: !TwoHopInstallController.busy
                text: qsTranslate("PageSetupWizardTwoHop", "Forget the removed pair records")
                onClicked: {
                    if (!TwoHopInstallController.forgetSavedPair()) {
                        root.localError = qsTranslate("PageSetupWizardTwoHop", "Cannot clear the saved chain records right now (an action is running). Retry.")
                    } else {
                        PageController.goToPageHome()
                    }
                }
            }
        }
    }
}
