import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import PageEnum 1.0
import Style 1.0
import "../Controls2"
import "../Components"

PageType {
    id: root
    property bool automatic: false
    property string localError: ""
    function diagnosticText(code) {
        switch (code) {
        case "ready": return qsTr("Fresh hop readiness confirmed. This is not the device VPN Connected check.")
        case "entry-unreachable": return qsTr("Intermediate node SSH control channel is unreachable. Transit and exit state are unknown.")
        case "exit-readiness-failed": return qsTr("The exit authenticated a failed readiness check. Its configured Internet probes failed.")
        case "transit-unconfirmed": return qsTr("No authenticated hop response. Transit, exit availability or filtering may be responsible.")
        case "adapter-unavailable": return qsTr("The entry transit adapter is unavailable.")
        case "stale": return qsTr("Diagnostic observation expired. Refresh to check again.")
        default: return qsTr("Diagnostic state is unknown. No current readiness is inferred.")
        }
    }
    readonly property bool hasPair: TwoHopInstallController.pairId.length > 0
    readonly property bool terminal: TwoHopInstallController.phase === "complete"
                                     || TwoHopInstallController.phase === "removed"
    // One-shot guard for the completion navigation (measured 2026-12-15:
    // onChanged fired again after completion - diagnostic observation,
    // user-operation finish - and every emission pushed ANOTHER management
    // page onto the stack; the wizard page below never dies, so the pushes
    // accumulated unboundedly and froze the UI to death).
    property bool completionNavigated: false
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
    // The saved unfinished chain only competes with a fresh install when the
    // typed endpoints are the same two servers (either side assignment, the
    // first wizard screen prefills the exit). Different servers keep
    // Install/Attach available: a stale saved chain must never block a
    // legitimate new deployment.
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
        // The bounded controller-owned retry, never the raw action: the raw
        // path resets the automatic budget on every tick, so an empty
        // membership list retried forever (measured 2026-12-15).
        onTriggered: TwoHopInstallController.autoRetryUsers()
    }
    Connections {
        target: TwoHopInstallController
        function onChanged() {
            root.restorePublicPair()
            const phase = TwoHopInstallController.phase
            // Re-arm for the next operation: a second install from this same
            // (still alive) wizard page must navigate on completion too.
            if (phase !== "complete" && phase !== "removed")
                root.completionNavigated = false
            if (root.automatic && phase === "complete" && !root.completionNavigated) {
                root.completionNavigated = true
                PageController.goToPage(PageEnum.PageChainManagement)
            }
        }
        // Mirror the standard installer (goToPageHome + notification): the
        // completed chain is announced instead of a silently finished
        // progress screen.
        function onOperationCompleted() {
            PageController.showNotificationMessage(qsTr("The two-hop chain is installed. Connect to the entry server to use it."))
            if ((root.automatic || TwoHopInstallController.phase === "complete")
                    && !root.completionNavigated) {
                root.completionNavigated = true
                PageController.goToPage(PageEnum.PageChainManagement)
            }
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
                title: root.hasPair && root.terminal ? qsTr("Chain management") : qsTr("Chain installation")
                description: qsTr("The server you entered on the previous screen is the exit node. Add the intermediate node and choose protocols for both legs.")
            }
            NotificationType {
                Layout.fillWidth: true
                Layout.margins: 16
                text: qsTr("In development: two-hop deployment requires two Linux x86-64 servers. The full protocol, platform and Internet acceptance matrix is not yet complete. Do not use for production.")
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
                    text: qsTr("A previously installed chain was found that this device cannot connect through yet. Restore it to issue a profile for this device, or forget it.")
                }
                ButtonType {
                    Layout.fillWidth: true
                    enabled: !TwoHopInstallController.busy
                    text: qsTr("Restore chain and issue a profile")
                    onClicked: {
                        var orphans = TwoHopInstallController.orphanPairIds()
                        if (orphans.length === 0) return
                        const refusal = TwoHopInstallController.restoreOrphan(orphans[0])
                        if (refusal.length > 0)
                            root.localError = refusal
                        else
                            PageController.goToPage(PageEnum.PageChainManagement)
                    }
                }
                ButtonType {
                    Layout.fillWidth: true
                    enabled: !TwoHopInstallController.busy
                    text: qsTr("Forget the saved chain")
                    onClicked: {
                        var orphans = TwoHopInstallController.orphanPairIds()
                        if (orphans.length > 0 && TwoHopInstallController.selectPair(orphans[0])) {
                            if (!TwoHopInstallController.forgetSavedPair())
                                root.localError = qsTr("Cannot clear the saved chain records right now (an action is running). Retry.")
                        }
                    }
                }
            }
            NotificationType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.hasPair && !TwoHopInstallController.hasCredentials
                text: qsTr("Enter the SSH logins of both nodes below to manage this pair: sharing profiles, users and removal.")
            }
            TwoHopHostFields {
                id: entry
                objectName: "twoHopEntryFields"
                Layout.fillWidth: true
                Layout.margins: 16
                title: qsTr("Intermediate node")
                protocolLocked: root.hasPair
                protocolSettingsLocked: TwoHopInstallController.busy || root.hasPair
                locked: TwoHopInstallController.busy || (root.hasPair && TwoHopInstallController.hasCredentials)
                        || (!root.hasPair && TwoHopInstallController.review.length > 0)
                offerPortMove: portMoveOffer.checked
            }
            CheckBoxType {
                id: portMoveOffer
                objectName: "twoHopPortMoveOffer"
                Layout.fillWidth: true
                Layout.margins: 16
                // Contextual validity: offered only while some node still
                // sits on the scanner-exposed port 22; a user-chosen
                // non-standard port is respected and never re-moved.
                visible: !root.hasPair
                         && (entry.endpointPort === 22 || exit.endpointPort === 22)
                enabled: !TwoHopInstallController.busy
                checked: true
                text: qsTr("Move SSH off port 22 after setup (recommended)")
            }
            TwoHopHostFields {
                id: exit
                objectName: "twoHopExitFields"
                Layout.fillWidth: true
                Layout.margins: 16
                title: qsTr("Exit node")
                protocolLocked: root.hasPair
                protocolSettingsLocked: entry.protocolSettingsLocked
                locked: entry.locked
                offerPortMove: portMoveOffer.checked
            }
            TextFieldType {
                id: exitReadiness
                objectName: "twoHopReadinessDns"
                Layout.fillWidth: true
                Layout.margins: 16
                visible: !root.hasPair
                enabled: !TwoHopInstallController.busy && !root.hasPair
                headerText: qsTr("Exit readiness DNS servers (1–4 IPv4 addresses)")
                helperText: qsTr("Checked through the exit using both UDP and TCP. Device DNS and split tunneling remain local settings.")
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
                text: qsTr("Retry saved replacement")
                onClicked: {
                    root.automatic = true
                    TwoHopInstallController.advance()
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                // An unfinished saved chain for these same servers exists: the only
                // correct action is Resume (or an explicit forget). Install
                // and Attach would create a duplicate pair over the same
                // endpoints, so they are not offered at all. A removed pair
                // no longer blocks a fresh install.
                visible: (!root.hasPair || TwoHopInstallController.phase === "removed")
                         && !root.matchesSavedUnfinishedPair()
                enabled: !TwoHopInstallController.busy
                text: qsTr("Install")
                onClicked: {
                    const resolvers = exitReadiness.textField.text.split(",").map(function(value) {
                        return value.trim()
                    }).filter(function(value) { return value.length > 0 })
                    if (resolvers.length < 1 || resolvers.length > 4) {
                        root.localError = qsTr("Enter one to four exit readiness DNS IPv4 addresses.")
                        return
                    }
                    // A checked port move with a bad target must be a visible
                    // error, never a silent skip of the feature.
                    const entryTarget = entry.sshPortMoveTarget()
                    const exitTarget = exit.sshPortMoveTarget()
                    if (entryTarget < 0 || exitTarget < 0) {
                        root.localError = qsTr("Enter a valid new SSH port (1024–65535), or uncheck the port move.")
                        return
                    }
                    if (TwoHopInstallController.installWithCredentials(entry.credentials(), exit.credentials(),
                              entry.protocol, exit.protocol, entry.vpnPort, exit.vpnPort, "eth0",
                              entry.openVpnTransport, exit.openVpnTransport,
                              entry.headerProtection, exit.headerProtection, resolvers,
                              entryTarget, exitTarget)) {
                        root.localError = ""
                        root.automatic = true
                        entry.clearSecret()
                        exit.clearSecret()
                    } else {
                        // Prefer the controller's specific error (invalid
                        // credentials, duplicate saved chain); the generic
                        // hint only when nothing better was set.
                        root.localError = TwoHopInstallController.error.length > 0
                                          ? "" : qsTr("Cannot save this installation. Check the selected settings.")
                    }
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                // Search, not a claim: the app cannot know what these servers
                // hold until it connects. The chain may exist (installed from
                // another device) or not; a miss gives a clear "not found".
                visible: (!root.hasPair || TwoHopInstallController.phase === "removed")
                         && !root.matchesSavedUnfinishedPair()
                enabled: !TwoHopInstallController.busy
                text: qsTr("Search these servers for an existing chain and attach to it")
                onClicked: {
                    const refusal = TwoHopInstallController.attach(entry.credentials(), exit.credentials())
                    if (refusal.length > 0) {
                        root.localError = refusal
                    } else {
                        root.localError = ""
                        entry.clearSecret()
                        exit.clearSecret()
                        PageController.goToPage(PageEnum.PageChainManagement)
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
                            // The bar's own visible must track the column's:
                            // Item.visible does not inherit, so a bar inside a
                            // hidden column kept its indeterminate sweep
                            // animation running forever on the GUI thread
                            // (measured 2026-12-15 as a permanent UI freeze
                            // on software-rendered systems).
                            visible: progressStages.visible
                            // A failed stage is a red bar, not a second copy
                            // of the error text: the page's bottom
                            // notification is the single error surface
                            // (measured 2026-12-22: the error showed twice -
                            // under the stage and at the bottom).
                            barColor: modelData.state === "failed"
                                      ? AmneziaStyle.color.statusDestructive
                                      : AmneziaStyle.color.accentLight
                            // Determinate while worker files upload (live
                            // fraction from the staging transfer); indeterminate
                            // for an active step without measurable progress.
                            indeterminate: modelData.state === "active" && modelData.progress === undefined
                            value: modelData.state === "done" || modelData.state === "failed" ? 1
                                  : (modelData.progress !== undefined ? modelData.progress : 0)
                        }
                        Label {
                            visible: text.length > 0
                            Layout.fillWidth: true
                            wrapMode: Text.Wrap
                            opacity: 0.7
                            color: modelData.state === "failed" ? AmneziaStyle.color.statusDestructive
                                                               : AmneziaStyle.color.textTertiary
                            // The non-error detail line only: failures speak
                            // through the red bar and the bottom notification.
                            text: modelData.state === "failed" ? qsTr("Failed")
                                                               : modelData.detail
                        }
                    }
                }
            }
            NotificationType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: !root.hasPair && root.matchesSavedUnfinishedPair()
                text: qsTr("This device has an unfinished saved chain for these servers. Continue it, or forget it to start over.")
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: !root.hasPair && root.matchesSavedUnfinishedPair()
                enabled: !TwoHopInstallController.busy
                text: qsTr("Forget the saved chain and start over")
                onClicked: {
                    if (!TwoHopInstallController.forgetSavedPair())
                        root.localError = qsTr("Cannot clear the saved chain records right now (an action is running). Retry.")
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                // A selected pair without credentials always offers the login
                // form (management unlock); a fresh wizard only offers resume
                // when the typed endpoints are the saved pair's servers. A
                // removed pair cannot be resumed - it no longer exists.
                visible: root.hasPair ? !TwoHopInstallController.hasCredentials
                                      && TwoHopInstallController.phase !== "removed"
                                      : root.matchesSavedUnfinishedPair()
                enabled: !TwoHopInstallController.busy
                text: qsTr("Resume saved pair with these SSH logins")
                onClicked: {
                    const refusal = TwoHopInstallController.recover(root.hasPair ? TwoHopInstallController.pairId
                                                                                  : TwoHopInstallController.resumablePairId,
                                                                     entry.credentials(), exit.credentials())
                    if (refusal.length === 0) {
                        root.localError = ""
                        root.automatic = true
                        entry.clearSecret()
                        exit.clearSecret()
                        if (TwoHopInstallController.phase === "complete") {
                            PageController.goToPage(PageEnum.PageChainManagement)
                        }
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
                // be re-enterable without leaving the page. Hidden, not
                // disabled, while an operation runs: a disabled button that
                // cannot apply in the current state reads as a dead control.
                // Measured 2026-12-16: "!busy" alone blinked the button at
                // every inter-step gap of the automatic run (busy drops for
                // the ~1.5s advance-timer window), making the column read as
                // a button flipping between "Cancel installation" and this.
                // The in-flight signal is the automatic chain itself: hide
                // for its whole duration, show again on the error pause (the
                // classic broken-logins case) and in terminal states.
                visible: root.hasPair && TwoHopInstallController.hasCredentials
                         && !TwoHopInstallController.busy
                         // Never during an active installation or removal:
                         // swapping logins mid-chain is undefined behavior
                         // (already-acked steps ran under the reviewed
                         // identity; the chain would continue under another).
                         // The only in-flight exits are Retry and Cancel.
                         // automatic stays true after completion, so the
                         // terminal clause keeps the escape hatch there.
                         && (!root.automatic || root.terminal)
                enabled: !TwoHopInstallController.busy
                objectName: "twoHopChangeLoginsButton"
                text: qsTr("Change SSH logins")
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
                text: qsTr("Saved pair: %1\nStep: %2").arg(TwoHopInstallController.pairId).arg(TwoHopInstallController.phase)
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
                // Retry applies only after a failed step; while the wizard is
                // installing there is nothing to retry yet (measured
                // 2026-12-15: the button sat disabled through the whole
                // install looking like a dead control).
                visible: root.hasPair && !root.terminal
                         && TwoHopInstallController.error.length > 0
                enabled: !TwoHopInstallController.busy
                         && !ConnectionController.isConnected && !ConnectionController.isConnectionInProgress
                text: qsTr("Retry current step")
                onClicked: {
                    root.automatic = true
                    TwoHopInstallController.advance()
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                objectName: "twoHopReplaceForeignButton"
                // The genuine replace path for the foreign-pair refusal: the
                // servers reported the exact old-chain ids, this action
                // removes them and continues the installation. Shown only
                // when that list exists - a destructive button must never
                // appear without measured targets (measured 2026-12-22: the
                // only offered "cancel" removed nothing foreign and the
                // install looped on the same refusal forever).
                visible: root.hasPair && !root.terminal
                         && TwoHopInstallController.foreignPairCount > 0
                         && TwoHopInstallController.error.length > 0
                enabled: !TwoHopInstallController.busy
                         && !ConnectionController.isConnected && !ConnectionController.isConnectionInProgress
                text: qsTr("Remove the old chain and install the new one")
                onClicked: {
                    const refusal = TwoHopInstallController.replaceForeignChain()
                    if (refusal.length > 0) {
                        root.localError = refusal
                    } else {
                        root.localError = ""
                        root.automatic = true
                    }
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                // The removal is acknowledged but the servers still hold the
                // pair's leftover files; Finish deletes them (idempotent).
                // Without saved logins the controller asks for them first.
                visible: root.hasPair && TwoHopInstallController.phase === "removed"
                         && TwoHopInstallController.purgePending
                enabled: !TwoHopInstallController.busy
                         && !ConnectionController.isConnected && !ConnectionController.isConnectionInProgress
                text: qsTr("Finish the chain removal")
                onClicked: {
                    root.automatic = true
                    TwoHopInstallController.advance()
                }
            }
            ButtonType {
                Layout.fillWidth: true
                Layout.margins: 16
                visible: root.hasPair && !root.terminal
                objectName: "twoHopStopPairButton"
                enabled: TwoHopInstallController.phase !== "remove-entry"
                         && TwoHopInstallController.phase !== "remove-exit"
                         && (!TwoHopInstallController.busy || TwoHopInstallController.phase !== "complete")
                text: root.terminal ? qsTr("Remove the installation from both servers")
                                    : qsTr("Cancel installation")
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
}
