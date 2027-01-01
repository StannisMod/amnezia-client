#ifndef TWOHOPINSTALLUICONTROLLER_H
#define TWOHOPINSTALLUICONTROLLER_H

#include <QObject>
#include <QPointer>
#include <QElapsedTimer>
#include <QThreadPool>
#include <QTimer>
#include <QVariantList>
#include <QJsonArray>
#include <atomic>
#include <memory>
#include "core/controllers/selfhosted/twoHopDeploymentCoordinator.h"

class ConnectionController;

class TwoHopInstallUiController : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString pairId READ pairId NOTIFY changed)
    Q_PROPERTY(QString phase READ phase NOTIFY changed)
    Q_PROPERTY(QString review READ review NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(QString resumePairId READ resumePairId NOTIFY changed)
    // The last pair is offered for resume only while its operation is
    // genuinely unfinished; completed/removed pairs are managed elsewhere.
    Q_PROPERTY(QString resumablePairId READ resumablePairId NOTIFY changed)
    // Reviewed endpoints {entry:{hostName,port,userName}, exit:{...}} of the
    // saved unfinished pair, so the wizard can compare against the hosts the
    // user is typing and only offer resume when they are the same servers.
    Q_PROPERTY(QVariantMap resumableEndpoints READ resumableEndpoints NOTIFY changed)
    Q_PROPERTY(bool hasCredentials READ hasCredentials NOTIFY changed)
    Q_PROPERTY(QVariantList users READ users NOTIFY changed)
    Q_PROPERTY(bool usersPending READ usersPending NOTIFY changed)
    Q_PROPERTY(bool userExportPending READ userExportPending NOTIFY changed)
    Q_PROPERTY(bool purgePending READ purgePending NOTIFY changed)
    Q_PROPERTY(bool sharedUsers READ sharedUsers NOTIFY changed)
    Q_PROPERTY(bool sharedRotationLocalConflict READ sharedRotationLocalConflict NOTIFY changed)
    Q_PROPERTY(QJsonObject publicPair READ publicPair NOTIFY changed)
    Q_PROPERTY(bool replacementQueued READ replacementQueued NOTIFY changed)
    Q_PROPERTY(QString diagnostic READ diagnostic NOTIFY changed)
    // A read-only diagnostic SSH check is in flight. Deliberately NOT the
    // operation busy flag: an automatic observation must never disable the
    // management buttons (measured on the test stand: the periodic hop
    // check toggled busy and the buttons flickered every cycle).
    Q_PROPERTY(bool diagnosticPending READ diagnosticPending NOTIFY changed)
    // True when a two-hop pair exists that the Share page can manage. The
    // home tab bar gates the Share tab on admin-credential servers only,
    // which hid it for two-hop pairs (their SSH logins live in the pair
    // credential store, not in the server entry).
    Q_PROPERTY(bool hasSharablePair READ hasSharablePair NOTIFY changed)
    // Three visible installation stages (exit node, intermediate node, verify)
    // with per-stage state and a live detail line for the progress UI.
    Q_PROPERTY(QVariantList installProgress READ installProgress NOTIFY changed)
    // How many foreign chain ids the servers reported at the refused
    // preflight. Non-zero together with an error means the wizard offers
    // the genuine "remove the old chain and install a new one" action.
    Q_PROPERTY(int foreignPairCount READ foreignPairCount NOTIFY changed)
    // Post-completion SSH listener port move (see TwoHopSshPortMove). The
    // wizard plans it with the install; the management page shows status and
    // retries. Running never blocks chain use - a failure is honest, fixed
    // token text and the chain keeps working on the old port.
    Q_PROPERTY(bool sshPortMoveRunning READ sshPortMoveRunning NOTIFY changed)
    Q_PROPERTY(QVariantMap sshPortMoveStatus READ sshPortMoveStatus NOTIFY changed)
public:
    TwoHopInstallUiController(SecureQSettings *settings, ImportController *importer, QObject *parent = nullptr,
                             ConnectionController *connections = nullptr);
    ~TwoHopInstallUiController() override;
    bool busy() const { return m_busy; }
    QString pairId() const { return m_pairId; }
    QString phase() const;
    QString review() const;
    QString error() const { return m_error; }
    QString resumePairId() const;
    QString resumablePairId() const;
    QVariantMap resumableEndpoints() const;
    bool hasCredentials() const { return m_entry.isValid() && m_exit.isValid() && m_entryPin.valid() && m_exitPin.valid(); }
    QVariantList users() const { return m_users.value("users").toArray().toVariantList(); }
    QVariantList installProgress() const;
    int foreignPairCount() const { return m_foreignEntry.size() + m_foreignExit.size(); }
    bool usersPending() const;
    bool userExportPending() const;
    // A removed pair whose server-side leftover files are not yet deleted:
    // the wizard offers "Finish the chain removal" for exactly this state.
    bool purgePending() const;
    bool sharedUsers() const;
    bool sharedRotationLocalConflict() const;
    QJsonObject publicPair() const;
    bool replacementQueued() const;
    QString diagnostic() const;
    bool diagnosticPending() const { return m_diagnosticPending; }
    bool hasSharablePair() const;
    bool sshPortMoveRunning() const { return m_sshPortMoveRunning; }
    QVariantMap sshPortMoveStatus() const;
    bool dnsEnabled() const;
    bool dnsBusy() const { return m_dnsBusy; }
    QString dnsError() const { return m_dnsError; }
    Q_INVOKABLE void refreshDiagnostic();
    Q_INVOKABLE void expireDiagnostic();
    // Pair-wide AmneziaDNS (server management -> Services tab).
    Q_PROPERTY(bool dnsEnabled READ dnsEnabled NOTIFY changed)
    Q_PROPERTY(bool dnsBusy READ dnsBusy NOTIFY changed)
    Q_PROPERTY(QString dnsError READ dnsError NOTIFY changed)
    Q_INVOKABLE bool enableDns();
    Q_INVOKABLE bool disableDns();
    Q_INVOKABLE bool canManagePair(const QString &pairId) const;
    Q_INVOKABLE void discover(const QJsonObject &entryCredentials, const QJsonObject &exitCredentials);
    Q_INVOKABLE bool approve(const QJsonObject &topology, const QJsonObject &inputs);
    Q_INVOKABLE bool approveNative(const QString &entryProtocol, const QString &exitProtocol,
        int entryPort, int exitPort, const QString &wan,
        const QString &entryOpenVpnTransport = QStringLiteral("udp"),
        const QString &exitOpenVpnTransport = QStringLiteral("udp"),
        bool entryHeaderProtection = false, bool exitHeaderProtection = false,
        const QJsonArray &exitResolvers = QJsonArray(), bool replaceExisting = false);
    // Resume a saved pair with re-entered SSH logins. Returns an empty
    // string on success; on refusal returns the exact translated reason
    // (invalid form, missing journal, damaged inputs, which node's endpoint
    // mismatched and what it must be, broken replacement plan). Matching is
    // host-based: crossed nodes are swapped automatically, not rejected.
    Q_INVOKABLE QString recover(const QString &pairId, const QJsonObject &entryCredentials, const QJsonObject &exitCredentials);
    Q_INVOKABLE void advance();
    // The wizard's "remove the old chain and install a new one" action for
    // the foreign-pair preflight refusal: tears down the foreign chains the
    // servers themselves enumerated, then continues the installation. Empty
    // string = accepted; otherwise the exact translated refusal.
    Q_INVOKABLE QString replaceForeignChain();
    // Persist the stop/cancel request. Empty string = saved; otherwise the
    // exact translated refusal (busy worker, journal already removing).
    Q_INVOKABLE QString requestRemoval();
    Q_INVOKABLE void clearCredentials();
    Q_INVOKABLE bool selectPair(const QString &pairId);
    // The installation wizard always starts a new setup; an unfinished or
    // completed pair stays reachable through the explicit resume action and
    // the server settings page, never through stale in-memory selection.
    Q_INVOKABLE bool beginNewSetup();
    // Escape hatch for an unrecoverable saved pair (lost SSH logins, decom-
    // missioned hosts). Drops only local journals/caches; deployed server
    // residue is explicitly out of scope and must be cleaned separately.
    // A stuck pending user action must never block this local purge.
    Q_INVOKABLE bool forgetSavedPair();
    // Re-attach to a pair deployed earlier: fetches the public admin-recovery
    // record from the entry host over reviewed SSH (run discover() first) and
    // restores the local journal/plans. No server-side effects. Returns an
    // empty string when the attach starts; a non-empty value is the exact
    // translated refusal. Later async failures set error with the specific
    // cause (no chain on the server, unreachable host, ambiguous pair,
    // damaged record) instead of one generic sentence.
    Q_INVOKABLE QString attach(const QJsonObject &entryCredentials, const QJsonObject &exitCredentials);
    // Full-access share: both SSH logins of the pair in one importable config.
    // Only available while the pair is unlocked on this device.
    Q_INVOKABLE QJsonObject adminShareConfig() const;
    // Empty string = accepted; otherwise the exact translated refusal reason
    // (busy, already-selected pair, or the disconnected-VPN gate).
    Q_INVOKABLE QString importAdminShare(const QJsonObject &config);
    // Pairs manageable from this device (journal + stored logins) that have no
    // device profile/server entry, e.g. after the server entry was deleted.
    Q_INVOKABLE QStringList orphanPairIds() const;
    // Restore an orphaned pair from its stored logins. Empty string = the
    // pair is selected and usable; otherwise the exact translated reason.
    Q_INVOKABLE QString restoreOrphan(const QString &pairId);
    // One-click install: discovers and pins both SSH identities internally
    // (TOFU on first contact) and starts the deployment. No fingerprint UI.
    Q_INVOKABLE bool installWithCredentials(const QJsonObject &entryCredentials, const QJsonObject &exitCredentials,
        const QString &entryProtocol, const QString &exitProtocol, int entryPort, int exitPort,
        const QString &wan, const QString &entryOpenVpnTransport, const QString &exitOpenVpnTransport,
        bool entryHeaderProtection, bool exitHeaderProtection, const QJsonArray &exitResolvers,
        int entrySshPortTarget = 0, int exitSshPortTarget = 0);
    // Start (or retry) the saved pair's SSH port move from the management
    // page. Zero targets mean "pick a random high port for every node still
    // listening on its reviewed port". Returns false with error set when
    // there is nothing to move or the pair is not complete on this device.
    Q_INVOKABLE bool requestSshPortMove(int entryTarget, int exitTarget);
    // Russian display text for a fixed ssh port-move failure token.
    Q_INVOKABLE QString sshPortMoveErrorText(const QString &token) const;
private:
    void savePairCredentials();
    bool restorePairCredentials(const QString &pair);
    bool restorePairCredentialsProbe(const QString &pair) const;
    // Fixed-category connect failures mapped to actionable Russian text.
    // Exit-side wording always names the entry as the connecting party:
    // since the via-entry change, the client itself never dials the exit.
    QString reviewedConnectErrorText(const QString &category, bool exitNode) const;
    void publishAdminRecoveryIfNeeded();
    // Auto-trigger of the saved port-move plan: only pending nodes, never a
    // failed one (a failure retries through the explicit management action).
    void applySshPortMoveIfNeeded(bool retryFailed = false);
    // Worker-thread half of the port move: updates the stored credentials
    // and the journal's reviewed endpoint port, then marshals the in-memory
    // credentials to the GUI thread. Empty return means persisted.
    bool persistSshPortRole(const QString &pair, bool exitNode, int port);
    // Refusals are user-visible text and are logged verbatim, so the exact
    // cause is readable from the client log without screen sharing.
    QString recoverInternal(const QString &pairId, const QJsonObject &entryCredentials, const QJsonObject &exitCredentials);
    QString attachInternal(const QJsonObject &entryCredentials, const QJsonObject &exitCredentials);
    QString requestRemovalInternal();
    QString restoreOrphanInternal(const QString &pairId);
public:
    Q_INVOKABLE void refreshUsers();
    Q_INVOKABLE bool createUser(const QString &name);
    // One-tap sharing: issue a fresh entry user and export its profile as
    // soon as the mutation is acknowledged. Result arrives via userProfileReady.
    Q_INVOKABLE bool issueAndExport(const QString &name);
    Q_INVOKABLE bool revokeUser(const QString &id);
    Q_INVOKABLE bool rotateSharedIdentity();
    Q_INVOKABLE void retryUserAction();
    // Timer-driven retry entry point: identical to retryUserAction() but the
    // automatic budget is preserved (a manual retry is a fresh user decision
    // and resets it). The QML retry timers must call THIS one - the raw
    // action reset the counter on every tick and an empty membership list
    // retried forever (measured 2026-12-15).
    Q_INVOKABLE void autoRetryUsers();
    Q_INVOKABLE bool retrySharedRotationWithCurrentSettings();
    // Returns true only when the export actually started (a pending record
    // was saved and the worker launched); callers use false to keep or fail
    // their export intent instead of silently dropping it.
    Q_INVOKABLE bool exportUser(const QString &id);
    Q_INVOKABLE void cancelUserExport();
signals:
    void changed();
    void userProfileReady(const QJsonObject &profile);
    // Emitted exactly once when a worker transitioned the operation to
    // Complete (install or resume finished): the wizard pages announce the
    // completion and leave the progress screen, mirroring the standard
    // installer flow (goToPageHome + showNotificationMessage).
    void operationCompleted();
private:
#ifdef AMNEZIA_BUILD_TESTS
    friend class TwoHopSshWorkerTest;
#endif
    static bool sharedRotationMembershipReady(const amnezia::TwoHopWorkerResult &current, amnezia::ErrorCode &error);
    static std::optional<amnezia::ServerCredentials> credentials(const QJsonObject &value);
    void finish(const QString &error);
    bool queueUserAction(const QString &action, const QString &id, const QString &name);
    bool queueReplacement(const QJsonObject &topology, const QJsonObject &inputs);
    bool startReplacementAfterRemoval();
    void runUserOperation(const QString &kind, const QJsonObject &action = {});
    void resumeExportAfterIssue(bool membershipObserved);
    // Controller-owned retry of a parked user operation (busy list/mutation).
    // The Share page's QML timer died with the page and stranded the pending
    // state (measured 2026-12-13); these survive page changes.
    void scheduleUsersRetry();
    bool toggleDns(bool enable);
    SecureQSettings *m_settings;
    ImportController *m_importer;
    QPointer<ConnectionController> m_connections;
    bool m_requireDisconnected = false;
    QThreadPool m_pool;
    std::shared_ptr<std::atomic_bool> m_stopping = std::make_shared<std::atomic_bool>(false);
    amnezia::ServerCredentials m_entry, m_exit;
    amnezia::SshIdentity m_entryPin, m_exitPin;
    QString m_pairId, m_error;
    QString m_exportAfterIssue, m_issueAfterList;
    // Set when the issued profile must be imported for this device instead of
    // being shown on the share page (automatic issuance after attach).
    bool m_importIssuedProfile = false;
    // Shared-password pairs cannot issue per-user profiles; the attached
    // device exports the current shared profile once the user list arrives.
    bool m_exportSharedAfterList = false;
    bool m_busy = false;
    // Live staged-upload progress for the install UI (GUI thread only,
    // updated via queued invocations from the advance worker).
    int m_progressDone = 0;
    int m_progressTotal = 0;
    // Foreign pair ids each node reported at the refused preflight (strict
    // UUIDs, re-parsed from the latest failure receipt). They gate the
    // visible replace button, and the coordinator receives them only while
    // the user actually chose the replace action: a plain Retry must stay
    // non-destructive. The teardown is idempotent per request binding, so
    // an armed replace keeps re-sending the same targets on every advance.
    QStringList m_foreignEntry, m_foreignExit;
    bool m_replaceArmed = false;
    bool m_usersRefreshPending = false;
    QJsonObject m_users;
    // Retry state for a parked users operation; attempts are consecutive
    // automatic retries only (manual user actions reset the counter).
    QTimer m_usersRetryTimer;
    int m_usersRetryAttempts = 0;
    bool m_usersRetryAutomatic = false;
    QString m_diagnostic = QStringLiteral("unknown");
    QString m_diagnosticPair;
    QElapsedTimer m_diagnosticAge;
    bool m_diagnosticPending = false;
    // Pair-wide AmneziaDNS toggle state (Services tab).
    bool m_dnsBusy = false;
    QString m_dnsError;
    // SSH port-move worker is in flight (GUI thread flag; the runnable
    // itself runs on the serialized m_pool like every other SSH action).
    bool m_sshPortMoveRunning = false;
};
#endif
