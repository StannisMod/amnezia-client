#ifndef TWOHOPSSHWORKER_H
#define TWOHOPSSHWORKER_H

#include <QByteArray>
#include <QJsonObject>
#include <QMap>
#include <optional>
#include "core/models/selfhosted/twoHopConfig.h"
#include "core/utils/commonStructs.h"
#include "core/utils/errorCodes.h"
#include "twoHopWorkerBundle.h"

class SshSession;
class SecureQSettings;

namespace amnezia {
class PinnedSshSession;

// Extracts a fixed two-hop failure token (two_hop_*_failed[:category]) from
// raw command stderr. Returns an empty string for anything else: arbitrary
// stderr text never reaches the UI.
QString twoHopPublicDiagnostic(const QByteArray &raw);

class TwoHopSshTransport
{
public:
    virtual ~TwoHopSshTransport() = default;
    virtual ErrorCode runPublicCommand(const QString &command, QByteArray &output) = 0;
    // Runs the command and additionally collects a bounded stderr tail for
    // diagnostics. Implementations must never log it; callers validate the
    // retained bytes against the fixed two-hop failure-token pattern.
    virtual ErrorCode runPublicCommand(const QString &command, QByteArray &output, QByteArray &diagnostic)
    {
        diagnostic.clear();
        return runPublicCommand(command, output);
    }
    virtual ErrorCode uploadPrivate(const QString &path, const QByteArray &payload) = 0;
    virtual ErrorCode downloadPrivate(const QString &, qint64, const QByteArray &, QByteArray &payload)
    {
        payload.clear();
        return ErrorCode::SshInternalError;
    }
};

// Reuses the caller's existing per-host SSH session. The referenced session and
// credentials must outlive the synchronous worker call.
class TwoHopSessionTransport final : public TwoHopSshTransport
{
public:
    TwoHopSessionTransport(SshSession &session, const ServerCredentials &credentials);
    ErrorCode runPublicCommand(const QString &command, QByteArray &output) override;
    ErrorCode runPublicCommand(const QString &command, QByteArray &output, QByteArray &diagnostic) override;
    ErrorCode uploadPrivate(const QString &path, const QByteArray &payload) override;
private:
    SshSession &m_session;
    const ServerCredentials &m_credentials;
};

class TwoHopPinnedTransport final : public TwoHopSshTransport
{
public:
    explicit TwoHopPinnedTransport(PinnedSshSession &session) : m_session(session) {}
    ErrorCode runPublicCommand(const QString &command, QByteArray &output) override;
    ErrorCode runPublicCommand(const QString &command, QByteArray &output, QByteArray &diagnostic) override;
    ErrorCode uploadPrivate(const QString &path, const QByteArray &payload) override;
    ErrorCode downloadPrivate(const QString &path, qint64 bytes, const QByteArray &sha256, QByteArray &payload) override;
private:
    PinnedSshSession &m_session;
};

class TwoHopEntryPlan
{
public:
    // Caller must durably retain the pending operation and this request before
    // execute(). This plan contains private gateway bytes: never log/export it
    // as a user profile or store it in ordinary unencrypted settings.
    static std::optional<TwoHopEntryPlan> create(const TwoHopOperation &operation,
                                                const QJsonObject &gateway,
                                                const QJsonObject &runtime);
    // Recover polling from the persisted public request, including an older
    // worker bundle after an application upgrade. Cannot re-upload secrets.
    static std::optional<TwoHopEntryPlan> resume(const TwoHopOperation &operation,
                                                const QJsonObject &request);
    QJsonObject request() const { return m_request; }
    QString requestDigest() const;
    QString bundleDigest() const { return m_bundleDigest; }
    QString pairId() const { return m_request.value("pairId").toString(); }
private:
    friend class TwoHopSshWorker;
    QJsonObject m_request;
    QByteArray m_gateway;
    QByteArray m_requestBytes;
    TwoHopWorkerBundle m_bundle;
    QString m_bundleDigest;
};

struct TwoHopWorkerResult {
    ErrorCode error = ErrorCode::InternalError;
    bool complete = false;
    QJsonObject receipt;
    // Fixed-category failure token collected from worker stderr, e.g.
    // "two_hop_exit_service_failed:foreign_exit_host_container". Empty unless
    // the failing command printed a token matching the known safe pattern.
    QString diagnostic;
};

class TwoHopImagePlan
{
public:
    static std::optional<TwoHopImagePlan> create(const TwoHopOperation &operation);
    static std::optional<TwoHopImagePlan> resume(const TwoHopOperation &operation, const QJsonObject &request);
    QJsonObject request() const { return m_request; }
    QString requestDigest() const;
    QString pairId() const { return m_request.value("pairId").toString(); }
    QString role() const { return m_request.value("role").toString(); }
    QString bundleDigest() const { return m_request.value("workerBundle").toString(); }
private:
    friend class TwoHopSshWorker;
    TwoHopWorkerBundle m_bundle;
    QByteArray m_context;
    QJsonObject m_request;
    QByteArray m_requestBytes;
    // Optional CI-published image ref for this exact context; out-of-band
    // hint only, verified server-side against the immutable source label.
    QString m_prebuiltImage;
};

class TwoHopExitIdentityPlan
{
public:
    static std::optional<TwoHopExitIdentityPlan> create(const TwoHopOperation &operation,
        const QJsonObject &completedImageReceipt);
    static std::optional<TwoHopExitIdentityPlan> resume(const TwoHopOperation &operation, const QJsonObject &request);
    QJsonObject request() const { return m_request; }
    QString requestDigest() const;
    QString pairId() const { return m_request.value("pairId").toString(); }
    QString bundleDigest() const { return m_request.value("workerBundle").toString(); }
private:
    friend class TwoHopSshWorker;
    QJsonObject m_request;
    QByteArray m_requestBytes;
};

class TwoHopExitMaterialPlan
{
public:
    static std::optional<TwoHopExitMaterialPlan> create(const TwoHopOperation &operation,
        const QJsonObject &completedIdentityReceipt, const QJsonObject &protocolSpec);
    static std::optional<TwoHopExitMaterialPlan> resume(const TwoHopOperation &operation, const QJsonObject &request);
    QJsonObject request() const { return m_request; }
    QString requestDigest() const;
    QString pairId() const { return m_request.value("pairId").toString(); }
    QString bundleDigest() const { return m_request.value("workerBundle").toString(); }
private:
    friend class TwoHopSshWorker;
    QJsonObject m_request;
    QByteArray m_requestBytes;
};

// Public process-supervision plan only. Completion never authorizes admission
// or device profile issuance; authenticated full-path verification is separate.
class TwoHopExitServicePlan
{
public:
    static std::optional<TwoHopExitServicePlan> create(const TwoHopOperation &operation,
        const TwoHopExitMaterialPlan &material, const QJsonObject &completedMaterialReceipt,
        const QJsonObject &completedIdentityReceipt, const QJsonObject &health);
    static std::optional<TwoHopExitServicePlan> resume(const TwoHopOperation &operation, const QJsonObject &request);
    QJsonObject request() const { return m_request; }
    QString requestDigest() const;
    QString pairId() const { return m_request.value("pairId").toString(); }
    QString bundleDigest() const { return m_request.value("workerBundle").toString(); }
private:
    QJsonObject m_request;
};

class TwoHopEntryMaterialPlan
{
public:
    static std::optional<TwoHopEntryMaterialPlan> create(const TwoHopOperation &operation,
        const QJsonObject &completedImageReceipt, const QJsonObject &protocolSpec);
    static std::optional<TwoHopEntryMaterialPlan> resume(const TwoHopOperation &operation, const QJsonObject &request);
    QJsonObject request() const { return m_request; }
    QString requestDigest() const;
    QString pairId() const { return m_request.value("pairId").toString(); }
    QString bundleDigest() const { return m_request.value("workerBundle").toString(); }
private:
    QJsonObject m_request;
};

class TwoHopEntryActivationPlan
{
public:
    static std::optional<TwoHopEntryActivationPlan> create(
        const TwoHopOperation &operation, const TwoHopEntryPlan &preparedEntry);
    static std::optional<TwoHopEntryActivationPlan> resume(const TwoHopOperation &operation,
        const QJsonObject &request, const TwoHopEntryPlan &preparedEntry);
    QJsonObject request() const { return m_request; }
    QJsonObject entryRequest() const { return m_entryRequest; }
    QString requestDigest() const;
    QString pairId() const { return m_request.value("pairId").toString(); }
    QString bundleDigest() const { return m_request.value("workerBundle").toString(); }
private:
    QJsonObject m_request;
    QJsonObject m_entryRequest;
};

class TwoHopServiceRemovalPlan
{
public:
    static std::optional<TwoHopServiceRemovalPlan> create(const TwoHopOperation &operation,
        const TwoHopEntryPlan &entry);
    static std::optional<TwoHopServiceRemovalPlan> create(const TwoHopOperation &operation,
        const TwoHopExitServicePlan &exit);
    QJsonObject request() const { return m_request; }
    QJsonObject serviceRequest() const { return m_serviceRequest; }
    QString requestDigest() const;
    QString pairId() const { return m_request.value("pairId").toString(); }
    QString bundleDigest() const { return m_request.value("workerBundle").toString(); }
    bool isEntry() const { return m_request.value("step") == "remove-entry"; }
private:
    static std::optional<TwoHopServiceRemovalPlan> build(const TwoHopOperation &operation,
        const QJsonObject &service, bool entry);
    QJsonObject m_request;
    QJsonObject m_serviceRequest;
};

class TwoHopSshWorker
{
public:
    static bool validPublicProtocolSpec(const QJsonObject &spec, const QString &expectedProtocol);
    static TwoHopWorkerResult listEntryUsers(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport);
    static TwoHopWorkerResult diagnoseEntry(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport);
    static bool entryUserExportMatchesCurrentState(const TwoHopEntryPlan &plan, const QJsonObject &action,
        const QJsonObject &users);
    static ErrorCode cleanEntryUserTransfersPersisted(const QString &pairId, SecureQSettings &settings,
        TwoHopSshTransport &transport);
    static TwoHopWorkerResult manageEntryUserPersisted(const TwoHopEntryPlan &plan, const QJsonObject &action,
        SecureQSettings &settings, TwoHopSshTransport &transport);
    // Pair-wide AmneziaDNS toggle. Durable request first, idempotent per
    // identity, applied on the exit host and then on the entry host; both
    // receipts are validated field by field before local state is committed.
    static TwoHopWorkerResult setPairDnsPersisted(bool enable, const QString &pairId,
        const TwoHopEntryPlan &entry, const TwoHopExitServicePlan &exitService,
        SecureQSettings &settings, TwoHopSshTransport &entryTransport, TwoHopSshTransport &exitTransport);
    static bool pairDnsEnabled(const QString &pairId, const SecureQSettings &settings);
    // Private payload is committed to secure settings before cleanup is allowed.
    static ErrorCode fetchEntryUserProfilePersisted(const TwoHopEntryPlan &plan, const QJsonObject &action,
        const QString &materialDigest, SecureQSettings &settings, TwoHopSshTransport &transport, QByteArray &payload,
        bool *pending = nullptr);
    static ErrorCode cleanEntryUserProfilePersisted(const TwoHopEntryPlan &plan, const QJsonObject &action,
        const QString &materialDigest, SecureQSettings &settings, TwoHopSshTransport &transport);
    static ErrorCode discardEntryUserProfilePersisted(const TwoHopEntryPlan &plan, const QJsonObject &action,
        const QString &materialDigest, SecureQSettings &settings, TwoHopSshTransport &transport);
    static TwoHopWorkerResult verifyEntryClosedPersisted(const TwoHopOperation &operation,
        const TwoHopEntryPlan &prepared, SecureQSettings &settings, TwoHopSshTransport &transport);
    static TwoHopWorkerResult removeServicePersisted(const TwoHopOperation &operation,
        const TwoHopServiceRemovalPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport);
    static TwoHopWorkerResult verifyUnpreparedRoleAbsentPersisted(const TwoHopOperation &operation,
        SecureQSettings &settings, TwoHopSshTransport &transport);
    static TwoHopWorkerResult rollbackPartialRolePersisted(const TwoHopOperation &operation,
        SecureQSettings &settings, TwoHopSshTransport &transport, const TwoHopProgressFn &progress = {});
    // Post-acknowledgement cleanup: delete the pair's now-unreferenced
    // /opt/amnezia/two-hop/<pairId> directory from one host. Idempotent.
    static ErrorCode purgeRemovedPairState(const QString &pairId, TwoHopSshTransport &transport);
    // Validate a bounded stderr failure token (two_hop_<job>_failed[:category]).
    static QString publicDiagnosticToken(const QByteArray &raw);
    static TwoHopWorkerResult activateEntryPersisted(const TwoHopOperation &operation,
        const TwoHopEntryActivationPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport);
    static std::optional<TwoHopEntryActivationPlan> pendingEntryActivation(const QString &pairId,
        SecureQSettings &settings, TwoHopOperation *operation = nullptr);
    // Output contains a device private key. Never log/store in public settings.
    static ErrorCode fetchDeviceProfile(const TwoHopOperation &operation, const TwoHopEntryActivationPlan &plan,
        const QJsonObject &completedActivationReceipt, const QJsonObject &completedMaterialReceipt,
        TwoHopSshTransport &transport, QByteArray &payload, bool *pending = nullptr);
    static ErrorCode cleanDeviceProfile(const TwoHopOperation &operation, const TwoHopEntryActivationPlan &plan,
        const QJsonObject &completedActivationReceipt, const QJsonObject &completedMaterialReceipt,
        const QByteArray &privateSnapshot, TwoHopSshTransport &transport);
    static TwoHopWorkerResult initializeEntryMaterialPersisted(const TwoHopOperation &operation,
        const TwoHopEntryMaterialPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport);
    static std::optional<TwoHopEntryMaterialPlan> pendingEntryMaterial(const QString &pairId,
        SecureQSettings &settings, TwoHopOperation *operation = nullptr);
    static TwoHopWorkerResult installEntryServicePersisted(const TwoHopOperation &operation,
        const TwoHopEntryPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport,
        const TwoHopProgressFn &progress = {});
    static TwoHopWorkerResult pollEntryService(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport);
    static TwoHopWorkerResult prepareExitServicePersisted(const TwoHopOperation &operation,
        const TwoHopExitServicePlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport);
    static std::optional<TwoHopExitServicePlan> pendingExitService(const QString &pairId,
        SecureQSettings &settings, TwoHopOperation *operation = nullptr);
    static TwoHopWorkerResult pollExitService(const TwoHopExitServicePlan &plan, TwoHopSshTransport &transport);
    // Only closed prepare-entry of ALREADY staged images/volumes is supported.
    // No activation, profile issuance or operation acknowledgement is implicit.
    static TwoHopWorkerResult prepareEntry(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport,
        SecureQSettings *settings = nullptr);
    // Persist only the public operation/request before any SSH effects. Exact
    // retries are allowed; conflicting pending work requires reconciliation.
    static TwoHopWorkerResult prepareEntryPersisted(const TwoHopOperation &operation,
        const TwoHopEntryPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport);
    // Public admin-recovery record: the completed journal, plans and receipts
    // (never credentials, device profiles or admin keys). Published on the
    // entry host so a fresh installation can re-attach to an existing pair
    // after a reviewed-SSH fingerprint check.
    static QByteArray assembleAdminRecovery(SecureQSettings &settings, const QString &pairId);
    static bool restoreAdminRecovery(SecureQSettings &settings, const QString &pairId, const QByteArray &record);
    static ErrorCode uploadAdminRecovery(TwoHopSshTransport &transport, const QString &pairId, const QByteArray &record);
    static ErrorCode downloadAdminRecovery(TwoHopSshTransport &transport, const QString &pairId, QByteArray &record);
    static std::optional<TwoHopEntryPlan> pendingEntry(const QString &pairId,
        SecureQSettings &settings, TwoHopOperation *operation = nullptr);
    static TwoHopWorkerResult pollEntry(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport);
    static TwoHopWorkerResult prepareImagePersisted(const TwoHopOperation &operation,
        const TwoHopImagePlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport,
        const TwoHopProgressFn &progress = {});
    static std::optional<TwoHopImagePlan> pendingImage(const QString &pairId, const QString &role,
        SecureQSettings &settings, TwoHopOperation *operation = nullptr);
    static TwoHopWorkerResult pollImage(const TwoHopImagePlan &plan, TwoHopSshTransport &transport);
    static TwoHopWorkerResult initializeExitIdentityPersisted(const TwoHopOperation &operation,
        const TwoHopExitIdentityPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport);
    static std::optional<TwoHopExitIdentityPlan> pendingExitIdentity(const QString &pairId,
        SecureQSettings &settings, TwoHopOperation *operation = nullptr);
    static TwoHopWorkerResult initializeExitMaterialPersisted(const TwoHopOperation &operation,
        const TwoHopExitMaterialPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport);
    static std::optional<TwoHopExitMaterialPlan> pendingExitMaterial(const QString &pairId,
        SecureQSettings &settings, TwoHopOperation *operation = nullptr);
    // Private output: never log, export as a user profile or persist in public settings.
    static ErrorCode fetchExitServiceClient(const TwoHopOperation &operation,
        const TwoHopExitMaterialPlan &plan, const QJsonObject &completedMaterialReceipt,
        TwoHopSshTransport &transport, QByteArray &payload);
    static std::optional<TwoHopEntryPlan> entryFromServiceClient(
        const TwoHopOperation &entryOperation, const TwoHopOperation &exitOperation,
        const TwoHopExitMaterialPlan &materialPlan, const QJsonObject &completedMaterialReceipt,
        const QByteArray &privateSnapshot, const QJsonObject &network, const QJsonObject &runtime,
        const QJsonObject &proxyTargets = {});
    static ErrorCode cleanExitServiceClient(const TwoHopOperation &operation,
        const TwoHopExitMaterialPlan &plan, const QJsonObject &completedMaterialReceipt,
        const QByteArray &privateSnapshot, TwoHopSshTransport &transport);
private:
    static TwoHopWorkerResult stageEntry(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport,
        SecureQSettings *settings = nullptr, const TwoHopProgressFn &progress = {});
};
}
#endif
