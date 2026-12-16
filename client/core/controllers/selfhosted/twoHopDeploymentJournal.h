#ifndef TWOHOPDEPLOYMENTJOURNAL_H
#define TWOHOPDEPLOYMENTJOURNAL_H

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <optional>
#include "core/models/selfhosted/twoHopConfig.h"
#include "core/utils/selfhosted/pinnedSshSession.h"

class SecureQSettings;

namespace amnezia {
// Public cross-host journal. Never accepts profiles, passwords or admin keys.
// One application coordinator owns it; compare-before-write rejects stale
// in-process snapshots. Remote workers independently serialize their effects.
class TwoHopDeploymentJournal
{
public:
    static std::optional<TwoHopDeploymentJournal> create(const TwoHopConfig &topology,
        const ServerCredentials &entry, const SshIdentity &reviewedEntry,
        const ServerCredentials &exit, const SshIdentity &reviewedExit);
    static std::optional<TwoHopDeploymentJournal> fromJson(const QJsonObject &record);
    static std::optional<TwoHopDeploymentJournal> load(const QString &pairId, SecureQSettings &settings);
    QJsonObject toJson() const;
    TwoHopOperation operation() const { return m_operation; }
    std::optional<TwoHopOperation> interruptedOperation() const { return m_interrupted; }
    SshIdentity reviewedIdentity(bool exit, const ServerCredentials &credentials) const;
    // The reviewed endpoint (hostName/userName/port/address) a resume attempt
    // must match. Used to render the exact expected values in refusals.
    QJsonObject reviewedEndpoint(bool exit) const { return exit ? m_exit : m_entry; }
    bool begin(SecureQSettings &settings);
    bool acknowledge(const TwoHopOperation &expected, const QString &requestDigest,
        const QString &receiptDigest, SecureQSettings &settings);
    // Rewrites one reviewed endpoint's SSH port after the verified port move
    // (dual -> finalize) of a completed pair. Full fromJson round-trip and
    // the same compare-before-write discipline as every other journal write;
    // refuses out-of-range ports and records that changed since this
    // instance was loaded. Idempotent when the port already matches.
    bool updateReviewedPort(bool exitNode, int port, SecureQSettings &settings);
    bool requestRemoval(SecureQSettings &settings);
    bool persistInitial(SecureQSettings &settings);
private:
    bool replace(const TwoHopDeploymentJournal &next, SecureQSettings &settings);
    QByteArray bytes() const;
    TwoHopOperation m_operation;
    QJsonObject m_entry;
    QJsonObject m_exit;
    QJsonArray m_history;
    std::optional<TwoHopOperation> m_interrupted;
};
}
#endif
