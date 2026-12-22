#ifndef TWOHOPDEPLOYMENTCOORDINATOR_H
#define TWOHOPDEPLOYMENTCOORDINATOR_H

#include "twoHopDeploymentJournal.h"
#include "twoHopSshWorker.h"
#include <functional>
#include "core/models/selfhosted/twoHopConnectionCheck.h"

class ImportController;

namespace amnezia {
// Production owner for exactly two independently authenticated pinned sessions.
// No transport becomes available until both reviewed endpoints have connected.
class TwoHopReviewedSessions
{
public:
    static std::unique_ptr<TwoHopReviewedSessions> open(const TwoHopDeploymentJournal &journal,
        const ServerCredentials &entry, const ServerCredentials &exit,
        QString *exitFailureCategory = nullptr, bool *failureIsEntrySide = nullptr);
    TwoHopPinnedTransport &entry() { return m_entryTransport; }
    TwoHopPinnedTransport &exit() { return m_exitTransport; }
private:
    TwoHopReviewedSessions() : m_entryTransport(m_entry), m_exitTransport(m_exit) {}
    // Declaration order is the teardown order: the exit session (and its
    // jump through the entry) destructs first, while m_entry still owns a
    // live reviewed session for the channel to close against.
    PinnedSshSession m_entry;
    PinnedSshSession m_exit;
    TwoHopPinnedTransport m_entryTransport;
    TwoHopPinnedTransport m_exitTransport;
};

class TwoHopDeploymentCoordinator
{
public:
    static bool retireRemovedPrivateState(const TwoHopDeploymentJournal &journal, SecureQSettings &settings);
    // Both removal acknowledgements are durable: retire the local private
    // caches and delete the pair's leftover directory from both hosts
    // (idempotent, recorded under Conf/twoHopPurged/<pairId>). A failed or
    // interrupted purge keeps the step unfinished so a retry re-enters here.
    static TwoHopWorkerResult finishRemoval(const TwoHopDeploymentJournal &journal, SecureQSettings &settings,
        TwoHopSshTransport &entry, TwoHopSshTransport &exit);
    struct Inputs {
        QJsonObject entryProtocolSpec;
        QJsonObject exitProtocolSpec;
        QJsonObject exitHealth;
        QJsonObject entryNetwork;
        QJsonObject entryRuntime;
        QJsonObject toJson() const;
        static std::optional<Inputs> fromJson(const QJsonObject &value, const TwoHopConfig &topology);
    };
    static bool saveInputs(const TwoHopDeploymentJournal &journal, const Inputs &inputs, SecureQSettings &settings);
    static std::optional<Inputs> loadInputs(const TwoHopDeploymentJournal &journal, SecureQSettings &settings);
    // Production single-step dispatcher; caller schedules retries, never builds
    // concurrently. Only the reviewed pair owner supplies management transports.
    // The optional progress sink receives live staged-upload progress
    // (files complete, files total) for the install UI. The replace target
    // lists carry the foreign pair ids each node reported at the refused
    // preflight: when non-empty the advance first tears those foreign chains
    // down (the wizard's explicit "remove the old chain and install a new
    // one" action) and then re-runs the normal preflight.
    static TwoHopWorkerResult advance(TwoHopDeploymentJournal &journal, const Inputs &inputs,
        SecureQSettings &settings, TwoHopReviewedSessions &sessions, ImportController &importer,
        bool retryPrerequisites = false, const TwoHopProgressFn &progress = {},
        const QStringList &replaceEntryTargets = {}, const QStringList &replaceExitTargets = {});
    static TwoHopWorkerResult preflight(TwoHopDeploymentJournal &journal,
        SecureQSettings &settings, TwoHopSshTransport &entry, TwoHopSshTransport &exit);
    static std::optional<TwoHopHealthEndpoint> preparedExitHealth(
        const TwoHopDeploymentJournal &journal, SecureQSettings &settings);
    static TwoHopWorkerResult activateAndImportDevice(TwoHopDeploymentJournal &journal,
        SecureQSettings &settings, TwoHopSshTransport &entry, ImportController &importer);
    // Sink must durably/idempotently save private profile data, without logging.
    // Completion is installation bookkeeping, never VPN Connected authority.
    static TwoHopWorkerResult activateAndSaveDevice(TwoHopDeploymentJournal &journal,
        SecureQSettings &settings, TwoHopSshTransport &entry,
        const std::function<ErrorCode(const QByteArray &)> &savePrivate);
    static TwoHopWorkerResult verifyClosed(TwoHopDeploymentJournal &journal,
        SecureQSettings &settings, TwoHopSshTransport &entry);
    // Reconciles image -> identity -> material -> persistent exit service.
    // Completion advances PrepareExit only; it is never current path proof.
    static TwoHopWorkerResult prepareExit(TwoHopDeploymentJournal &journal,
        const QJsonObject &protocolSpec, const QJsonObject &health,
        SecureQSettings &settings, TwoHopSshTransport &exit, const TwoHopProgressFn &progress = {});
    static TwoHopWorkerResult prepareEntry(TwoHopDeploymentJournal &journal,
        const QJsonObject &protocolSpec, const QJsonObject &network, const QJsonObject &runtime,
        SecureQSettings &settings, TwoHopSshTransport &entry, TwoHopSshTransport &exit,
        const TwoHopProgressFn &progress = {});
    // Runs at most one removal action. Caller supplies the corresponding
    // reviewed/pinned transport; never opens a fallback management connection.
    static TwoHopWorkerResult removeNext(TwoHopDeploymentJournal &journal,
        SecureQSettings &settings, TwoHopSshTransport &entry, TwoHopSshTransport &exit,
        const TwoHopProgressFn &progress = {});
};
}
#endif
