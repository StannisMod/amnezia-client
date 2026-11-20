#ifndef TWOHOPDEPLOYMENTCOORDINATOR_H
#define TWOHOPDEPLOYMENTCOORDINATOR_H

#include "twoHopDeploymentJournal.h"
#include "twoHopSshWorker.h"
#include <functional>
#include "core/models/selfhosted/twoHopConnectionCheck.h"

class ImportController;

namespace amnezia {
class TwoHopDeploymentCoordinator
{
public:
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
        SecureQSettings &settings, TwoHopSshTransport &exit);
    static TwoHopWorkerResult prepareEntry(TwoHopDeploymentJournal &journal,
        const QJsonObject &protocolSpec, const QJsonObject &network, const QJsonObject &runtime,
        SecureQSettings &settings, TwoHopSshTransport &entry, TwoHopSshTransport &exit);
    // Runs at most one removal action. Caller supplies the corresponding
    // reviewed/pinned transport; never opens a fallback management connection.
    static TwoHopWorkerResult removeNext(TwoHopDeploymentJournal &journal,
        SecureQSettings &settings, TwoHopSshTransport &entry, TwoHopSshTransport &exit);
};
}
#endif
