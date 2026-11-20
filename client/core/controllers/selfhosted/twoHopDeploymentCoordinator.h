#ifndef TWOHOPDEPLOYMENTCOORDINATOR_H
#define TWOHOPDEPLOYMENTCOORDINATOR_H

#include "twoHopDeploymentJournal.h"
#include "twoHopSshWorker.h"

namespace amnezia {
class TwoHopDeploymentCoordinator
{
public:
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
