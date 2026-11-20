#ifndef TWOHOPDEPLOYMENTCOORDINATOR_H
#define TWOHOPDEPLOYMENTCOORDINATOR_H

#include "twoHopDeploymentJournal.h"
#include "twoHopSshWorker.h"

namespace amnezia {
class TwoHopDeploymentCoordinator
{
public:
    // Runs at most one removal action. Caller supplies the corresponding
    // reviewed/pinned transport; never opens a fallback management connection.
    static TwoHopWorkerResult removeNext(TwoHopDeploymentJournal &journal,
        SecureQSettings &settings, TwoHopSshTransport &entry, TwoHopSshTransport &exit);
};
}
#endif
