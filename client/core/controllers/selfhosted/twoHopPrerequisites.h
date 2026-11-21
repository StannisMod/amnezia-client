#ifndef TWOHOPPREREQUISITES_H
#define TWOHOPPREREQUISITES_H
#include "twoHopSshWorker.h"

namespace amnezia {
class TwoHopPrerequisites
{
public:
    static TwoHopWorkerResult ensure(const TwoHopOperation &operation, const QString &role,
        SecureQSettings &settings, TwoHopSshTransport &transport, bool retryFailed = false);
};
}
#endif
