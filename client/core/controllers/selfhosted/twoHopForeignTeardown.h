#ifndef TWOHOPFOREIGNTEARDOWN_H
#define TWOHOPFOREIGNTEARDOWN_H

#include <QString>
#include <QStringList>
#include "twoHopSshWorker.h"

class SecureQSettings;

namespace amnezia {
// Removes a foreign two-hop chain (a pair this device has no journal for)
// from one node so a fresh installation can pass its preflight probe.
//
// The action is the user's explicit "remove the old chain and install a new
// one" from the wizard: the targets are exactly the pair ids the node's own
// preflight probe enumerated, validated as strict UUIDs, and the recipe is
// generated from a fixed embedded template whose only variable part is that
// validated list. Like the prerequisites job it runs inside a pinned
// oneshot systemd unit whose every property is re-validated through
// systemctl show before any result is trusted, and it refuses to report
// completion unless the node verifies clean.
class TwoHopForeignTeardown
{
public:
    // Empty targets never launch anything: ensure() is a no-op success, so
    // the coordinator can call it unconditionally on the replace path.
    static TwoHopWorkerResult ensure(const TwoHopOperation &operation, const QString &role,
        const QStringList &targets, SecureQSettings &settings, TwoHopSshTransport &transport,
        bool retryFailed);
};
}
#endif
