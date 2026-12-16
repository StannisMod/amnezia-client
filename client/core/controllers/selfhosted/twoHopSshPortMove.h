#ifndef TWOHOPSSHPORTMOVE_H
#define TWOHOPSSHPORTMOVE_H

#include <QJsonObject>
#include <QString>
#include <functional>
#include <optional>
#include "twoHopWorkerBundle.h"

class SecureQSettings;

namespace amnezia {
class TwoHopSshTransport;

// Deployment-driven SSH listener port move for a reviewed pair. Vanilla
// servers ship sshd on port 22 under constant internet scanner noise;
// measured 2026-12-16, that noise correlated with hour-long blackholes of
// new TCP flows to a deployment host while established sessions survived.
// After a chain completes, both nodes' listener moves to a high port in the
// only safe order (dual -> client-verified -> persist credentials -> drop
// the scanner-exposed port), so future management and recovery connects
// never depend on the noisiest port on the internet.
//
// The plan is durable and per-pair; runNode is re-entrant: every phase is
// idempotent on the worker, and the client persists the new port only after
// its own outside verification succeeded while BOTH ports still listen, so
// an interruption at any point leaves the stored port pointing at a
// listening port. A failed node is never fatal: the worker self-heals the
// listener, runNode reverts any persisted port, and the chain keeps working
// on the old port.
struct TwoHopSshPortNode {
    bool enabled = false;
    int from = 0; // reviewed port the client connected on before the move
    int to = 0;   // verified high port the listener moves to
    QString state;  // "" pending, "finalized", "failed"
    QString failure; // fixed token from the failure set below, else empty
};

struct TwoHopSshPortPlan {
    QString pairId;
    QString operationId;
    TwoHopSshPortNode entry;
    TwoHopSshPortNode exit;
    bool anyWork() const { return entry.enabled || exit.enabled; }
    bool allFinalized() const;
};

class TwoHopSshPortMove
{
public:
    // Fixed failure tokens; the UI maps these to Russian text, never the
    // reverse of remote or libssh strings.
    static const QStringList &failureTokens();
    // Loads and strictly validates the durable per-pair plan record.
    static std::optional<TwoHopSshPortPlan> load(const QString &pairId, SecureQSettings &settings);
    static bool save(const TwoHopSshPortPlan &plan, SecureQSettings &settings);
    // Validates and mints a new plan. A node participates only when its
    // reviewed port (from) is supplied; to must be an unprivileged port
    // different from from.
    static std::optional<TwoHopSshPortPlan> create(const QString &pairId,
        const std::optional<int> &entryFrom, int entryTo,
        const std::optional<int> &exitFrom, int exitTo);
    // Executes one node's move over the already-open reviewed session:
    // stage the worker bundle, dual-listen, verify the target from the
    // client (verifyTarget), persist the new port (persistPort), finalize,
    // record the durable success. Returns "" on success (including a node
    // that is disabled or already finalized); on failure returns one of
    // failureTokens() - after reverting any persisted port and letting the
    // worker self-heal the listener. persistPort/verifyTarget run on the
    // caller's thread.
    static QString runNode(const TwoHopSshPortPlan &plan, bool exitNode, SecureQSettings &settings,
        TwoHopSshTransport &transport, const std::function<bool(int port)> &persistPort,
        const std::function<QString(int port)> &verifyTarget,
        const TwoHopProgressFn &progress = {});
    // Maps a PinnedSshSession connect category from the target-port
    // verification onto the fixed token set.
    static QString verifyFailureToken(const QString &connectCategory);
    // Maps a connect category from the management session itself (the port
    // the client already uses) onto the fixed token set.
    static QString connectFailureToken(const QString &connectCategory);
};
}
#endif
