#include "twoHopDeploymentCoordinator.h"

#include <QCryptographicHash>
#include <QJsonDocument>

namespace amnezia {
TwoHopWorkerResult TwoHopDeploymentCoordinator::removeNext(TwoHopDeploymentJournal &journal,
    SecureQSettings &settings, TwoHopSshTransport &entry, TwoHopSshTransport &exit)
{
    const auto failed = [] { return TwoHopWorkerResult {ErrorCode::SshInternalError, false, {}}; };
    auto operation = journal.operation();
    if (operation.step != TwoHopOperation::Step::RemoveEntry
        && operation.step != TwoHopOperation::Step::RemoveExit)
        return failed();
    // Reconstruct against durable original plans before persisting a transition.
    const auto makePlan = [&](const TwoHopOperation &op) -> std::optional<TwoHopServiceRemovalPlan> {
        if (op.step == TwoHopOperation::Step::RemoveEntry) {
            const auto parent = TwoHopSshWorker::pendingEntry(op.topology.id, settings);
            return parent ? TwoHopServiceRemovalPlan::create(op, *parent) : std::nullopt;
        }
        const auto parent = TwoHopSshWorker::pendingExitService(op.topology.id, settings);
        return parent ? TwoHopServiceRemovalPlan::create(op, *parent) : std::nullopt;
    };
    if (!operation.pending) {
        auto next = operation;
        if (!next.begin() || !makePlan(next) || !journal.begin(settings))
            return failed();
        operation = journal.operation();
    }
    const auto plan = makePlan(operation);
    if (!plan)
        return failed();
    auto result = TwoHopSshWorker::removeServicePersisted(operation, *plan, settings,
        plan->isEntry() ? entry : exit);
    if (result.error != ErrorCode::NoError || !result.complete)
        return result;
    const auto digest = QString::fromLatin1(QCryptographicHash::hash(
        QJsonDocument(result.receipt).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
    if (!journal.acknowledge(operation, plan->requestDigest(), digest, settings))
        return failed(); // exact remote replay remains safe after local sync failure
    return result;
}
}
