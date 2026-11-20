#include "twoHopDeploymentCoordinator.h"

#include <QCryptographicHash>
#include <QJsonDocument>
#include "secureQSettings.h"
#include "importController.h"

namespace amnezia {
std::unique_ptr<TwoHopReviewedSessions> TwoHopReviewedSessions::open(
    const TwoHopDeploymentJournal &journal, const ServerCredentials &entry, const ServerCredentials &exit)
{
    const auto entryPin = journal.reviewedIdentity(false, entry);
    const auto exitPin = journal.reviewedIdentity(true, exit);
    // Validate both before authenticating either. Credentials remain caller-owned
    // and are never added to the public deployment journal.
    if (!entry.isValid() || !exit.isValid() || entry.port > 65535 || exit.port > 65535
        || !entryPin.valid() || !exitPin.valid())
        return {};
    auto sessions = std::unique_ptr<TwoHopReviewedSessions>(new TwoHopReviewedSessions);
    if (!sessions->m_entry.connect(entry, entryPin).isEmpty()
        || !sessions->m_exit.connect(exit, exitPin).isEmpty())
        return {};
    return sessions;
}

std::optional<TwoHopHealthEndpoint> TwoHopDeploymentCoordinator::preparedExitHealth(
    const TwoHopDeploymentJournal &journal, SecureQSettings &settings)
{
    const auto current = journal.operation();
    TwoHopOperation materialOperation, serviceOperation;
    const auto material = TwoHopSshWorker::pendingExitMaterial(current.topology.id, settings, &materialOperation);
    const auto service = TwoHopSshWorker::pendingExitService(current.topology.id, settings, &serviceOperation);
    const auto receipts = QJsonDocument::fromJson(settings.value(
        "Conf/twoHopExitPreparation/" + current.topology.id).toByteArray()).object();
    if (!material || !service || materialOperation.id != current.id
        || materialOperation.topology.toJson() != current.topology.toJson()
        || materialOperation.toJson() != serviceOperation.toJson() || receipts.size() != 5
        || receipts.value("operation").toObject() != materialOperation.toJson())
        return std::nullopt;
    const auto runtime = service->request().value("runtime").toObject();
    const auto health = runtime.value("health").toObject();
    const auto checked = TwoHopExitServicePlan::create(materialOperation, *material,
        receipts.value("material").toObject(), receipts.value("identity").toObject(), health);
    if (!checked || checked->request() != service->request())
        return std::nullopt;
    TwoHopHealthEndpoint endpoint {current.topology.id, health.value("address").toString(),
        health.value("clientPort").toInt(), QByteArray::fromBase64(runtime.value("publicKey").toString().toLatin1())};
    return endpoint.isValid() ? std::optional<TwoHopHealthEndpoint>(endpoint) : std::nullopt;
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::activateAndImportDevice(TwoHopDeploymentJournal &journal,
    SecureQSettings &settings, TwoHopSshTransport &entry, ImportController &importer)
{
    const auto health = preparedExitHealth(journal, settings);
    if (!health)
        return {ErrorCode::SshInternalError, false, {}};
    const auto topology = journal.operation().topology;
    return activateAndSaveDevice(journal, settings, entry, [&](const QByteArray &snapshot) {
        return importer.saveTwoHopDevice(snapshot, topology, *health);
    });
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::activateAndSaveDevice(TwoHopDeploymentJournal &journal,
    SecureQSettings &settings, TwoHopSshTransport &entry,
    const std::function<ErrorCode(const QByteArray &)> &savePrivate)
{
    const auto failed = [] { return TwoHopWorkerResult {ErrorCode::SshInternalError, false, {}}; };
    auto operation = journal.operation();
    if (!savePrivate || operation.step != TwoHopOperation::Step::Activate)
        return failed();
    const auto prepared = TwoHopSshWorker::pendingEntry(operation.topology.id, settings);
    if (!prepared)
        return failed();
    auto next = operation;
    if (!next.pending && !next.begin())
        return failed();
    const auto activation = TwoHopEntryActivationPlan::create(next, *prepared);
    const auto receipts = QJsonDocument::fromJson(settings.value(
        "Conf/twoHopEntryPreparation/" + operation.topology.id).toByteArray()).object();
    auto prepareOperation = next;
    prepareOperation.step = TwoHopOperation::Step::PrepareEntry;
    prepareOperation.revision -= 2;
    if (!activation || receipts.size() != 4
        || receipts.value("operation").toObject() != prepareOperation.toJson())
        return failed();
    if (!operation.pending && !journal.begin(settings))
        return failed();
    operation = journal.operation();
    const auto activated = TwoHopSshWorker::activateEntryPersisted(operation, *activation, settings, entry);
    if (activated.error != ErrorCode::NoError || !activated.complete)
        return activated;
    QByteArray snapshot;
    auto error = TwoHopSshWorker::fetchDeviceProfile(operation, *activation, activated.receipt,
        receipts.value("material").toObject(), entry, snapshot);
    if (error != ErrorCode::NoError)
        return {error, false, {}};
    error = savePrivate(snapshot);
    if (error != ErrorCode::NoError)
        return {error, false, {}}; // do not remove the recoverable remote snapshot
    error = TwoHopSshWorker::cleanDeviceProfile(operation, *activation, activated.receipt,
        receipts.value("material").toObject(), snapshot, entry);
    if (error != ErrorCode::NoError)
        return {error, false, {}};
    const auto digest = QString::fromLatin1(QCryptographicHash::hash(
        QJsonDocument(activated.receipt).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
    if (!journal.acknowledge(operation, activation->requestDigest(), digest, settings))
        return failed();
    return activated;
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::verifyClosed(TwoHopDeploymentJournal &journal,
    SecureQSettings &settings, TwoHopSshTransport &entry)
{
    const auto failed = [] { return TwoHopWorkerResult {ErrorCode::SshInternalError, false, {}}; };
    auto operation = journal.operation();
    if (operation.step != TwoHopOperation::Step::Verify)
        return failed();
    const auto plan = TwoHopSshWorker::pendingEntry(operation.topology.id, settings);
    if (!plan)
        return failed();
    if (!operation.pending) {
        if (!journal.begin(settings))
            return failed();
        operation = journal.operation();
    }
    const auto result = TwoHopSshWorker::verifyEntryClosedPersisted(operation, *plan, settings, entry);
    if (result.error != ErrorCode::NoError || !result.complete)
        return result;
    const auto digest = QString::fromLatin1(QCryptographicHash::hash(
        QJsonDocument(result.receipt).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
    if (!journal.acknowledge(operation, result.receipt.value("requestDigest").toString(), digest, settings))
        return failed();
    return result;
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::prepareEntry(TwoHopDeploymentJournal &journal,
    const QJsonObject &protocolSpec, const QJsonObject &network, const QJsonObject &runtime,
    SecureQSettings &settings, TwoHopSshTransport &entry, TwoHopSshTransport &exit)
{
    const auto failed = [] { return TwoHopWorkerResult {ErrorCode::SshInternalError, false, {}}; };
    auto operation = journal.operation();
    if (operation.step != TwoHopOperation::Step::PrepareEntry || operation.revision < 2)
        return failed();
    if (!operation.pending) {
        if (!journal.begin(settings))
            return failed();
        operation = journal.operation();
    }
    auto exitOperation = operation;
    exitOperation.step = TwoHopOperation::Step::PrepareExit;
    --exitOperation.revision;
    const auto exitReceipts = QJsonDocument::fromJson(settings.value(
        "Conf/twoHopExitPreparation/" + operation.topology.id).toByteArray()).object();
    TwoHopOperation savedExit;
    const auto exitMaterial = TwoHopSshWorker::pendingExitMaterial(operation.topology.id, settings, &savedExit);
    if (!exitMaterial || savedExit.toJson() != exitOperation.toJson()
        || exitReceipts.size() != 5 || exitReceipts.value("operation").toObject() != exitOperation.toJson())
        return failed();
    TwoHopOperation savedImage;
    auto image = TwoHopSshWorker::pendingImage(operation.topology.id, "entry", settings, &savedImage);
    TwoHopWorkerResult built;
    if (image) {
        if (savedImage.toJson() != operation.toJson())
            return failed();
        built = TwoHopSshWorker::pollImage(*image, entry);
    } else {
        image = TwoHopImagePlan::create(operation);
        if (!image)
            return failed();
        built = TwoHopSshWorker::prepareImagePersisted(operation, *image, settings, entry);
    }
    if (built.error != ErrorCode::NoError || !built.complete)
        return built;
    const auto material = TwoHopEntryMaterialPlan::create(operation, built.receipt, protocolSpec);
    if (!material)
        return failed();
    const auto generated = TwoHopSshWorker::initializeEntryMaterialPersisted(operation, *material, settings, entry);
    if (generated.error != ErrorCode::NoError || !generated.complete)
        return generated;
    auto boundRuntime = runtime;
    boundRuntime.insert("entryImage", built.receipt.value("imageId"));
    boundRuntime.insert("gatewayImage", built.receipt.value("imageId"));
    QByteArray snapshot;
    auto error = TwoHopSshWorker::fetchExitServiceClient(exitOperation, *exitMaterial,
        exitReceipts.value("material").toObject(), exit, snapshot);
    if (error != ErrorCode::NoError)
        return {error, false, {}};
    const auto plan = TwoHopSshWorker::entryFromServiceClient(operation, exitOperation, *exitMaterial,
        exitReceipts.value("material").toObject(), snapshot, network, boundRuntime);
    if (!plan)
        return failed();
    const auto result = TwoHopSshWorker::installEntryServicePersisted(operation, *plan, settings, entry);
    if (result.error != ErrorCode::NoError || !result.complete)
        return result;
    const QJsonObject receipts {{"operation", operation.toJson()}, {"image", built.receipt},
        {"material", generated.receipt}, {"service", result.receipt}};
    const auto encoded = QJsonDocument(receipts).toJson(QJsonDocument::Compact);
    const auto key = "Conf/twoHopEntryPreparation/" + operation.topology.id;
    settings.setValue(key, encoded);
    if (!settings.sync() || settings.value(key).toByteArray() != encoded)
        return failed();
    error = TwoHopSshWorker::cleanExitServiceClient(exitOperation, *exitMaterial,
        exitReceipts.value("material").toObject(), snapshot, exit);
    if (error != ErrorCode::NoError)
        return {error, false, {}};
    const auto digest = QString::fromLatin1(QCryptographicHash::hash(encoded, QCryptographicHash::Sha256).toHex());
    if (!journal.acknowledge(operation, plan->requestDigest(), digest, settings))
        return failed();
    return result;
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::prepareExit(TwoHopDeploymentJournal &journal,
    const QJsonObject &protocolSpec, const QJsonObject &health,
    SecureQSettings &settings, TwoHopSshTransport &exit)
{
    const auto failed = [] { return TwoHopWorkerResult {ErrorCode::SshInternalError, false, {}}; };
    auto operation = journal.operation();
    if (operation.step != TwoHopOperation::Step::PrepareExit)
        return failed();
    if (!operation.pending) {
        if (!journal.begin(settings))
            return failed();
        operation = journal.operation();
    }
    TwoHopOperation saved;
    auto image = TwoHopSshWorker::pendingImage(operation.topology.id, "exit", settings, &saved);
    TwoHopWorkerResult built;
    if (image) {
        if (saved.toJson() != operation.toJson())
            return failed();
        built = TwoHopSshWorker::pollImage(*image, exit);
    } else {
        image = TwoHopImagePlan::create(operation);
        if (!image)
            return failed();
        built = TwoHopSshWorker::prepareImagePersisted(operation, *image, settings, exit);
    }
    if (built.error != ErrorCode::NoError || !built.complete)
        return built;
    const auto identity = TwoHopExitIdentityPlan::create(operation, built.receipt);
    if (!identity)
        return failed();
    const auto initialized = TwoHopSshWorker::initializeExitIdentityPersisted(operation, *identity, settings, exit);
    if (initialized.error != ErrorCode::NoError || !initialized.complete)
        return initialized;
    const auto material = TwoHopExitMaterialPlan::create(operation, initialized.receipt, protocolSpec);
    if (!material)
        return failed();
    const auto generated = TwoHopSshWorker::initializeExitMaterialPersisted(operation, *material, settings, exit);
    if (generated.error != ErrorCode::NoError || !generated.complete)
        return generated;
    const auto service = TwoHopExitServicePlan::create(operation, *material, generated.receipt,
                                                       initialized.receipt, health);
    if (!service)
        return failed();
    const auto result = TwoHopSshWorker::prepareExitServicePersisted(operation, *service, settings, exit);
    if (result.error != ErrorCode::NoError || !result.complete)
        return result;
    // Public bindings are retained before advancing the parent. No private
    // snapshot/admin/signing keys cross this persistence boundary.
    const QJsonObject receipts {{"operation", operation.toJson()}, {"image", built.receipt},
        {"identity", initialized.receipt}, {"material", generated.receipt}, {"service", result.receipt}};
    const auto encoded = QJsonDocument(receipts).toJson(QJsonDocument::Compact);
    const auto key = "Conf/twoHopExitPreparation/" + operation.topology.id;
    settings.setValue(key, encoded);
    if (!settings.sync() || settings.value(key).toByteArray() != encoded)
        return failed();
    const auto digest = QString::fromLatin1(QCryptographicHash::hash(
        encoded, QCryptographicHash::Sha256).toHex());
    if (!journal.acknowledge(operation, service->requestDigest(), digest, settings))
        return failed();
    return result;
}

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
