#include "twoHopSshWorker.h"

#include <QCryptographicHash>
#include <QFile>
#include <QJsonDocument>
#include <QJsonArray>
#include <QRegularExpression>
#include <limits>
#include "core/utils/selfhosted/sshSession.h"
#include "core/utils/selfhosted/pinnedSshSession.h"
#include "secureQSettings.h"

namespace amnezia {
namespace {
QString hash(const QByteArray &bytes)
{
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

QString quote(QString text)
{
    text.replace('\'', QStringLiteral("'\\''"));
    return "'" + text + "'";
}

QJsonObject object(const QByteArray &bytes)
{
    const auto document = QJsonDocument::fromJson(bytes);
    return document.isObject() ? document.object() : QJsonObject {};
}

bool versionOne(const QJsonObject &value)
{
    return value.value("version").isDouble() && value.value("version").toDouble() == 1;
}

bool validRuntime(const TwoHopOperation &operation, const QJsonObject &runtime)
{
    const auto entry = operation.topology.toJson().value("entryProtocol").toString();
    static const QRegularExpression image(QStringLiteral("\\A(?:[a-zA-Z0-9][a-zA-Z0-9._:/-]*@)?sha256:[0-9a-f]{64}\\z"));
    if (runtime.size() != 5 || runtime.value("entryProtocol").toString() != entry
        || !image.match(runtime.value("gatewayImage").toString()).hasMatch()
        || !image.match(runtime.value("entryImage").toString()).hasMatch()
        || !runtime.value("entryPort").isDouble()
        || runtime.value("entryPort").toDouble() != runtime.value("entryPort").toInt()
        || runtime.value("entryPort").toInt() < 1 || runtime.value("entryPort").toInt() > 65535
        || (runtime.value("entryTransport").toString() != "udp" && runtime.value("entryTransport").toString() != "tcp"))
        return false;
    return (operation.topology.entryProtocol != DockerContainer::WireGuard
            && operation.topology.entryProtocol != DockerContainer::Awg
            && operation.topology.entryProtocol != DockerContainer::Awg2)
        || runtime.value("entryTransport").toString() == "udp";
}

TwoHopWorkerResult failed(ErrorCode error = ErrorCode::SshRequestDeniedError)
{
    return {error, false, {}};
}
}

TwoHopSessionTransport::TwoHopSessionTransport(SshSession &session, const ServerCredentials &credentials)
    : m_session(session), m_credentials(credentials)
{
}

ErrorCode TwoHopSessionTransport::runPublicCommand(const QString &command, QByteArray &output)
{
    output.clear();
    return m_session.runBoundedPublicCommand(m_credentials, command, [&](const QString &chunk, libssh::Client &) {
        const auto bytes = chunk.toUtf8();
        if (output.size() + bytes.size() > 65536)
            return ErrorCode::SshRequestDeniedError;
        output += bytes;
        return ErrorCode::NoError;
    });
}

ErrorCode TwoHopSessionTransport::uploadPrivate(const QString &path, const QByteArray &payload)
{
    return m_session.uploadPrivateFileToHost(m_credentials, payload, path);
}

TwoHopWorkerResult TwoHopSshWorker::prepareEntryPersisted(const TwoHopOperation &operation,
    const TwoHopEntryPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    if (!TwoHopEntryPlan::resume(operation, plan.request()))
        return {};
    const QString key = "Conf/twoHopPendingEntry/" + plan.pairId();
    const auto bytes = QJsonDocument(QJsonObject {
        {"version", 1}, {"operation", operation.toJson()}, {"request", plan.request()}
    }).toJson(QJsonDocument::Compact);
    const auto previous = settings.value(key);
    // Invalid/corrupt records also fail closed: never replace unknown remote work.
    if (previous.isValid() && previous.toByteArray() != bytes)
        return {};
    settings.setValue(key, bytes);
    if (!settings.sync() || settings.value(key).toByteArray() != bytes)
        return {};
    // Completion is a historical prepare receipt, not permission to discard the
    // pending record or activate admission. Reconciliation owns that transition.
    return prepareEntry(plan, transport);
}

std::optional<TwoHopEntryPlan> TwoHopSshWorker::pendingEntry(const QString &pairId,
    SecureQSettings &settings, TwoHopOperation *operation)
{
    const auto document = QJsonDocument::fromJson(
        settings.value("Conf/twoHopPendingEntry/" + pairId).toByteArray());
    if (!document.isObject())
        return std::nullopt;
    const auto record = document.object();
    if (record.size() != 3 || !versionOne(record) || !record.value("operation").isObject()
        || !record.value("request").isObject())
        return std::nullopt;
    const auto op = TwoHopOperation::fromJson(record.value("operation").toObject());
    if (!op || op->topology.id != pairId)
        return std::nullopt;
    auto plan = TwoHopEntryPlan::resume(*op, record.value("request").toObject());
    if (plan && operation)
        *operation = *op;
    return plan;
}

ErrorCode TwoHopPinnedTransport::runPublicCommand(const QString &command, QByteArray &output)
{
    const auto result = m_session.executeBoundedPublic(command);
    output = result.output;
    return result.succeeded() ? ErrorCode::NoError : ErrorCode::SshInternalError;
}

ErrorCode TwoHopPinnedTransport::uploadPrivate(const QString &path, const QByteArray &payload)
{
    return m_session.uploadPrivate(path, payload).isEmpty() ? ErrorCode::NoError : ErrorCode::SshInternalError;
}

std::optional<TwoHopEntryPlan> TwoHopEntryPlan::create(const TwoHopOperation &operation,
                                                     const QJsonObject &gateway,
                                                     const QJsonObject &runtime)
{
    if (!operation.isValid() || !operation.pending || operation.step != TwoHopOperation::Step::PrepareEntry)
        return std::nullopt;
    const auto topology = operation.topology.toJson();
    const auto entry = topology.value("entryProtocol").toString();
    const auto exit = topology.value("exitProtocol").toString();
    if (!validRuntime(operation, runtime) || gateway.value("pairId").toString() != operation.topology.id
        || gateway.value("entryProtocol").toString() != entry
        || gateway.value("exitProtocol").toString() != exit || gateway.contains("signingKey"))
        return std::nullopt;
    TwoHopEntryPlan plan;
    const QStringList modules {"client_config.py", "network_policy.py", "health.py", "gateway_runtime.py",
                              "host_runtime.py", "host_job.py", "import_staged.py", "exit_proxy_config.py", "image_job.py"};
    QJsonObject manifest;
    for (const auto &name : modules) {
        QFile resource(":/server_scripts/two_hop/" + name);
        if (!resource.open(QIODevice::ReadOnly))
            return std::nullopt;
        const auto bytes = resource.readAll();
        if (bytes.isEmpty() || bytes.size() > 2 * 1024 * 1024)
            return std::nullopt;
        plan.m_modules.insert(name, bytes);
        manifest.insert(name, hash(bytes));
    }
    QFile bootstrap(":/server_scripts/two_hop/bootstrap_workers.py");
    if (!bootstrap.open(QIODevice::ReadOnly))
        return std::nullopt;
    plan.m_bootstrap = bootstrap.readAll();
    if (plan.m_bootstrap.isEmpty() || plan.m_bootstrap.size() > 65536)
        return std::nullopt;
    QFile transfer(":/server_scripts/two_hop/stage_transfer.py");
    if (!transfer.open(QIODevice::ReadOnly))
        return std::nullopt;
    plan.m_transfer = transfer.readAll();
    if (plan.m_transfer.isEmpty() || plan.m_transfer.size() > 65536)
        return std::nullopt;
    plan.m_manifest = QJsonDocument(manifest).toJson(QJsonDocument::Compact);
    plan.m_bundleDigest = hash(plan.m_manifest);
    plan.m_gateway = QJsonDocument(gateway).toJson(QJsonDocument::Compact);
    if (plan.m_gateway.size() > 2 * 1024 * 1024)
        return std::nullopt;
    plan.m_request = {{"version", 1}, {"pairId", operation.topology.id}, {"operationId", operation.id},
                      {"revision", QString::number(operation.revision)}, {"step", "prepare-entry"},
                      {"topologyDigest", hash(QJsonDocument(topology).toJson(QJsonDocument::Compact))},
                      {"workerBundle", plan.m_bundleDigest}, {"gatewayDigest", hash(plan.m_gateway)},
                      {"runtime", runtime}};
    plan.m_requestBytes = QJsonDocument(plan.m_request).toJson(QJsonDocument::Compact);
    return plan;
}

std::optional<TwoHopEntryPlan> TwoHopEntryPlan::resume(const TwoHopOperation &operation, const QJsonObject &request)
{
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    if (!operation.isValid() || !operation.pending || operation.step != TwoHopOperation::Step::PrepareEntry
        || request.size() != 9 || !versionOne(request)
        || request.value("pairId").toString() != operation.topology.id
        || request.value("operationId").toString() != operation.id
        || request.value("revision").toString() != QString::number(operation.revision)
        || request.value("step").toString() != "prepare-entry"
        || request.value("topologyDigest").toString()
            != hash(QJsonDocument(operation.topology.toJson()).toJson(QJsonDocument::Compact))
        || !digest.match(request.value("workerBundle").toString()).hasMatch()
        || !digest.match(request.value("gatewayDigest").toString()).hasMatch()
        || !request.value("runtime").isObject() || !validRuntime(operation, request.value("runtime").toObject()))
        return std::nullopt;
    TwoHopEntryPlan plan;
    plan.m_request = request;
    plan.m_requestBytes = QJsonDocument(request).toJson(QJsonDocument::Compact);
    plan.m_bundleDigest = request.value("workerBundle").toString();
    return plan;
}

QString TwoHopEntryPlan::requestDigest() const
{
    return hash(m_requestBytes);
}

TwoHopWorkerResult TwoHopSshWorker::prepareEntry(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport)
{
    if (plan.m_requestBytes.isEmpty() || plan.m_modules.size() != 9 || plan.m_transfer.isEmpty())
        return failed();
    QJsonObject transferManifest;
    for (auto module = plan.m_modules.cbegin(); module != plan.m_modules.cend(); ++module)
        transferManifest.insert(module.key(), hash(module.value()));
    transferManifest.insert("gateway.pending", hash(plan.m_gateway));
    transferManifest.insert("request.pending", hash(plan.m_requestBytes));
    const auto transferProgram = QStringLiteral("exec(__import__('base64').b64decode('%1'))")
                                     .arg(QString::fromLatin1(plan.m_transfer.toBase64()));
    const auto transferCommand = "python3 -I -c " + quote(transferProgram)
        + " --request-digest " + plan.requestDigest() + " --manifest-base64 "
        + quote(QString::fromLatin1(QJsonDocument(transferManifest).toJson(QJsonDocument::Compact).toBase64()));
    QByteArray output;
    auto error = transport.runPublicCommand(transferCommand, output);
    if (error != ErrorCode::NoError)
        return failed(error);
    const auto staging = object(output);
    const auto directory = staging.value("directory").toString();
    const auto uidValue = staging.value("uid");
    if (staging.size() != 4 || !versionOne(staging) || !uidValue.isDouble()
        || uidValue.toDouble() < 0 || uidValue.toDouble() > std::numeric_limits<quint32>::max()
        || uidValue.toDouble() != static_cast<quint32>(uidValue.toDouble())
        || !staging.value("complete").isArray())
        return failed();
    const auto uid = QString::number(static_cast<quint32>(uidValue.toDouble()));
    if (directory != "/tmp/amnezia-two-hop-" + uid + "-" + plan.requestDigest())
        return failed();
    QStringList complete;
    for (const auto &value : staging.value("complete").toArray()) {
        if (!value.isString() || !transferManifest.contains(value.toString()) || complete.contains(value.toString()))
            return failed();
        complete.append(value.toString());
    }
    for (auto module = plan.m_modules.cbegin(); module != plan.m_modules.cend(); ++module) {
        if (complete.contains(module.key()))
            continue;
        error = transport.uploadPrivate(directory + "/" + module.key(), module.value());
        if (error != ErrorCode::NoError)
            return failed(error);
    }
    const auto program = QStringLiteral("exec(__import__('base64').b64decode('%1'))")
                             .arg(QString::fromLatin1(plan.m_bootstrap.toBase64()));
    error = transport.runPublicCommand(
        "sudo -n mkdir -p /opt/amnezia && sudo -n python3 -I -c " + quote(program)
        + " --staging " + quote(directory) + " --source-uid " + uid + " --pair-id " + quote(plan.pairId())
        + " --manifest-base64 " + quote(QString::fromLatin1(plan.m_manifest.toBase64())), output);
    if (error != ErrorCode::NoError)
        return failed(error);
    const auto installed = object(output);
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    const QString workers = base + "/workers/" + plan.bundleDigest();
    const QString state = base + "/state";
    if (installed.size() != 5 || !versionOne(installed) || installed.value("pairId").toString() != plan.pairId()
        || installed.value("bundleDigest").toString() != plan.bundleDigest()
        || installed.value("workersDirectory").toString() != workers || installed.value("stateDirectory").toString() != state)
        return failed();
    for (const auto &kind : {QStringLiteral("gateway"), QStringLiteral("request")}) {
        const auto &payload = kind == "gateway" ? plan.m_gateway : plan.m_requestBytes;
        const auto source = directory + "/" + kind + ".pending";
        error = complete.contains(kind + ".pending") ? ErrorCode::NoError : transport.uploadPrivate(source, payload);
        if (error != ErrorCode::NoError)
            return failed(error);
        error = transport.runPublicCommand(
            "sudo -n python3 -E -s " + quote(workers + "/import_staged.py")
            + " --directory " + quote(state) + " --source " + quote(source) + " --source-uid " + uid
            + " --pair-id " + quote(plan.pairId()) + " --kind " + kind + " --sha256 " + hash(payload), output);
        if (error != ErrorCode::NoError)
            return failed(error);
        const auto receipt = object(output);
        if (receipt.size() != 5 || !versionOne(receipt) || receipt.value("pairId").toString() != plan.pairId()
            || receipt.value("kind").toString() != kind || receipt.value("sha256").toString() != hash(payload)
            || !receipt.value("bytes").isDouble() || receipt.value("bytes").toDouble() != payload.size())
            return failed();
    }
    error = transport.runPublicCommand(transferCommand + " --clean-transfer", output);
    if (error != ErrorCode::NoError)
        return failed(error);
    const auto cleaned = object(output);
    if (cleaned.size() != 3 || !versionOne(cleaned) || cleaned.value("directory").toString() != directory
        || !cleaned.value("cleaned").isBool() || !cleaned.value("cleaned").toBool())
        return failed();
    return pollEntry(plan, transport);
}

TwoHopWorkerResult TwoHopSshWorker::pollEntry(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport)
{
    if (plan.m_requestBytes.isEmpty())
        return failed();
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    const QString workers = base + "/workers/" + plan.bundleDigest();
    const QString state = base + "/state";
    QByteArray output;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -E -s " + quote(workers + "/host_job.py") + " --state-dir " + quote(state)
        + " --request " + quote(state + "/request.json"), output);
    if (error != ErrorCode::NoError)
        return failed(error);
    const auto receipt = object(output);
    if (receipt.size() != 7 || !versionOne(receipt) || receipt.value("pairId").toString() != plan.pairId()
        || receipt.value("operationId") != plan.m_request.value("operationId")
        || receipt.value("revision") != plan.m_request.value("revision")
        || receipt.value("step").toString() != "prepare-entry" || !receipt.value("complete").isBool()
        || receipt.value("requestDigest").toString() != plan.requestDigest())
        return failed();
    return {ErrorCode::NoError, receipt.value("complete").toBool(), receipt};
}
}
