#include "twoHopSshWorker.h"

#include <QCryptographicHash>
#include <QFile>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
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
        || (runtime.value("entryTransport").toString() != "udp" && runtime.value("entryTransport").toString() != "tcp"
            && runtime.value("entryTransport").toString() != "tcp+udp"))
        return false;
    if (operation.topology.entryProtocol == DockerContainer::SSXray)
        return runtime.value("entryTransport").toString() == "tcp+udp";
    if (runtime.value("entryTransport").toString() == "tcp+udp")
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

QString imageRole(const TwoHopOperation &operation)
{
    if (!operation.isValid() || !operation.pending)
        return {};
    if (operation.step == TwoHopOperation::Step::PrepareExit)
        return "exit";
    if (operation.step == TwoHopOperation::Step::PrepareEntry)
        return "entry";
    return {};
}

bool persistPending(SecureQSettings &settings, const QString &key,
    const TwoHopOperation &operation, const QJsonObject &request)
{
    const auto bytes = QJsonDocument(QJsonObject {
        {"version", 1}, {"operation", operation.toJson()}, {"request", request}
    }).toJson(QJsonDocument::Compact);
    const auto previous = settings.value(key);
    if (previous.isValid() && previous.toByteArray() != bytes)
        return false;
    settings.setValue(key, bytes);
    return settings.sync() && settings.value(key).toByteArray() == bytes;
}

TwoHopWorkerResult imageReceipt(const TwoHopImagePlan &plan, const QByteArray &output)
{
    const auto receipt = object(output);
    if (receipt.size() != 12 || !versionOne(receipt)
        || receipt.value("requestDigest").toString() != plan.requestDigest()
        || !receipt.value("complete").isBool() || !receipt.value("failed").isBool())
        return failed();
    const auto request = plan.request();
    for (auto field = request.begin(); field != request.end(); ++field) {
        if (receipt.value(field.key()) != field.value())
            return failed();
    }
    const bool complete = receipt.value("complete").toBool();
    const bool buildFailed = receipt.value("failed").toBool();
    static const QRegularExpression image(QStringLiteral("\\Asha256:[0-9a-f]{64}\\z"));
    if ((!complete && !receipt.value("imageId").isNull())
        || (complete && (buildFailed || !image.match(receipt.value("imageId").toString()).hasMatch())))
        return failed();
    return {buildFailed ? ErrorCode::SshInternalError : ErrorCode::NoError, complete, receipt};
}

std::optional<QJsonObject> pendingRequest(SecureQSettings &settings, const QString &key,
    const QString &pairId, TwoHopOperation &operation)
{
    const auto document = QJsonDocument::fromJson(settings.value(key).toByteArray());
    if (!document.isObject())
        return std::nullopt;
    const auto record = document.object();
    if (record.size() != 3 || !versionOne(record) || !record.value("operation").isObject()
        || !record.value("request").isObject())
        return std::nullopt;
    const auto parsed = TwoHopOperation::fromJson(record.value("operation").toObject());
    if (!parsed || parsed->topology.id != pairId)
        return std::nullopt;
    operation = *parsed;
    return record.value("request").toObject();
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
    // Invalid/corrupt records also fail closed: never replace unknown remote work.
    if (!persistPending(settings, key, operation, plan.request()))
        return {};
    // Completion is a historical prepare receipt, not permission to discard the
    // pending record or activate admission. Reconciliation owns that transition.
    return prepareEntry(plan, transport);
}

std::optional<TwoHopEntryPlan> TwoHopSshWorker::pendingEntry(const QString &pairId,
    SecureQSettings &settings, TwoHopOperation *operation)
{
    TwoHopOperation op;
    const auto request = pendingRequest(settings, "Conf/twoHopPendingEntry/" + pairId, pairId, op);
    if (!request)
        return std::nullopt;
    auto plan = TwoHopEntryPlan::resume(op, *request);
    if (plan && operation)
        *operation = op;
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

ErrorCode TwoHopPinnedTransport::downloadPrivate(const QString &path, qint64 bytes,
    const QByteArray &sha256, QByteArray &payload)
{
    return m_session.downloadPrivate(path, bytes, sha256, payload).isEmpty()
        ? ErrorCode::NoError : ErrorCode::SshInternalError;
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
    const auto bundle = TwoHopWorkerBundle::packaged();
    if (!bundle)
        return std::nullopt;
    plan.m_bundle = *bundle;
    plan.m_bundleDigest = bundle->digest();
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

std::optional<TwoHopImagePlan> TwoHopImagePlan::create(const TwoHopOperation &operation)
{
    if (imageRole(operation).isEmpty())
        return std::nullopt;
    const auto bundle = TwoHopWorkerBundle::packaged();
    QFile context(":/server_scripts/two_hop/runtime-context.tar.gz");
    if (!bundle || !context.open(QIODevice::ReadOnly))
        return std::nullopt;
    TwoHopImagePlan plan;
    plan.m_bundle = *bundle;
    plan.m_context = context.readAll();
    if (plan.m_context.isEmpty() || plan.m_context.size() > 2 * 1024 * 1024
        || !plan.m_context.startsWith(QByteArray::fromHex("1f8b")))
        return std::nullopt;
    plan.m_request = {{"version", 1}, {"pairId", operation.topology.id}, {"operationId", operation.id},
        {"revision", QString::number(operation.revision)}, {"role", imageRole(operation)},
        {"topologyDigest", hash(QJsonDocument(operation.topology.toJson()).toJson(QJsonDocument::Compact))},
        {"sourceDigest", hash(plan.m_context)}, {"workerBundle", bundle->digest()}};
    plan.m_requestBytes = QJsonDocument(plan.m_request).toJson(QJsonDocument::Compact);
    return plan;
}

std::optional<TwoHopImagePlan> TwoHopImagePlan::resume(const TwoHopOperation &operation, const QJsonObject &request)
{
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    const auto role = imageRole(operation);
    if (role.isEmpty() || request.size() != 8 || !versionOne(request)
        || request.value("pairId").toString() != operation.topology.id
        || request.value("operationId").toString() != operation.id
        || request.value("revision").toString() != QString::number(operation.revision)
        || request.value("role").toString() != role
        || request.value("topologyDigest").toString()
            != hash(QJsonDocument(operation.topology.toJson()).toJson(QJsonDocument::Compact))
        || !digest.match(request.value("sourceDigest").toString()).hasMatch()
        || !digest.match(request.value("workerBundle").toString()).hasMatch())
        return std::nullopt;
    TwoHopImagePlan plan;
    plan.m_request = request;
    plan.m_requestBytes = QJsonDocument(request).toJson(QJsonDocument::Compact);
    return plan;
}

QString TwoHopImagePlan::requestDigest() const
{
    return hash(m_requestBytes);
}

TwoHopWorkerResult TwoHopSshWorker::prepareImagePersisted(const TwoHopOperation &operation,
    const TwoHopImagePlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    if (plan.m_context.isEmpty() || !TwoHopImagePlan::resume(operation, plan.request()))
        return failed();
    const QString key = "Conf/twoHopPendingImage/" + plan.pairId() + "/" + plan.role();
    if (!persistPending(settings, key, operation, plan.request()))
        return failed();
    const auto staging = plan.m_bundle.stage(plan.pairId(), plan.requestDigest(),
        {{"runtime-context.pending", plan.m_context}}, transport);
    if (staging.error != ErrorCode::NoError)
        return failed(staging.error);
    QByteArray output;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -E -s " + quote(staging.workers + "/image_job.py")
        + " --state-dir " + quote(staging.state)
        + " --request-base64 " + quote(QString::fromLatin1(plan.m_requestBytes.toBase64()))
        + " --source " + quote(staging.directory + "/runtime-context.pending") + " --source-uid " + staging.uid, output);
    if (error != ErrorCode::NoError)
        return failed(error);
    const auto receipt = imageReceipt(plan, output);
    if (receipt.error != ErrorCode::NoError)
        return receipt;
    const auto cleaned = staging.cleanup(transport);
    return cleaned == ErrorCode::NoError ? receipt : failed(cleaned);
}

std::optional<TwoHopImagePlan> TwoHopSshWorker::pendingImage(const QString &pairId, const QString &role,
    SecureQSettings &settings, TwoHopOperation *operation)
{
    if (role != "entry" && role != "exit")
        return std::nullopt;
    TwoHopOperation op;
    const auto request = pendingRequest(settings, "Conf/twoHopPendingImage/" + pairId + "/" + role, pairId, op);
    if (!request || request->value("role").toString() != role)
        return std::nullopt;
    auto plan = TwoHopImagePlan::resume(op, *request);
    if (plan && operation)
        *operation = op;
    return plan;
}

TwoHopWorkerResult TwoHopSshWorker::pollImage(const TwoHopImagePlan &plan, TwoHopSshTransport &transport)
{
    if (plan.m_requestBytes.isEmpty())
        return failed();
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    QByteArray output;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/image_job.py")
        + " --state-dir " + quote(base + "/state") + " --poll", output);
    return error == ErrorCode::NoError ? imageReceipt(plan, output) : failed(error);
}

std::optional<TwoHopExitIdentityPlan> TwoHopExitIdentityPlan::create(
    const TwoHopOperation &operation, const QJsonObject &completedImageReceipt)
{
    auto request = completedImageReceipt;
    for (const auto &field : {"requestDigest", "complete", "failed", "imageId"})
        request.remove(field);
    const auto image = TwoHopImagePlan::resume(operation, request);
    if (!image || image->role() != "exit")
        return std::nullopt;
    const auto checked = imageReceipt(*image, QJsonDocument(completedImageReceipt).toJson(QJsonDocument::Compact));
    if (checked.error != ErrorCode::NoError || !checked.complete)
        return std::nullopt;
    request.insert("imageId", completedImageReceipt.value("imageId"));
    return resume(operation, request);
}

std::optional<TwoHopExitIdentityPlan> TwoHopExitIdentityPlan::resume(
    const TwoHopOperation &operation, const QJsonObject &request)
{
    auto imageRequest = request;
    imageRequest.remove("imageId");
    const auto image = TwoHopImagePlan::resume(operation, imageRequest);
    static const QRegularExpression imageId(QStringLiteral("\\Asha256:[0-9a-f]{64}\\z"));
    if (request.size() != 9 || !image || image->role() != "exit"
        || !imageId.match(request.value("imageId").toString()).hasMatch())
        return std::nullopt;
    TwoHopExitIdentityPlan plan;
    plan.m_request = request;
    plan.m_requestBytes = QJsonDocument(request).toJson(QJsonDocument::Compact);
    return plan;
}

QString TwoHopExitIdentityPlan::requestDigest() const
{
    return hash(m_requestBytes);
}

TwoHopWorkerResult TwoHopSshWorker::initializeExitIdentityPersisted(const TwoHopOperation &operation,
    const TwoHopExitIdentityPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    if (!TwoHopExitIdentityPlan::resume(operation, plan.request())
        || !persistPending(settings, "Conf/twoHopPendingExitIdentity/" + plan.pairId(), operation, plan.request()))
        return failed();
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    QByteArray output;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/exit_identity_job.py")
        + " --state-dir " + quote(base + "/state")
        + " --request-base64 " + quote(QString::fromLatin1(plan.m_requestBytes.toBase64())), output);
    if (error != ErrorCode::NoError)
        return failed(error);
    const auto receipt = object(output);
    if (receipt.size() != 12 || !versionOne(receipt) || !receipt.value("complete").isBool()
        || !receipt.value("complete").toBool() || receipt.value("requestDigest").toString() != plan.requestDigest())
        return failed();
    const auto request = plan.request();
    for (auto field = request.begin(); field != request.end(); ++field) {
        if (receipt.value(field.key()) != field.value())
            return failed();
    }
    const auto encoded = receipt.value("publicKey").toString().toLatin1();
    const auto decoded = QByteArray::fromBase64(encoded);
    if (decoded.size() != 32 || decoded.toBase64() != encoded)
        return failed();
    // The operation remains pending. Identity completion is not exit
    // preparation, entry admission, or authorization to issue device profiles.
    return {ErrorCode::NoError, true, receipt};
}

std::optional<TwoHopExitIdentityPlan> TwoHopSshWorker::pendingExitIdentity(const QString &pairId,
    SecureQSettings &settings, TwoHopOperation *operation)
{
    TwoHopOperation op;
    const auto request = pendingRequest(settings, "Conf/twoHopPendingExitIdentity/" + pairId, pairId, op);
    if (!request)
        return std::nullopt;
    auto plan = TwoHopExitIdentityPlan::resume(op, *request);
    if (plan && operation)
        *operation = op;
    return plan;
}

std::optional<TwoHopExitMaterialPlan> TwoHopExitMaterialPlan::create(
    const TwoHopOperation &operation, const QJsonObject &completedIdentityReceipt, const QJsonObject &protocolSpec)
{
    auto request = completedIdentityReceipt;
    for (const auto &field : {"requestDigest", "complete", "publicKey"})
        request.remove(field);
    const auto identity = TwoHopExitIdentityPlan::resume(operation, request);
    const auto encoded = completedIdentityReceipt.value("publicKey").toString().toLatin1();
    const auto pin = QByteArray::fromBase64(encoded);
    if (!identity || completedIdentityReceipt.size() != 12
        || !completedIdentityReceipt.value("complete").isBool()
        || !completedIdentityReceipt.value("complete").toBool()
        || completedIdentityReceipt.value("requestDigest").toString() != identity->requestDigest()
        || pin.size() != 32 || pin.toBase64() != encoded)
        return std::nullopt;
    request.insert("protocolSpec", protocolSpec);
    return resume(operation, request);
}

bool TwoHopSshWorker::validPublicProtocolSpec(const QJsonObject &spec, const QString &expectedProtocol)
{
    const auto protocol = spec.value("protocol").toString();
    const bool openVpn = protocol == "amnezia-openvpn";
    const bool shadowsocks = protocol == "amnezia-ssxray";
    static const QRegularExpression ipv4(QStringLiteral("\\A(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\z"));
    static const QRegularExpression subnet(QStringLiteral("\\A(?:[0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}\\z"));
    if (spec.size() != 6 || protocol != expectedProtocol
        || (protocol != "amnezia-wireguard" && protocol != "amnezia-awg2" && !openVpn && !shadowsocks)
        || !ipv4.match(spec.value("endpoint").toString()).hasMatch()
        || !subnet.match(spec.value("network").toString()).hasMatch()
        || !spec.value("port").isDouble() || spec.value("port").toDouble() != spec.value("port").toInt()
        || spec.value("port").toInt() < 1 || spec.value("port").toInt() > 65535
        || !spec.value("mtu").isDouble() || spec.value("mtu").toDouble() != spec.value("mtu").toInt()
        || spec.value("mtu").toInt() < 576 || spec.value("mtu").toInt() > 1420
        || (!openVpn && !shadowsocks && !spec.value("awg").isObject())
        || QJsonDocument(spec).toJson(QJsonDocument::Compact).size() > 16384)
        return false;
    if (shadowsocks)
        return spec.value("transport").isString() && spec.value("transport").toString() == "tcp+udp";
    if (openVpn)
        return spec.value("transport").isString()
            && (spec.value("transport").toString() == "udp" || spec.value("transport").toString() == "tcp");
    const auto awg = spec.value("awg").toObject();
    if (protocol == "amnezia-wireguard" && !awg.isEmpty())
        return false;
    // Only public protocol obfuscation options may enter logged argv. Full
    // address/network/native-option semantics are also enforced on the exit.
    static const QStringList fields {
        "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4",
        "I1", "I2", "I3", "I4", "I5", "ContentPaddingAddition",
        "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout",
        "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies"
    };
    static const QRegularExpression publicValue(QStringLiteral("\\A[ -~]{1,4096}\\z"));
    for (auto field = awg.begin(); field != awg.end(); ++field) {
        const auto text = field.value().toString();
        if (!fields.contains(field.key()) || !field.value().isString()
            || !publicValue.match(text).hasMatch() || text.contains('$') || text.contains('#'))
            return false;
    }
    return true;
}

std::optional<TwoHopExitMaterialPlan> TwoHopExitMaterialPlan::resume(
    const TwoHopOperation &operation, const QJsonObject &request)
{
    auto identityRequest = request;
    identityRequest.remove("protocolSpec");
    if (request.size() != 10 || !TwoHopExitIdentityPlan::resume(operation, identityRequest)
        || !request.value("protocolSpec").isObject()
        || !TwoHopSshWorker::validPublicProtocolSpec(request.value("protocolSpec").toObject(),
            operation.topology.toJson().value("exitProtocol").toString()))
        return std::nullopt;
    TwoHopExitMaterialPlan plan;
    plan.m_request = request;
    plan.m_requestBytes = QJsonDocument(request).toJson(QJsonDocument::Compact);
    return plan;
}

QString TwoHopExitMaterialPlan::requestDigest() const
{
    return hash(m_requestBytes);
}

std::optional<TwoHopEntryMaterialPlan> TwoHopEntryMaterialPlan::create(
    const TwoHopOperation &operation, const QJsonObject &completedImageReceipt, const QJsonObject &protocolSpec)
{
    auto request = completedImageReceipt;
    for (const auto &field : {"requestDigest", "complete", "failed", "imageId"})
        request.remove(field);
    const auto image = TwoHopImagePlan::resume(operation, request);
    if (!image || image->role() != "entry")
        return std::nullopt;
    const auto checked = imageReceipt(*image, QJsonDocument(completedImageReceipt).toJson(QJsonDocument::Compact));
    if (checked.error != ErrorCode::NoError || !checked.complete)
        return std::nullopt;
    request.insert("imageId", completedImageReceipt.value("imageId"));
    request.insert("protocolSpec", protocolSpec);
    return resume(operation, request);
}

std::optional<TwoHopEntryMaterialPlan> TwoHopEntryMaterialPlan::resume(
    const TwoHopOperation &operation, const QJsonObject &request)
{
    auto imageRequest = request;
    imageRequest.remove("protocolSpec");
    imageRequest.remove("imageId");
    const auto image = TwoHopImagePlan::resume(operation, imageRequest);
    static const QRegularExpression imageId(QStringLiteral("\\Asha256:[0-9a-f]{64}\\z"));
    if (request.size() != 10 || !image || image->role() != "entry"
        || !imageId.match(request.value("imageId").toString()).hasMatch()
        || !request.value("protocolSpec").isObject()
        || !TwoHopSshWorker::validPublicProtocolSpec(request.value("protocolSpec").toObject(),
            operation.topology.toJson().value("entryProtocol").toString()))
        return std::nullopt;
#if !defined(Q_OS_LINUX) || defined(Q_OS_ANDROID)
    if (request.value("protocolSpec").toObject().value("protocol").toString() == "amnezia-openvpn")
        return std::nullopt; // Native owned-TUN probe is not implemented on these platforms.
#endif
    TwoHopEntryMaterialPlan plan;
    plan.m_request = request;
    return plan;
}

QString TwoHopEntryMaterialPlan::requestDigest() const
{
    return hash(QJsonDocument(m_request).toJson(QJsonDocument::Compact));
}

TwoHopWorkerResult TwoHopSshWorker::initializeEntryMaterialPersisted(const TwoHopOperation &operation,
    const TwoHopEntryMaterialPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    if (!TwoHopEntryMaterialPlan::resume(operation, plan.request())
        || !persistPending(settings, "Conf/twoHopPendingEntryMaterial/" + plan.pairId(), operation, plan.request()))
        return failed();
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    QByteArray output;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/entry_material_job.py")
        + " --state-dir " + quote(base + "/state") + " --request-base64 " + quote(QString::fromLatin1(
            QJsonDocument(plan.request()).toJson(QJsonDocument::Compact).toBase64())), output);
    if (error != ErrorCode::NoError)
        return failed(error);
    const auto receipt = object(output);
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    if (receipt.size() != 13 || !receipt.value("complete").isBool() || !receipt.value("complete").toBool()
        || receipt.value("requestDigest").toString() != plan.requestDigest()
        || !digest.match(receipt.value("materialDigest").toString()).hasMatch())
        return failed();
    const auto request = plan.request();
    for (auto field = request.begin(); field != request.end(); ++field) {
        if (receipt.value(field.key()) != field.value())
            return failed();
    }
    return {ErrorCode::NoError, true, receipt};
}

std::optional<TwoHopEntryMaterialPlan> TwoHopSshWorker::pendingEntryMaterial(const QString &pairId,
    SecureQSettings &settings, TwoHopOperation *operation)
{
    TwoHopOperation op;
    const auto request = pendingRequest(settings, "Conf/twoHopPendingEntryMaterial/" + pairId, pairId, op);
    if (!request)
        return std::nullopt;
    auto plan = TwoHopEntryMaterialPlan::resume(op, *request);
    if (plan && operation)
        *operation = op;
    return plan;
}

static TwoHopWorkerResult materialReceipt(const TwoHopExitMaterialPlan &plan, const QJsonObject &receipt)
{
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    if (receipt.size() != 13 || !receipt.value("complete").isBool()
        || !receipt.value("complete").toBool() || receipt.value("requestDigest").toString() != plan.requestDigest()
        || !digest.match(receipt.value("materialDigest").toString()).hasMatch())
        return failed();
    const auto request = plan.request();
    for (auto field = request.begin(); field != request.end(); ++field) {
        if (receipt.value(field.key()) != field.value())
            return failed();
    }
    return {ErrorCode::NoError, true, receipt};
}

TwoHopWorkerResult TwoHopSshWorker::initializeExitMaterialPersisted(const TwoHopOperation &operation,
    const TwoHopExitMaterialPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    if (!TwoHopExitMaterialPlan::resume(operation, plan.request())
        || !persistPending(settings, "Conf/twoHopPendingExitMaterial/" + plan.pairId(), operation, plan.request()))
        return failed();
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    QByteArray output;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/exit_material_job.py")
        + " --state-dir " + quote(base + "/state")
        + " --request-base64 " + quote(QString::fromLatin1(plan.m_requestBytes.toBase64())), output);
    return error == ErrorCode::NoError ? materialReceipt(plan, object(output)) : failed(error);
}

TwoHopWorkerResult TwoHopSshWorker::verifyEntryClosedPersisted(const TwoHopOperation &operation,
    const TwoHopEntryPlan &prepared, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    if (!operation.isValid() || !operation.pending || operation.step != TwoHopOperation::Step::Verify)
        return failed();
    auto activating = operation;
    activating.step = TwoHopOperation::Step::Activate;
    ++activating.revision;
    const auto activation = TwoHopEntryActivationPlan::create(activating, prepared);
    const auto saved = pendingEntry(prepared.pairId(), settings);
    if (!activation || !saved || saved->request() != prepared.request())
        return failed();
    auto request = activation->request();
    request.insert("step", "verify");
    request.insert("revision", QString::number(operation.revision));
    if (!persistPending(settings, "Conf/twoHopPendingVerification/" + prepared.pairId(), operation, request))
        return failed();
    const QString base = "/opt/amnezia/two-hop/" + prepared.pairId();
    QByteArray output;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + prepared.bundleDigest() + "/host_service.py")
        + " --entry --verify-closed --state-dir " + quote(base + "/state") + " --request-base64 "
        + quote(QString::fromLatin1(QJsonDocument(request).toJson(QJsonDocument::Compact).toBase64())), output);
    if (error != ErrorCode::NoError)
        return failed(error);
    const auto receipt = object(output);
    if (receipt.size() != 7 || !receipt.value("complete").isBool()
        || receipt.value("requestDigest").toString() != hash(QJsonDocument(request).toJson(QJsonDocument::Compact)))
        return failed();
    for (const auto &field : {"version", "pairId", "operationId", "revision", "step"}) {
        if (receipt.value(field) != request.value(field))
            return failed();
    }
    return {ErrorCode::NoError, receipt.value("complete").toBool(), receipt};
}

std::optional<TwoHopServiceRemovalPlan> TwoHopServiceRemovalPlan::build(
    const TwoHopOperation &operation, const QJsonObject &service, bool entry)
{
    if (!operation.isValid() || !operation.pending
        || operation.step != (entry ? TwoHopOperation::Step::RemoveEntry : TwoHopOperation::Step::RemoveExit))
        return std::nullopt;
    auto prepared = operation;
    prepared.step = entry ? TwoHopOperation::Step::PrepareEntry : TwoHopOperation::Step::PrepareExit;
    bool ok = false;
    prepared.revision = service.value("revision").toString().toULongLong(&ok);
    if (!ok || prepared.revision >= operation.revision
        || (entry ? !TwoHopEntryPlan::resume(prepared, service).has_value()
                  : !TwoHopExitServicePlan::resume(prepared, service).has_value()))
        return std::nullopt;
    TwoHopServiceRemovalPlan plan;
    plan.m_serviceRequest = service;
    for (const auto &field : {"version", "pairId", "operationId", "workerBundle", "topologyDigest"})
        plan.m_request.insert(field, service.value(field));
    plan.m_request.insert("step", TwoHopOperation::stepName(operation.step));
    plan.m_request.insert("revision", QString::number(operation.revision));
    plan.m_request.insert("planDigest", hash(QJsonDocument(service).toJson(QJsonDocument::Compact)));
    return plan;
}

std::optional<TwoHopServiceRemovalPlan> TwoHopServiceRemovalPlan::create(
    const TwoHopOperation &operation, const TwoHopEntryPlan &entry)
{
    return build(operation, entry.request(), true);
}

std::optional<TwoHopServiceRemovalPlan> TwoHopServiceRemovalPlan::create(
    const TwoHopOperation &operation, const TwoHopExitServicePlan &exit)
{
    return build(operation, exit.request(), false);
}

QString TwoHopServiceRemovalPlan::requestDigest() const
{
    return hash(QJsonDocument(m_request).toJson(QJsonDocument::Compact));
}

TwoHopWorkerResult TwoHopSshWorker::removeServicePersisted(const TwoHopOperation &operation,
    const TwoHopServiceRemovalPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    std::optional<TwoHopServiceRemovalPlan> validated;
    if (plan.isEntry()) {
        const auto parent = pendingEntry(plan.pairId(), settings);
        if (parent && parent->request() == plan.serviceRequest())
            validated = TwoHopServiceRemovalPlan::create(operation, *parent);
    } else {
        const auto parent = pendingExitService(plan.pairId(), settings);
        if (parent && parent->request() == plan.serviceRequest())
            validated = TwoHopServiceRemovalPlan::create(operation, *parent);
    }
    if (!validated || validated->request() != plan.request()
        || !persistPending(settings, "Conf/twoHopPendingRemoval/" + plan.pairId()
            + (plan.isEntry() ? "/entry" : "/exit"), operation, plan.request()))
        return failed();
    const auto request = plan.request();
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    QByteArray output;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + request.value("workerBundle").toString()
            + "/host_service.py") + (plan.isEntry() ? " --entry" : "")
        + " --stop --state-dir " + quote(base + "/state") + " --request-base64 "
        + quote(QString::fromLatin1(QJsonDocument(request).toJson(QJsonDocument::Compact).toBase64())), output);
    if (error != ErrorCode::NoError)
        return failed(error);
    const auto receipt = object(output);
    if (receipt.size() != 7 || !receipt.value("complete").isBool()
        || receipt.value("requestDigest").toString() != plan.requestDigest())
        return failed();
    for (const auto &field : {"version", "pairId", "operationId", "revision", "step"}) {
        if (receipt.value(field) != request.value(field))
            return failed();
    }
    return {ErrorCode::NoError, receipt.value("complete").toBool(), receipt};
}

std::optional<TwoHopEntryActivationPlan> TwoHopEntryActivationPlan::create(
    const TwoHopOperation &operation, const TwoHopEntryPlan &preparedEntry)
{
    if (!operation.isValid() || !operation.pending || operation.step != TwoHopOperation::Step::Activate
        || operation.revision < 3)
        return std::nullopt;
    auto prepare = operation;
    prepare.step = TwoHopOperation::Step::PrepareEntry;
    prepare.revision -= 2;
    if (!TwoHopEntryPlan::resume(prepare, preparedEntry.request()))
        return std::nullopt;
    TwoHopEntryActivationPlan plan;
    plan.m_entryRequest = preparedEntry.request();
    for (const auto &field : {"version", "pairId", "operationId", "workerBundle", "topologyDigest"})
        plan.m_request.insert(field, plan.m_entryRequest.value(field));
    plan.m_request.insert("step", "activate");
    plan.m_request.insert("revision", QString::number(operation.revision));
    plan.m_request.insert("planDigest", preparedEntry.requestDigest());
    return plan;
}

std::optional<TwoHopEntryActivationPlan> TwoHopEntryActivationPlan::resume(
    const TwoHopOperation &operation, const QJsonObject &request, const TwoHopEntryPlan &preparedEntry)
{
    const auto plan = create(operation, preparedEntry);
    return plan && plan->request() == request ? plan : std::nullopt;
}

QString TwoHopEntryActivationPlan::requestDigest() const
{
    return hash(QJsonDocument(m_request).toJson(QJsonDocument::Compact));
}

static TwoHopWorkerResult activationReceipt(const TwoHopEntryActivationPlan &plan, const QJsonObject &receipt)
{
    if (receipt.size() != 7 || !receipt.value("complete").isBool()
        || receipt.value("requestDigest").toString() != plan.requestDigest())
        return failed();
    const auto request = plan.request();
    for (const auto &field : {"version", "pairId", "operationId", "revision", "step"}) {
        if (receipt.value(field) != request.value(field))
            return failed();
    }
    return {ErrorCode::NoError, receipt.value("complete").toBool(), receipt};
}

TwoHopWorkerResult TwoHopSshWorker::activateEntryPersisted(const TwoHopOperation &operation,
    const TwoHopEntryActivationPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    const auto entry = pendingEntry(plan.pairId(), settings);
    if (!entry || entry->request() != plan.entryRequest()
        || !TwoHopEntryActivationPlan::resume(operation, plan.request(), *entry)
        || !persistPending(settings, "Conf/twoHopPendingEntryActivation/" + plan.pairId(), operation, plan.request()))
        return failed();
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    QByteArray output;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/host_service.py")
        + " --entry --activate --state-dir " + quote(base + "/state") + " --request-base64 "
        + quote(QString::fromLatin1(QJsonDocument(plan.request()).toJson(QJsonDocument::Compact).toBase64())), output);
    return error == ErrorCode::NoError ? activationReceipt(plan, object(output)) : failed(error);
}

std::optional<TwoHopEntryActivationPlan> TwoHopSshWorker::pendingEntryActivation(const QString &pairId,
    SecureQSettings &settings, TwoHopOperation *operation)
{
    TwoHopOperation op;
    const auto request = pendingRequest(settings, "Conf/twoHopPendingEntryActivation/" + pairId, pairId, op);
    const auto entry = pendingEntry(pairId, settings);
    if (!request || !entry)
        return std::nullopt;
    const auto plan = TwoHopEntryActivationPlan::resume(op, *request, *entry);
    if (plan && operation)
        *operation = op;
    return plan;
}

static bool validDeviceExport(const TwoHopOperation &operation, const TwoHopEntryActivationPlan &plan,
    const QJsonObject &activated, const QJsonObject &materialReceipt)
{
    if (operation.revision < 3)
        return false;
    auto prepare = operation;
    prepare.step = TwoHopOperation::Step::PrepareEntry;
    prepare.revision -= 2;
    const auto entry = TwoHopEntryPlan::resume(prepare, plan.entryRequest());
    auto materialRequest = materialReceipt;
    for (const auto &field : {"complete", "requestDigest", "materialDigest"})
        materialRequest.remove(field);
    const auto material = TwoHopEntryMaterialPlan::resume(prepare, materialRequest);
    const auto activation = activationReceipt(plan, activated);
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    if (!entry || !TwoHopEntryActivationPlan::resume(operation, plan.request(), *entry)
        || !material || materialReceipt.size() != 13 || !materialReceipt.value("complete").isBool()
        || !materialReceipt.value("complete").toBool()
        || materialReceipt.value("requestDigest").toString() != material->requestDigest()
        || !digest.match(materialReceipt.value("materialDigest").toString()).hasMatch()
        || materialRequest.value("workerBundle").toString() != plan.bundleDigest()
        || materialRequest.value("imageId") != plan.entryRequest().value("runtime").toObject().value("entryImage")
        || activation.error != ErrorCode::NoError || !activation.complete)
        return false;
    return true;
}

static bool validDeviceSnapshot(const TwoHopEntryActivationPlan &plan,
    const QJsonObject &materialReceipt, const QByteArray &candidate)
{
    const auto snapshot = object(candidate);
    return candidate.size() > 0 && candidate.size() <= 131072
        && snapshot.size() == 7 && versionOne(snapshot) && snapshot.value("pairId").toString() == plan.pairId()
        && snapshot.value("requestDigest").toString() == plan.requestDigest()
        && snapshot.value("planDigest") == plan.request().value("planDigest")
        && snapshot.value("materialDigest") == materialReceipt.value("materialDigest")
        && snapshot.value("protocol") == plan.entryRequest().value("runtime").toObject().value("entryProtocol")
        && snapshot.value("nativeProfile").isString() && !snapshot.value("nativeProfile").toString().isEmpty();
}

ErrorCode TwoHopSshWorker::fetchDeviceProfile(const TwoHopOperation &operation, const TwoHopEntryActivationPlan &plan,
    const QJsonObject &completedActivationReceipt, const QJsonObject &completedMaterialReceipt,
    TwoHopSshTransport &transport, QByteArray &payload, bool *pending)
{
    payload.clear();
    if (pending)
        *pending = false;
    if (!validDeviceExport(operation, plan, completedActivationReceipt, completedMaterialReceipt))
        return ErrorCode::SshInternalError;
    QByteArray output;
    auto error = transport.runPublicCommand("id -u", output);
    if (error != ErrorCode::NoError)
        return error;
    const auto uidText = output.trimmed();
    bool parsed = false;
    const auto uid = uidText.toULongLong(&parsed);
    if (!parsed || uid >= 4294967295ULL || QByteArray::number(uid) != uidText)
        return ErrorCode::SshInternalError;
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/host_service.py")
        + " --entry --export-device --uid " + QString::number(uid) + " --state-dir " + quote(base + "/state")
        + " --request-base64 " + quote(QString::fromLatin1(
            QJsonDocument(plan.entryRequest()).toJson(QJsonDocument::Compact).toBase64())), output);
    if (error != ErrorCode::NoError)
        return error;
    const auto receipt = object(output);
    if (receipt.size() == 4 && versionOne(receipt) && receipt.value("pairId").toString() == plan.pairId()
        && receipt.value("planDigest") == plan.request().value("planDigest")
        && receipt.value("busy").isBool() && receipt.value("busy").toBool()) {
        if (!pending)
            return ErrorCode::SshInternalError;
        *pending = true;
        return ErrorCode::NoError;
    }
    const auto path = "/var/lib/amnezia-two-hop-device-exports/" + QString::number(uid)
        + "-" + plan.requestDigest() + "/device-profile.json";
    const auto bytes = receipt.value("bytes").toDouble(-1);
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    if (receipt.size() != 8 || !versionOne(receipt) || receipt.value("pairId").toString() != plan.pairId()
        || receipt.value("requestDigest").toString() != plan.requestDigest()
        || receipt.value("materialDigest") != completedMaterialReceipt.value("materialDigest")
        || !receipt.value("uid").isDouble() || receipt.value("uid").toDouble() != static_cast<double>(uid)
        || receipt.value("path").toString() != path || bytes < 1 || bytes > 131072
        || bytes != static_cast<qint64>(bytes)
        || !digest.match(receipt.value("sha256").toString()).hasMatch())
        return ErrorCode::SshInternalError;
    QByteArray candidate;
    error = transport.downloadPrivate(path, static_cast<qint64>(bytes),
                                     receipt.value("sha256").toString().toLatin1(), candidate);
    if (error != ErrorCode::NoError)
        return error;
    if (candidate.size() != static_cast<qint64>(bytes) || hash(candidate) != receipt.value("sha256").toString()
        || !validDeviceSnapshot(plan, completedMaterialReceipt, candidate))
        return ErrorCode::SshInternalError;
    payload = candidate;
    return ErrorCode::NoError;
}

ErrorCode TwoHopSshWorker::cleanDeviceProfile(const TwoHopOperation &operation, const TwoHopEntryActivationPlan &plan,
    const QJsonObject &completedActivationReceipt, const QJsonObject &completedMaterialReceipt,
    const QByteArray &privateSnapshot, TwoHopSshTransport &transport)
{
    if (!validDeviceExport(operation, plan, completedActivationReceipt, completedMaterialReceipt)
        || !validDeviceSnapshot(plan, completedMaterialReceipt, privateSnapshot))
        return ErrorCode::SshInternalError;
    QByteArray output;
    auto error = transport.runPublicCommand("id -u", output);
    if (error != ErrorCode::NoError)
        return error;
    const auto uidText = output.trimmed();
    bool parsed = false;
    const auto uid = uidText.toULongLong(&parsed);
    if (!parsed || uid >= 4294967295ULL || QByteArray::number(uid) != uidText)
        return ErrorCode::SshInternalError;
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/host_service.py")
        + " --entry --clean-device-export --uid " + QString::number(uid)
        + " --sha256 " + hash(privateSnapshot) + " --state-dir " + quote(base + "/state")
        + " --request-base64 " + quote(QString::fromLatin1(
            QJsonDocument(plan.entryRequest()).toJson(QJsonDocument::Compact).toBase64())), output);
    if (error != ErrorCode::NoError)
        return error;
    const auto receipt = object(output);
    return receipt.size() == 5 && versionOne(receipt) && receipt.value("pairId").toString() == plan.pairId()
        && receipt.value("requestDigest").toString() == plan.requestDigest()
        && receipt.value("uid").isDouble() && receipt.value("uid").toDouble() == static_cast<double>(uid)
        && receipt.value("cleaned").isBool() && receipt.value("cleaned").toBool()
        ? ErrorCode::NoError : ErrorCode::SshInternalError;
}

std::optional<TwoHopExitServicePlan> TwoHopExitServicePlan::create(
    const TwoHopOperation &operation, const TwoHopExitMaterialPlan &material,
    const QJsonObject &completedMaterialReceipt, const QJsonObject &completedIdentityReceipt,
    const QJsonObject &health)
{
    const auto checked = TwoHopExitMaterialPlan::create(operation, completedIdentityReceipt,
        material.request().value("protocolSpec").toObject());
    if (!checked || checked->request() != material.request()
        || materialReceipt(material, completedMaterialReceipt).error != ErrorCode::NoError)
        return std::nullopt;
    auto request = material.request();
    request.remove("protocolSpec");
    request.remove("role");
    request.remove("sourceDigest");
    request.insert("step", "prepare-exit");
    request.insert("materialRequestDigest", material.requestDigest());
    request.insert("materialDigest", completedMaterialReceipt.value("materialDigest"));
    request.insert("runtime", QJsonObject {
        {"version", 1}, {"pairId", material.pairId()}, {"binding", material.requestDigest()},
        {"materialDigest", completedMaterialReceipt.value("materialDigest")},
        {"publicKey", completedIdentityReceipt.value("publicKey")}, {"wan", "eth0"}, {"health", health}
    });
    return resume(operation, request);
}

std::optional<TwoHopExitServicePlan> TwoHopExitServicePlan::resume(
    const TwoHopOperation &operation, const QJsonObject &request)
{
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    static const QRegularExpression image(QStringLiteral("\\Asha256:[0-9a-f]{64}\\z"));
    if (request.size() != 11 || imageRole(operation) != "exit" || !versionOne(request)
        || request.value("pairId").toString() != operation.topology.id
        || request.value("operationId").toString() != operation.id
        || request.value("revision").toString() != QString::number(operation.revision)
        || request.value("step").toString() != "prepare-exit"
        || request.value("topologyDigest").toString()
            != hash(QJsonDocument(operation.topology.toJson()).toJson(QJsonDocument::Compact))
        || !digest.match(request.value("workerBundle").toString()).hasMatch()
        || !image.match(request.value("imageId").toString()).hasMatch()
        || !digest.match(request.value("materialRequestDigest").toString()).hasMatch()
        || !digest.match(request.value("materialDigest").toString()).hasMatch()
        || !request.value("runtime").isObject())
        return std::nullopt;
    const auto runtime = request.value("runtime").toObject();
    const auto pin = runtime.value("publicKey").toString().toLatin1();
    const auto raw = QByteArray::fromBase64(pin);
    if (runtime.size() != 7 || !versionOne(runtime) || runtime.value("pairId") != request.value("pairId")
        || runtime.value("binding") != request.value("materialRequestDigest")
        || runtime.value("materialDigest") != request.value("materialDigest")
        || runtime.value("wan").toString() != "eth0" || raw.size() != 32 || raw.toBase64() != pin
        || !runtime.value("health").isObject())
        return std::nullopt;
    const auto health = runtime.value("health").toObject();
    auto ipv4 = [](const QJsonValue &value) {
        const QHostAddress address(value.toString());
        return value.isString() && address.protocol() == QAbstractSocket::IPv4Protocol
            && address.toString() == value.toString();
    };
    const QHostAddress address(health.value("address").toString());
    const quint32 ip = address.toIPv4Address();
    if (health.size() != 4 || !ipv4(health.value("address"))
        || !((ip >> 24) == 10 || (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8)
        || !health.value("resolvers").isArray())
        return std::nullopt;
    for (const auto &port : {"adminPort", "clientPort"}) {
        const auto value = health.value(port);
        if (!value.isDouble() || value.toDouble() != value.toInt() || value.toInt() < 1 || value.toInt() > 65535)
            return std::nullopt;
    }
    const auto resolvers = health.value("resolvers").toArray();
    if (health.value("adminPort") == health.value("clientPort") || resolvers.isEmpty() || resolvers.size() > 4)
        return std::nullopt;
    for (const auto &resolver : resolvers) {
        const QHostAddress dns(resolver.toString());
        if (!ipv4(resolver) || dns.isNull() || dns.isLoopback() || dns.isMulticast())
            return std::nullopt;
    }
    TwoHopExitServicePlan plan;
    plan.m_request = request;
    return plan;
}

QString TwoHopExitServicePlan::requestDigest() const
{
    return hash(QJsonDocument(m_request).toJson(QJsonDocument::Compact));
}

template<typename Plan>
static TwoHopWorkerResult serviceCommand(const Plan &plan,
    TwoHopSshTransport &transport, bool install, bool entry = false)
{
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    QByteArray output;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/host_service.py")
        + (entry ? " --entry" : "")
        + " --state-dir " + quote(base + "/state")
        + " --request-base64 " + quote(QString::fromLatin1(
            QJsonDocument(plan.request()).toJson(QJsonDocument::Compact).toBase64()))
        + (install ? " --install" : " --poll"), output);
    if (error != ErrorCode::NoError)
        return failed(error);
    const auto receipt = object(output);
    const auto request = plan.request();
    if (receipt.size() != 10 || receipt.value("requestDigest").toString() != plan.requestDigest())
        return failed();
    for (const auto &field : {"version", "pairId", "operationId", "revision", "step"}) {
        if (receipt.value(field) != request.value(field))
            return failed();
    }
    for (const auto &field : {"complete", "desiredRunning", "unitActive", "processesRunning"}) {
        if (!receipt.value(field).isBool())
            return failed();
    }
    // Historical process installation acknowledgement only, never readiness.
    return {ErrorCode::NoError, receipt.value("complete").toBool(), receipt};
}

TwoHopWorkerResult TwoHopSshWorker::installEntryServicePersisted(const TwoHopOperation &operation,
    const TwoHopEntryPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    // Reuse reviewed private staging; pending operation/request is durable
    // before either staging or unit installation. Preparation need not yet be
    // complete: the installed supervisor owns ongoing closed reconciliation.
    if (!TwoHopEntryPlan::resume(operation, plan.request())
        || !persistPending(settings, "Conf/twoHopPendingEntry/" + plan.pairId(), operation, plan.request()))
        return failed();
    // Only the installed supervisor reconciles runtime state. The legacy
    // prepareEntry path also runs host_job.py and would race that supervisor.
    const auto staged = stageEntry(plan, transport);
    if (staged.error != ErrorCode::NoError)
        return staged;
    return serviceCommand(plan, transport, true, true);
}

TwoHopWorkerResult TwoHopSshWorker::pollEntryService(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport)
{
    return serviceCommand(plan, transport, false, true);
}

TwoHopWorkerResult TwoHopSshWorker::prepareExitServicePersisted(const TwoHopOperation &operation,
    const TwoHopExitServicePlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    if (!TwoHopExitServicePlan::resume(operation, plan.request())
        || !persistPending(settings, "Conf/twoHopPendingExitService/" + plan.pairId(), operation, plan.request()))
        return failed();
    return serviceCommand(plan, transport, true);
}

TwoHopWorkerResult TwoHopSshWorker::pollExitService(const TwoHopExitServicePlan &plan, TwoHopSshTransport &transport)
{
    return serviceCommand(plan, transport, false);
}

std::optional<TwoHopExitServicePlan> TwoHopSshWorker::pendingExitService(const QString &pairId,
    SecureQSettings &settings, TwoHopOperation *operation)
{
    TwoHopOperation op;
    const auto request = pendingRequest(settings, "Conf/twoHopPendingExitService/" + pairId, pairId, op);
    if (!request)
        return std::nullopt;
    auto plan = TwoHopExitServicePlan::resume(op, *request);
    if (plan && operation)
        *operation = op;
    return plan;
}

static QJsonObject serviceClientSnapshot(const TwoHopExitMaterialPlan &plan,
    const QJsonObject &completedMaterialReceipt, const QByteArray &candidate)
{
    if (candidate.size() < 1 || candidate.size() > 131072)
        return {};
    const auto snapshot = object(candidate);
    const auto admin = snapshot.value("adminKey").toString().toLatin1();
    const auto decoded = QByteArray::fromBase64(admin);
    if (snapshot.size() != 7 || !versionOne(snapshot)
        || snapshot.value("pairId").toString() != plan.pairId()
        || snapshot.value("requestDigest").toString() != plan.requestDigest()
        || snapshot.value("materialDigest") != completedMaterialReceipt.value("materialDigest")
        || snapshot.value("protocol") != plan.request().value("protocolSpec").toObject().value("protocol")
        || !snapshot.value("nativeProfile").isString() || snapshot.value("nativeProfile").toString().isEmpty()
        || decoded.size() != 32 || decoded.toBase64() != admin)
        return {};
    return snapshot;
}

std::optional<TwoHopEntryPlan> TwoHopSshWorker::entryFromServiceClient(
    const TwoHopOperation &entryOperation, const TwoHopOperation &exitOperation,
    const TwoHopExitMaterialPlan &materialPlan, const QJsonObject &completedMaterialReceipt,
    const QByteArray &privateSnapshot, const QJsonObject &network, const QJsonObject &runtime)
{
    if (!TwoHopExitMaterialPlan::resume(exitOperation, materialPlan.request())
        || materialReceipt(materialPlan, completedMaterialReceipt).error != ErrorCode::NoError
        || !entryOperation.isValid() || entryOperation.step != TwoHopOperation::Step::PrepareEntry
        || !entryOperation.pending || entryOperation.id != exitOperation.id
        || entryOperation.topology.toJson() != exitOperation.topology.toJson()
        || entryOperation.revision != exitOperation.revision + 1)
        return std::nullopt;
    const auto snapshot = serviceClientSnapshot(materialPlan, completedMaterialReceipt, privateSnapshot);
    static const QRegularExpression interface(QStringLiteral("\\A[a-zA-Z][a-zA-Z0-9_-]{0,14}\\z"));
    static const QRegularExpression address(QStringLiteral("\\A(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\z"));
    static const QRegularExpression bridge(QStringLiteral("\\A(?:[0-9]{1,3}\\.){3}[0-9]{1,3}/(?:2[4-9]|30)\\z"));
    if (snapshot.isEmpty() || network.size() != 4
        || !interface.match(network.value("wan").toString()).hasMatch()
        || !address.match(network.value("healthAddress").toString()).hasMatch()
        || !bridge.match(network.value("bridgeAddress").toString()).hasMatch()
        || !network.value("healthPort").isDouble()
        || network.value("healthPort").toDouble() != network.value("healthPort").toInt()
        || network.value("healthPort").toInt() < 1 || network.value("healthPort").toInt() > 65535)
        return std::nullopt;
    const auto spec = materialPlan.request().value("protocolSpec").toObject();
    const auto topology = entryOperation.topology.toJson();
    const QJsonObject gateway {
        {"version", 1}, {"pairId", entryOperation.topology.id},
        {"entryProtocol", topology.value("entryProtocol")}, {"exitProtocol", topology.value("exitProtocol")},
        {"wan", network.value("wan")}, {"nativeProfile", snapshot.value("nativeProfile")},
        {"endpoint", spec.value("endpoint")}, {"mtu", spec.value("mtu")},
        {"bridgeAddress", network.value("bridgeAddress")},
        {"health", QJsonObject {{"address", network.value("healthAddress")},
                                {"port", network.value("healthPort")}, {"key", snapshot.value("adminKey")}}}
    };
    // The caller must explicitly advance/persist the parent operation. Neither
    // fetching material nor constructing this private plan acknowledges a phase.
    return TwoHopEntryPlan::create(entryOperation, gateway, runtime);
}

ErrorCode TwoHopSshWorker::cleanExitServiceClient(const TwoHopOperation &operation,
    const TwoHopExitMaterialPlan &plan, const QJsonObject &completedMaterialReceipt,
    const QByteArray &privateSnapshot, TwoHopSshTransport &transport)
{
    if (!TwoHopExitMaterialPlan::resume(operation, plan.request())
        || materialReceipt(plan, completedMaterialReceipt).error != ErrorCode::NoError
        || serviceClientSnapshot(plan, completedMaterialReceipt, privateSnapshot).isEmpty())
        return ErrorCode::SshInternalError;
    QByteArray output;
    auto error = transport.runPublicCommand("id -u", output);
    if (error != ErrorCode::NoError)
        return error;
    const auto uidText = output.trimmed();
    bool parsed = false;
    const auto uid = uidText.toULongLong(&parsed);
    if (!parsed || uid >= 4294967295ULL || QByteArray::number(uid) != uidText)
        return ErrorCode::SshInternalError;
    const auto base = "/opt/amnezia/two-hop/" + plan.pairId();
    error = transport.runPublicCommand(
        "sudo -n python3 -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/exit_material_job.py")
        + " --state-dir " + quote(base + "/state")
        + " --request-base64 " + quote(QString::fromLatin1(plan.m_requestBytes.toBase64()))
        + " --export-uid " + QString::number(uid) + " --clean-export-sha256 " + hash(privateSnapshot), output);
    if (error != ErrorCode::NoError)
        return error;
    const auto receipt = object(output);
    return receipt.size() == 5 && versionOne(receipt)
        && receipt.value("pairId").toString() == plan.pairId()
        && receipt.value("requestDigest").toString() == plan.requestDigest()
        && receipt.value("uid").isDouble() && receipt.value("uid").toDouble() == static_cast<double>(uid)
        && receipt.value("cleaned").isBool() && receipt.value("cleaned").toBool()
        ? ErrorCode::NoError : ErrorCode::SshInternalError;
}

ErrorCode TwoHopSshWorker::fetchExitServiceClient(const TwoHopOperation &operation,
    const TwoHopExitMaterialPlan &plan, const QJsonObject &completedMaterialReceipt,
    TwoHopSshTransport &transport, QByteArray &payload)
{
    payload.clear();
    if (!TwoHopExitMaterialPlan::resume(operation, plan.request())
        || materialReceipt(plan, completedMaterialReceipt).error != ErrorCode::NoError)
        return ErrorCode::SshInternalError;
    QByteArray output;
    auto error = transport.runPublicCommand("id -u", output);
    if (error != ErrorCode::NoError)
        return error;
    const auto uidText = output.trimmed();
    bool parsed = false;
    const auto uid = uidText.toULongLong(&parsed);
    if (!parsed || uid >= 4294967295ULL || QByteArray::number(uid) != uidText)
        return ErrorCode::SshInternalError;
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    error = transport.runPublicCommand(
        "sudo -n python3 -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/exit_material_job.py")
        + " --state-dir " + quote(base + "/state")
        + " --request-base64 " + quote(QString::fromLatin1(plan.m_requestBytes.toBase64()))
        + " --export-uid " + QString::number(uid), output);
    if (error != ErrorCode::NoError)
        return error;
    const auto receipt = object(output);
    const auto expectedPath = "/var/lib/amnezia-two-hop-exports/" + QString::number(uid)
        + "-" + plan.requestDigest() + "/service-client.json";
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    const auto bytes = receipt.value("bytes").toDouble(-1);
    if (receipt.size() != 8 || !versionOne(receipt)
        || receipt.value("pairId").toString() != plan.pairId()
        || receipt.value("requestDigest").toString() != plan.requestDigest()
        || receipt.value("materialDigest") != completedMaterialReceipt.value("materialDigest")
        || !receipt.value("uid").isDouble() || receipt.value("uid").toDouble() != static_cast<double>(uid)
        || receipt.value("path").toString() != expectedPath
        || !receipt.value("bytes").isDouble() || bytes < 1 || bytes > 131072
        || bytes != static_cast<qint64>(bytes)
        || !digest.match(receipt.value("sha256").toString()).hasMatch())
        return ErrorCode::SshInternalError;
    QByteArray candidate;
    const auto expectedHash = receipt.value("sha256").toString().toLatin1();
    error = transport.downloadPrivate(expectedPath, static_cast<qint64>(bytes), expectedHash, candidate);
    if (error != ErrorCode::NoError)
        return error;
    if (candidate.size() != static_cast<qint64>(bytes) || hash(candidate).toLatin1() != expectedHash)
        return ErrorCode::SshInternalError;
    if (serviceClientSnapshot(plan, completedMaterialReceipt, candidate).isEmpty())
        return ErrorCode::SshInternalError;
    payload = std::move(candidate);
    return ErrorCode::NoError;
}

std::optional<TwoHopExitMaterialPlan> TwoHopSshWorker::pendingExitMaterial(const QString &pairId,
    SecureQSettings &settings, TwoHopOperation *operation)
{
    TwoHopOperation op;
    const auto request = pendingRequest(settings, "Conf/twoHopPendingExitMaterial/" + pairId, pairId, op);
    if (!request)
        return std::nullopt;
    auto plan = TwoHopExitMaterialPlan::resume(op, *request);
    if (plan && operation)
        *operation = op;
    return plan;
}

TwoHopWorkerResult TwoHopSshWorker::prepareEntry(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport)
{
    const auto staged = stageEntry(plan, transport);
    if (staged.error != ErrorCode::NoError)
        return staged;
    return pollEntry(plan, transport);
}

TwoHopWorkerResult TwoHopSshWorker::stageEntry(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport)
{
    if (plan.m_requestBytes.isEmpty())
        return failed();
    const auto staging = plan.m_bundle.stage(plan.pairId(), plan.requestDigest(),
        {{"gateway.pending", plan.m_gateway}, {"request.pending", plan.m_requestBytes}}, transport);
    if (staging.error != ErrorCode::NoError)
        return failed(staging.error);
    QByteArray output;
    auto error = ErrorCode::NoError;
    for (const auto &kind : {QStringLiteral("gateway"), QStringLiteral("request")}) {
        const auto &payload = kind == "gateway" ? plan.m_gateway : plan.m_requestBytes;
        const auto source = staging.directory + "/" + kind + ".pending";
        error = transport.runPublicCommand(
            "sudo -n python3 -E -s " + quote(staging.workers + "/import_staged.py")
            + " --directory " + quote(staging.state) + " --source " + quote(source) + " --source-uid " + staging.uid
            + " --pair-id " + quote(plan.pairId()) + " --kind " + kind + " --sha256 " + hash(payload), output);
        if (error != ErrorCode::NoError)
            return failed(error);
        const auto receipt = object(output);
        if (receipt.size() != 5 || !versionOne(receipt) || receipt.value("pairId").toString() != plan.pairId()
            || receipt.value("kind").toString() != kind || receipt.value("sha256").toString() != hash(payload)
            || !receipt.value("bytes").isDouble() || receipt.value("bytes").toDouble() != payload.size())
            return failed();
    }
    error = staging.cleanup(transport);
    if (error != ErrorCode::NoError)
        return failed(error);
    return {ErrorCode::NoError, false, {}};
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
