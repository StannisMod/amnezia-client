#include "twoHopSshWorker.h"
#include <QElapsedTimer>

#include <QCryptographicHash>
#include <QDebug>
#include <QFile>
#include <QHostAddress>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <QUuid>
#include "core/utils/selfhosted/sshSession.h"
#include "core/utils/selfhosted/pinnedSshSession.h"
#include "core/controllers/selfhosted/twoHopDeploymentJournal.h"
#include "secureQSettings.h"

namespace amnezia {

QString twoHopPublicDiagnostic(const QByteArray &raw)
{
    // Fixed failure tokens only. Job scripts emit a single
    // two_hop_<job>_failed[:category] token on stderr; arbitrary exception
    // text, tool output or secrets never reach the UI. The job vocabulary is
    // the exact set of emitters in the worker scripts, plus the single
    // client-side staged-upload failure set in twoHopWorkerBundle.cpp (no
    // server job runs yet when a proxied upload aborts, so only the client
    // can token it); categories are bounded lowercase identifiers, so a
    // hostile host cannot push free-form text, URLs or hex-encoded secrets
    // through this channel.
    static const QRegularExpression safe(QStringLiteral(
        "\\Atwo_hop_(?:image_job|exit_identity_job|exit_material_job|entry_material|"
        "host_job|private_import|transfer|transfer_recovery|worker_bootstrap|exit_service|"
        "entry_listener|exit_runtime|gateway_runtime|docker_command|systemd_command|preflight|"
        "ssh_port_job)"
        "_failed(?::[a-z0-9_]{1,64})?\\z"));
    const auto lines = QString::fromUtf8(raw).split(
        QRegularExpression(QStringLiteral("[\\r\\n]+")), Qt::SkipEmptyParts);
    for (auto it = lines.crbegin(); it != lines.crend(); ++it) {
        const auto text = it->trimmed();
        if (safe.match(text).hasMatch())
            return text;
    }
    return {};
}

// Cross-file access for the coordinator's synchronous preflight refusal:
// validates the same bounded stderr-token vocabulary.
QString TwoHopSshWorker::publicDiagnosticToken(const QByteArray &raw)
{
    return twoHopPublicDiagnostic(raw);
}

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

QString publicPython(const QString &script)
{
    // executeBoundedPublic deliberately rejects literal CR/LF. Encode PUBLIC
    // source only; private action/profile bytes still travel exclusively SFTP.
    return "python3 -I -c " + quote("import base64;exec(base64.b64decode('"
        + QString::fromLatin1(script.toUtf8().toBase64()) + "'))");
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
    if (operation.topology.entryProtocol == DockerContainer::Xray)
        return runtime.value("entryTransport").toString() == "tcp";
    if (runtime.value("entryTransport").toString() == "tcp+udp")
        return false;
    return (operation.topology.entryProtocol != DockerContainer::WireGuard
            && operation.topology.entryProtocol != DockerContainer::Awg
            && operation.topology.entryProtocol != DockerContainer::Awg2)
        || runtime.value("entryTransport").toString() == "udp";
}

TwoHopWorkerResult failed(ErrorCode error = ErrorCode::SshRequestDeniedError, const QString &diagnostic = {})
{
    return {error, false, {}, diagnostic};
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
    QByteArray unused;
    return runPublicCommand(command, output, unused);
}

ErrorCode TwoHopSessionTransport::runPublicCommand(const QString &command, QByteArray &output,
    QByteArray &diagnostic)
{
    output.clear();
    diagnostic.clear();
    return m_session.runBoundedPublicCommand(m_credentials, command,
        [&](const QString &chunk, libssh::Client &) {
            const auto bytes = chunk.toUtf8();
            if (output.size() + bytes.size() > 65536)
                return ErrorCode::SshRequestDeniedError;
            output += bytes;
            return ErrorCode::NoError;
        },
        [&](const QString &chunk, libssh::Client &) {
            const auto bytes = chunk.toUtf8();
            // Bounded stderr tail; only token-validated categories reach the UI.
            if (diagnostic.size() + bytes.size() > 1024)
                diagnostic.remove(0, static_cast<int>(diagnostic.size() + bytes.size() - 1024));
            diagnostic += bytes;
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
    return prepareEntry(plan, transport, &settings);
}

namespace {
// Verbatim byte-for-byte records: restoring must never re-serialize, because
// pending records are compared byte-exact by the fail-closed resume paths.
const char *adminRecoveryKeys[] = {
    "twoHopDeployment", "twoHopDeploymentInputs", "twoHopEntryPreparation", "twoHopExitPreparation",
    "twoHopPendingEntry", "twoHopPendingEntryActivation", "twoHopPendingEntryMaterial",
    "twoHopPendingExitIdentity", "twoHopPendingExitMaterial", "twoHopPendingExitService",
    "twoHopPendingImage/entry", "twoHopPendingImage/exit",
    "twoHopDns", "twoHopPendingDns",
};
const qint64 adminRecoveryLimit = 256 * 1024;

QString adminRecoveryPath(const QString &pairId)
{
    return "/opt/amnezia/two-hop/" + pairId + "/state/admin-recovery.json";
}

// Record names mirror the settings layout; PendingImage nests the role after
// the pair id, everything else is Conf/<name>/<pair>.
QString adminRecoverySettingsKey(const QString &name, const QString &pairId)
{
    if (name.startsWith("twoHopPendingImage/"))
        return "Conf/twoHopPendingImage/" + pairId + "/" + name.section('/', 1);
    return "Conf/" + name + "/" + pairId;
}
} // namespace

QByteArray TwoHopSshWorker::assembleAdminRecovery(SecureQSettings &settings, const QString &pairId)
{
    const auto journalBytes = settings.value("Conf/twoHopDeployment/" + pairId).toByteArray();
    const auto journal = TwoHopDeploymentJournal::fromJson(
        QJsonDocument::fromJson(journalBytes).object());
    if (!journal || journal->operation().step != TwoHopOperation::Step::Complete
        || journal->operation().topology.id != pairId)
        return {};
    QJsonObject records;
    for (const auto *name : adminRecoveryKeys) {
        const auto key = QString::fromLatin1(name);
        const auto bytes = settings.value(adminRecoverySettingsKey(key, pairId)).toByteArray();
        if (!bytes.isEmpty())
            records.insert(key, QString::fromLatin1(bytes.toBase64()));
    }
    if (!records.contains("twoHopDeployment") || !records.contains("twoHopPendingEntry"))
        return {};
    const auto record = QJsonDocument(QJsonObject {
        {"version", 1}, {"pairId", pairId}, {"records", records}}).toJson(QJsonDocument::Compact);
    return record.size() <= adminRecoveryLimit ? record : QByteArray{};
}

bool TwoHopSshWorker::restoreAdminRecovery(SecureQSettings &settings, const QString &pairId, const QByteArray &record)
{
    if (record.isEmpty() || record.size() > adminRecoveryLimit)
        return false;
    const auto doc = QJsonDocument::fromJson(record);
    const auto root = doc.object();
    if (!doc.isObject() || root.size() != 3 || root.value("version").toInt() != 1
        || root.value("pairId").toString() != pairId || !root.value("records").isObject())
        return false;
    const auto records = root.value("records").toObject();
    static const QRegularExpression base64(QStringLiteral("\\A[A-Za-z0-9+/]*={0,2}\\z"));
    QJsonObject decoded;
    for (auto it = records.begin(); it != records.end(); ++it) {
        bool known = false;
        for (const auto *name : adminRecoveryKeys)
            known = known || it.key() == QLatin1String(name);
        if (!known || !it.value().isString() || !base64.match(it.value().toString()).hasMatch())
            return false;
        const auto bytes = QByteArray::fromBase64(it.value().toString().toLatin1());
        if (bytes.isEmpty() || !QJsonDocument::fromJson(bytes).isObject())
            return false;
        decoded.insert(it.key(), it.value());
    }
    const auto journalBytes = QByteArray::fromBase64(
        decoded.value("twoHopDeployment").toString().toLatin1());
    const auto journal = TwoHopDeploymentJournal::fromJson(QJsonDocument::fromJson(journalBytes).object());
    if (!journal || journal->operation().step != TwoHopOperation::Step::Complete
        || journal->operation().topology.id != pairId)
        return false;
    // Never clobber a different local journal for the same pair.
    const auto existing = settings.value("Conf/twoHopDeployment/" + pairId).toByteArray();
    if (!existing.isEmpty() && existing != journalBytes)
        return false;
    for (auto it = decoded.begin(); it != decoded.end(); ++it)
        settings.setValue(adminRecoverySettingsKey(it.key(), pairId),
                          QByteArray::fromBase64(it.value().toString().toLatin1()));
    return settings.sync();
}

ErrorCode TwoHopSshWorker::uploadAdminRecovery(TwoHopSshTransport &transport, const QString &pairId, const QByteArray &record)
{
    if (record.isEmpty() || record.size() > adminRecoveryLimit)
        return ErrorCode::SshInternalError;
    const auto path = adminRecoveryPath(pairId);
    QByteArray output;
    return transport.runPublicCommand(
        "printf %s " + quote(QString::fromLatin1(record.toBase64()))
        + " | base64 -d | sudo tee " + quote(path) + " >/dev/null"
        + " && sudo chmod 600 " + quote(path) + " && sudo test -s " + quote(path), output)
        == ErrorCode::NoError ? ErrorCode::NoError : ErrorCode::SshInternalError;
}

ErrorCode TwoHopSshWorker::downloadAdminRecovery(TwoHopSshTransport &transport, const QString &pairId, QByteArray &record)
{
    const auto path = adminRecoveryPath(pairId);
    QByteArray output;
    const auto error = transport.runPublicCommand("sudo cat " + quote(path), output);
    if (error != ErrorCode::NoError)
        return error;
    output = output.trimmed();
    if (output.isEmpty() || output.size() > adminRecoveryLimit)
        return ErrorCode::SshInternalError;
    record = output;
    return ErrorCode::NoError;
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
    QByteArray unused;
    return runPublicCommand(command, output, unused);
}

ErrorCode TwoHopPinnedTransport::runPublicCommand(const QString &command, QByteArray &output,
    QByteArray &diagnostic)
{
    const auto result = m_session.executeBoundedPublic(command);
    output = result.output;
    diagnostic = result.diagnostic;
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
    // Optional CI-published image for this exact context, passed out-of-band
    // (never inside the request/digest chain). The server verifies the
    // immutable source label and falls back to a local build.
    QFile prebuilt(":/server_scripts/two_hop/prebuilt-images.json");
    if (prebuilt.open(QIODevice::ReadOnly) && prebuilt.size() <= 65536) {
        const auto mapping = QJsonDocument::fromJson(prebuilt.readAll()).object();
        const auto ref = mapping.value(hash(plan.m_context)).toString();
        static const QRegularExpression prebuiltRef(
            QStringLiteral("\\Aghcr\\.io/[a-z0-9._/-]{1,200}@sha256:[0-9a-f]{64}\\z"));
        if (prebuiltRef.match(ref).hasMatch())
            plan.m_prebuiltImage = ref;
    }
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
    const TwoHopImagePlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport,
    const TwoHopProgressFn &progress)
{
    if (plan.m_context.isEmpty() || !TwoHopImagePlan::resume(operation, plan.request()))
        return failed();
    const QString key = "Conf/twoHopPendingImage/" + plan.pairId() + "/" + plan.role();
    if (!persistPending(settings, key, operation, plan.request()))
        return failed();
    const auto staging = plan.m_bundle.stage(plan.pairId(), plan.requestDigest(),
        {{"runtime-context.pending", plan.m_context}}, transport, &settings, plan.role(), progress);
    if (staging.error != ErrorCode::NoError)
        return failed(staging.error, staging.diagnostic);
    QByteArray output, diagnostics;
    QString prebuiltArgument;
    static const QRegularExpression prebuiltRef(
        QStringLiteral("\\Aghcr\\.io/[a-z0-9._/-]{1,200}@sha256:[0-9a-f]{64}\\z"));
    if (prebuiltRef.match(plan.m_prebuiltImage).hasMatch())
        prebuiltArgument = " --prebuilt " + quote(plan.m_prebuiltImage);
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -E -s " + quote(staging.workers + "/image_job.py")
        + " --state-dir " + quote(staging.state)
        + " --request-base64 " + quote(QString::fromLatin1(plan.m_requestBytes.toBase64()))
        + " --source " + quote(staging.directory + "/runtime-context.pending") + " --source-uid " + staging.uid
        + prebuiltArgument, output, diagnostics);
    if (error != ErrorCode::NoError)
        return failed(error, twoHopPublicDiagnostic(diagnostics));
    const auto receipt = imageReceipt(plan, output);
    if (receipt.error != ErrorCode::NoError)
        return receipt;
    QString cleanupDiagnostic;
    const auto cleaned = staging.cleanup(transport, &cleanupDiagnostic);
    return cleaned == ErrorCode::NoError ? receipt : failed(cleaned, cleanupDiagnostic);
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
    QByteArray output, diagnostics;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/image_job.py")
        + " --state-dir " + quote(base + "/state") + " --poll", output, diagnostics);
    if (error != ErrorCode::NoError)
        return failed(error, twoHopPublicDiagnostic(diagnostics));
    const auto receipt = imageReceipt(plan, output);
    if (receipt.error == ErrorCode::NoError)
        return receipt;
    // A bounded job receipt (a durably failed build) stays visible next to
    // its stderr token; only corrupt receipts are dropped.
    auto outcome = failed(receipt.error, twoHopPublicDiagnostic(diagnostics));
    outcome.receipt = receipt.receipt;
    return outcome;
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
    QByteArray output, diagnostics;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/exit_identity_job.py")
        + " --state-dir " + quote(base + "/state")
        + " --request-base64 " + quote(QString::fromLatin1(plan.m_requestBytes.toBase64())), output, diagnostics);
    if (error != ErrorCode::NoError)
        return failed(error, twoHopPublicDiagnostic(diagnostics));
    const QString diagnostic = twoHopPublicDiagnostic(diagnostics);
    const auto receipt = object(output);
    if (receipt.size() != 12 || !versionOne(receipt) || !receipt.value("complete").isBool()
        || !receipt.value("complete").toBool() || receipt.value("requestDigest").toString() != plan.requestDigest())
        return failed(ErrorCode::SshRequestDeniedError, diagnostic);
    const auto request = plan.request();
    for (auto field = request.begin(); field != request.end(); ++field) {
        if (receipt.value(field.key()) != field.value())
            return failed(ErrorCode::SshRequestDeniedError, diagnostic);
    }
    const auto encoded = receipt.value("publicKey").toString().toLatin1();
    const auto decoded = QByteArray::fromBase64(encoded);
    if (decoded.size() != 32 || decoded.toBase64() != encoded)
        return failed(ErrorCode::SshRequestDeniedError, diagnostic);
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
    const bool xray = protocol == "amnezia-xray";
    const bool generatedProtection = spec.contains("headerProtection");
    static const QRegularExpression ipv4(QStringLiteral("\\A(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\z"));
    static const QRegularExpression subnet(QStringLiteral("\\A(?:[0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}\\z"));
    if (spec.size() != (xray ? 8 : 6) + (generatedProtection ? 1 : 0) || protocol != expectedProtocol
        || (generatedProtection && (protocol != "amnezia-awg2" || !spec.value("headerProtection").isBool()))
        || (protocol != "amnezia-wireguard" && protocol != "amnezia-awg2" && !openVpn && !shadowsocks && !xray)
        || !ipv4.match(spec.value("endpoint").toString()).hasMatch()
        || !subnet.match(spec.value("network").toString()).hasMatch()
        || !spec.value("port").isDouble() || spec.value("port").toDouble() != spec.value("port").toInt()
        || spec.value("port").toInt() < 1 || spec.value("port").toInt() > 65535
        || !spec.value("mtu").isDouble() || spec.value("mtu").toDouble() != spec.value("mtu").toInt()
        || spec.value("mtu").toInt() < 576 || spec.value("mtu").toInt() > 1420
        || (!openVpn && !shadowsocks && !xray && !spec.value("awg").isObject())
        || QJsonDocument(spec).toJson(QJsonDocument::Compact).size() > 16384)
        return false;
    if (xray) {
        static const QRegularExpression label(QStringLiteral("\\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\z"));
        if (spec.keys() != QStringList({"endpoint", "mtu", "network", "port", "protocol",
                                       "realityTarget", "serverName", "transport"})
            || spec.value("transport").toString() != "tcp")
            return false;
        for (const auto &key : {"serverName", "realityTarget"}) {
            const auto name = spec.value(key).toString();
            const QHostAddress address(name);
            if (QString::fromLatin1(key) == "realityTarget" && !address.isNull()) {
                if (address.protocol() != QAbstractSocket::IPv4Protocol || address.toString() != name)
                    return false;
                for (const auto &prefix : {"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
                        "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
                        "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
                        "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"})
                    if (address.isInSubnet(QHostAddress::parseSubnet(QString::fromLatin1(prefix)))) return false;
                continue;
            }
            if (name.size() > 253 || !name.contains('.') || !address.isNull())
                return false;
            for (const auto &part : name.split('.'))
                if (!label.match(part).hasMatch()) return false;
        }
        return true;
    }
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
    QByteArray output, diagnostics;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/entry_material_job.py")
        + " --state-dir " + quote(base + "/state") + " --request-base64 " + quote(QString::fromLatin1(
            QJsonDocument(plan.request()).toJson(QJsonDocument::Compact).toBase64())), output, diagnostics);
    if (error != ErrorCode::NoError)
        return failed(error, twoHopPublicDiagnostic(diagnostics));
    const QString diagnostic = twoHopPublicDiagnostic(diagnostics);
    const auto receipt = object(output);
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    if (receipt.size() != 13 || !receipt.value("complete").isBool() || !receipt.value("complete").toBool()
        || receipt.value("requestDigest").toString() != plan.requestDigest()
        || !digest.match(receipt.value("materialDigest").toString()).hasMatch())
        return failed(ErrorCode::SshRequestDeniedError, diagnostic);
    const auto request = plan.request();
    for (auto field = request.begin(); field != request.end(); ++field) {
        if (receipt.value(field.key()) != field.value())
            return failed(ErrorCode::SshRequestDeniedError, diagnostic);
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
    QByteArray output, diagnostics;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/exit_material_job.py")
        + " --state-dir " + quote(base + "/state")
        + " --request-base64 " + quote(QString::fromLatin1(plan.m_requestBytes.toBase64())), output, diagnostics);
    if (error != ErrorCode::NoError)
        return failed(error, twoHopPublicDiagnostic(diagnostics));
    const auto receipt = materialReceipt(plan, object(output));
    if (receipt.error == ErrorCode::NoError)
        return receipt;
    auto outcome = failed(receipt.error, twoHopPublicDiagnostic(diagnostics));
    outcome.receipt = receipt.receipt;
    return outcome;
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
    QByteArray output, diagnostics;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + prepared.bundleDigest() + "/host_service.py")
        + " --entry --verify-closed --state-dir " + quote(base + "/state") + " --request-base64 "
        + quote(QString::fromLatin1(QJsonDocument(request).toJson(QJsonDocument::Compact).toBase64())),
        output, diagnostics);
    if (error != ErrorCode::NoError)
        return failed(error, twoHopPublicDiagnostic(diagnostics));
    const QString diagnostic = twoHopPublicDiagnostic(diagnostics);
    const auto receipt = object(output);
    if (receipt.size() != 7 || !receipt.value("complete").isBool()
        || receipt.value("requestDigest").toString() != hash(QJsonDocument(request).toJson(QJsonDocument::Compact)))
        return failed(ErrorCode::SshRequestDeniedError, diagnostic);
    for (const auto &field : {"version", "pairId", "operationId", "revision", "step"}) {
        if (receipt.value(field) != request.value(field))
            return failed(ErrorCode::SshRequestDeniedError, diagnostic);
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
    {
        qWarning("Two-hop removal failed at durable-request");
        return failed();
    }
    const auto request = plan.request();
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    QByteArray output;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + request.value("workerBundle").toString()
            + "/host_service.py") + (plan.isEntry() ? " --entry" : "")
        + " --stop --state-dir " + quote(base + "/state") + " --request-base64 "
        + quote(QString::fromLatin1(QJsonDocument(request).toJson(QJsonDocument::Compact).toBase64())), output);
    if (error != ErrorCode::NoError) {
        qWarning("Two-hop removal failed at reviewed-host-stop");
        const auto failure = object(output);
        static const QSet<QString> categories {
            "invalid_exit_service_removal", "exit_service_removal_revision_conflict",
            "entry_removal_public_binding_changed", "entry_removal_listener_binding_changed",
            "entry_listener_owner_changed", "entry_listener_container_changed",
            "entry_listener_security_changed", "entry_listener_namespace_changed",
            "entry_listener_mounts_changed", "private_input_cleanup_conflict",
            "private_input_cleanup_changed", "unsafe_private_input_cleanup",
            "unsafe_private_cleanup_file", "unsafe_private_cleanup_directory",
            "two_hop_systemd_command_failed", "invalid_systemd_reply",
            "foreign_or_overridden_exit_service_unit", "missing_exit_service_unit"};
        if (failure.keys() == QStringList({"category", "failed", "version"}) && versionOne(failure)
            && failure.value("failed").isBool() && failure.value("failed").toBool()
            && categories.contains(failure.value("category").toString()))
            qWarning().noquote() << "Two-hop removal public category:" << failure.value("category").toString();
        return failed(error);
    }
    const auto receipt = object(output);
    if (receipt.size() != 7 || !receipt.value("complete").isBool()
        || receipt.value("requestDigest").toString() != plan.requestDigest())
    {
        qWarning("Two-hop removal failed at stop-receipt");
        return failed();
    }
    for (const auto &field : {"version", "pairId", "operationId", "revision", "step"}) {
        if (receipt.value(field) != request.value(field))
            return failed();
    }
    return {ErrorCode::NoError, receipt.value("complete").toBool(), receipt};
}

TwoHopWorkerResult TwoHopSshWorker::rollbackPartialRolePersisted(const TwoHopOperation &operation,
    SecureQSettings &settings, TwoHopSshTransport &transport, const TwoHopProgressFn &progress)
{
    const bool entry = operation.step == TwoHopOperation::Step::RemoveEntry;
    if (!operation.isValid() || !operation.pending
        || (!entry && operation.step != TwoHopOperation::Step::RemoveExit))
        return failed();
    const auto bundle = TwoHopWorkerBundle::packaged();
    if (!bundle) return failed();
    const QString pair = operation.topology.id, role = entry ? "entry" : "exit";
    QJsonObject plans;
    // A role record that matches this removal in every field except the
    // worker-bundle digest was written by an older client build: the digest
    // can never match again. The removal must not dead-end on it (measured
    // 2026-12-14: a Dec-9 relic record refused every removal retry with a
    // bare internal error); the coordinator retires such records instead.
    bool stalePlans = false;
    const auto add = [&](const QString &kind, const QString &key, const auto &load) {
        if (!settings.value(key).isValid()) return true;
        TwoHopOperation original;
        const auto plan = load(&original);
        if (!plan || !original.pending || original.id != operation.id
            || original.topology.toJson() != operation.topology.toJson()
            || original.step != (entry ? TwoHopOperation::Step::PrepareEntry : TwoHopOperation::Step::PrepareExit)
            || original.revision >= operation.revision)
            return false;
        if (plan->bundleDigest() != bundle->digest()) {
            stalePlans = true;
            return false;
        }
        plans.insert(kind, plan->request());
        return true;
    };
    const auto addFailed = [&] {
        return stalePlans
            ? failed(ErrorCode::SshInternalError, QStringLiteral("two_hop_rollback_plans_stale"))
            : failed();
    };
    if (!add("image", "Conf/twoHopPendingImage/" + pair + "/" + role,
             [&](TwoHopOperation *op) { return pendingImage(pair, role, settings, op); }))
        return addFailed();
    if (entry) {
        // The entry material type deliberately cannot export an exit client.
        if (!add("material", "Conf/twoHopPendingEntryMaterial/" + pair,
                 [&](TwoHopOperation *op) { return pendingEntryMaterial(pair, settings, op); })
            || !add("service", "Conf/twoHopPendingEntry/" + pair,
                 [&](TwoHopOperation *op) { return pendingEntry(pair, settings, op); }))
            return addFailed();
    } else if (!add("material", "Conf/twoHopPendingExitMaterial/" + pair,
                   [&](TwoHopOperation *op) { return pendingExitMaterial(pair, settings, op); })
               || !add("identity", "Conf/twoHopPendingExitIdentity/" + pair,
                   [&](TwoHopOperation *op) { return pendingExitIdentity(pair, settings, op); })
               || !add("service", "Conf/twoHopPendingExitService/" + pair,
                   [&](TwoHopOperation *op) { return pendingExitService(pair, settings, op); })) {
        return addFailed();
    }
    const QJsonObject request {{"version", 1}, {"pairId", pair}, {"operationId", operation.id},
        {"revision", QString::number(operation.revision)}, {"step", TwoHopOperation::stepName(operation.step)},
        {"workerBundle", bundle->digest()},
        {"topologyDigest", hash(QJsonDocument(operation.topology.toJson()).toJson(QJsonDocument::Compact))},
        {"plans", plans}};
    const auto bytes = QJsonDocument(request).toJson(QJsonDocument::Compact);
    const auto digest = hash(bytes);
    if (!persistPending(settings, "Conf/twoHopPendingRemoval/" + pair + "/" + role + "-rollback",
                        operation, request))
        return failed();
    // Public-only bootstrap also covers cancellation before the first worker
    // upload. No key, profile or dummy runtime context is installed to cancel.
    const auto staged = bundle->stage(pair, digest, {}, transport, &settings, role, progress);
    if (staged.error != ErrorCode::NoError) return failed(staged.error);
    // Keep the manifest-addressed public transfer while rollback is pending.
    // Repeated polls verify/reuse its files instead of uploading the modules
    // again. The coordinator cleans all role transfers before its durable ack.
    QByteArray output, diagnostics;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(staged.workers + "/host_service.py")
        + " --rollback --state-dir " + quote(staged.state) + " --request-base64 "
        + quote(QString::fromLatin1(bytes.toBase64())), output, diagnostics);
    if (error != ErrorCode::NoError) return failed(error, twoHopPublicDiagnostic(diagnostics));
    const QString diagnostic = twoHopPublicDiagnostic(diagnostics);
    const auto receipt = object(output);
    if (receipt.size() != 7 || !receipt.value("complete").isBool()
        || receipt.value("requestDigest").toString() != digest)
        return failed(ErrorCode::SshRequestDeniedError, diagnostic);
    for (const auto &field : {"version", "pairId", "operationId", "revision", "step"})
        if (receipt.value(field) != request.value(field)) return failed(ErrorCode::SshRequestDeniedError, diagnostic);
    return {ErrorCode::NoError, receipt.value("complete").toBool(), receipt};
}

TwoHopWorkerResult TwoHopSshWorker::verifyUnpreparedRoleAbsentPersisted(const TwoHopOperation &operation,
    SecureQSettings &settings, TwoHopSshTransport &transport)
{
    const bool entry = operation.step == TwoHopOperation::Step::RemoveEntry;
    if (!operation.isValid() || !operation.pending
        || (!entry && operation.step != TwoHopOperation::Step::RemoveExit)
        || settings.value((entry ? "Conf/twoHopPendingEntry/" : "Conf/twoHopPendingExitService/")
                          + operation.topology.id).isValid())
        return failed();
    const QJsonObject request {{"version", 1}, {"pairId", operation.topology.id}, {"operationId", operation.id},
        {"revision", QString::number(operation.revision)}, {"step", TwoHopOperation::stepName(operation.step)},
        {"topologyDigest", hash(QJsonDocument(operation.topology.toJson()).toJson(QJsonDocument::Compact))},
        {"check", "unprepared-role-absent"}};
    if (!persistPending(settings, "Conf/twoHopPendingRemoval/" + operation.topology.id
                        + (entry ? "/entry-absence" : "/exit-absence"), operation, request))
        return failed();
    // Real read-only absence proof, never a synthetic successful deletion.
    const auto script = QStringLiteral(
        "# two_hop_unprepared_role_absence_v1\n"
        "import base64,hashlib,json,os,pathlib,re,stat,subprocess,sys,uuid\n"
        "assert os.geteuid()==0\n"
        "raw=base64.b64decode(sys.argv[1],validate=True);q=json.loads(raw)\n"
        "assert set(q)=={'version','pairId','operationId','revision','step','topologyDigest','check'}\n"
        "assert type(q['version']) is int and q['version']==1 and q['check']=='unprepared-role-absent'\n"
        "assert all(str(uuid.UUID(q[k]))==q[k] and uuid.UUID(q[k]).int for k in ('pairId','operationId'))\n"
        "assert re.fullmatch('[1-9][0-9]{0,19}',q['revision']) and re.fullmatch('[0-9a-f]{64}',q['topologyDigest'])\n"
        "assert q['step'] in ('remove-entry','remove-exit')\n"
        "role=q['step'][7:];base=pathlib.Path('/opt/amnezia/two-hop')/q['pairId'];state=base/'state'\n"
        "assert base.resolve()==base and state.resolve()==state\n"
        "for p in base.parents:\n"
        " if os.path.lexists(p):\n"
        "  s=p.lstat();assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_mode&0o022==0\n"
        "for p in (base,state):\n"
        " if os.path.lexists(p):\n"
        "  s=p.lstat();assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_mode&0o077==0\n"
        "leaves=([ 'gateway.json','gateway.pending','request.json','request.pending',\n"
        " 'entry-material','entry-material-job.json','entry-users','entry-listener-state','gateway-runtime-state']\n"
        " if role=='entry' else ['exit-material','exit-material-job.json','exit-identity',\n"
        " 'exit-identity-job.json','exit-runtime-state'])\n"
        "leaves += [role+'-service.json',role+'-service-job.json',role+'-service-control.json',\n"
        " 'private-export-receipts.json','private-export-removal.json','private-input-receipts.json']\n"
        "assert not any(os.path.lexists(state/p) for p in leaves)\n"
        "unit='amnezia-two-hop-'+q['pairId']+'-'+role+'.service'\n"
        "assert not any(os.path.lexists(pathlib.Path(p)/unit) for p in (\n"
        " '/etc/systemd/system','/etc/systemd/system/multi-user.target.wants'))\n"
        "s=subprocess.run(['systemctl','show',unit,'--property=LoadState','--property=ActiveState'],\n"
        " stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5)\n"
        "properties=dict(line.split('=',1) for line in s.stdout.decode().splitlines() if '=' in line)\n"
        "assert s.returncode in (0,1) and properties.get('LoadState')=='not-found' and properties.get('ActiveState')=='inactive'\n"
        "s=subprocess.run(['docker','container','ls','-aq','--filter','label=org.amnezia.two-hop.pair='+q['pairId']],\n"
        " stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5)\n"
        "assert s.returncode==0 and not s.stdout.strip()\n"
        "out={k:q[k] for k in ('version','pairId','operationId','revision','step')}\n"
        "out.update(requestDigest=hashlib.sha256(raw).hexdigest(),complete=True,absent=True)\n"
        "print(json.dumps(out,sort_keys=True,separators=(',',':')))\n");
    QByteArray output;
    const auto bytes = QJsonDocument(request).toJson(QJsonDocument::Compact);
    const auto error = transport.runPublicCommand("sudo -n " + publicPython(script) + " "
        + quote(QString::fromLatin1(bytes.toBase64())), output);
    if (error != ErrorCode::NoError) return failed(error);
    const auto receipt = object(output);
    if (receipt.size() != 8 || !receipt.value("complete").isBool() || !receipt.value("complete").toBool()
        || !receipt.value("absent").isBool() || !receipt.value("absent").toBool()
        || receipt.value("requestDigest").toString() != hash(bytes)) return failed();
    for (const auto &field : {"version", "pairId", "operationId", "revision", "step"})
        if (receipt.value(field) != request.value(field)) return failed();
    return {ErrorCode::NoError, true, receipt};
}

ErrorCode TwoHopSshWorker::purgeRemovedPairState(const QString &pairId, TwoHopSshTransport &transport)
{
    // Runs only after both roles' removal acknowledgements are collected: at
    // that point the pair directory holds staged worker files and
    // already-read receipts, and nothing references it. Left behind, a fresh
    // wizard detects a "deployed chain" that attach cannot read (measured
    // 2026-12-14: a cancelled install left rollback residue and dead-ended
    // the wizard). Idempotent: an already absent directory succeeds.
    if (QUuid::fromString(pairId).toString(QUuid::WithoutBraces) != pairId)
        return ErrorCode::SshInternalError;
    const QString script = QStringLiteral(
        "# two_hop_purge_removed_pair_v1\n"
        "import os,pathlib,shutil,stat,sys,uuid\n"
        "assert os.geteuid()==0\n"
        "pair=sys.argv[1]\n"
        "assert str(uuid.UUID(pair))==pair and uuid.UUID(pair).int\n"
        "base=pathlib.Path('/opt/amnezia/two-hop')/pair\n"
        "assert base.resolve()==base\n"
        "for p in base.parents:\n"
        " if os.path.lexists(p):\n"
        "  s=p.lstat();assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_mode&0o022==0\n"
        "if os.path.lexists(base):\n"
        " s=base.lstat();assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_mode&0o022==0\n"
        " shutil.rmtree(base)\n"
        "sys.exit(0 if not os.path.lexists(base) else 1)\n");
    QByteArray output;
    return transport.runPublicCommand("sudo -n " + publicPython(script) + " " + quote(pairId), output);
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
    QByteArray output, diagnostics;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/host_service.py")
        + " --entry --activate --state-dir " + quote(base + "/state") + " --request-base64 "
        + quote(QString::fromLatin1(QJsonDocument(plan.request()).toJson(QJsonDocument::Compact).toBase64())),
        output, diagnostics);
    if (error != ErrorCode::NoError)
        return failed(error, twoHopPublicDiagnostic(diagnostics));
    const auto receipt = activationReceipt(plan, object(output));
    if (receipt.error == ErrorCode::NoError)
        return receipt;
    auto outcome = failed(receipt.error, twoHopPublicDiagnostic(diagnostics));
    outcome.receipt = receipt.receipt;
    return outcome;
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

namespace {
bool userUuid(const QString &value)
{
    static const QRegularExpression pattern(QStringLiteral(
        "\\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\\z"));
    return pattern.match(value).hasMatch();
}

bool userRevision(const QJsonValue &value)
{
    static const QRegularExpression pattern(QStringLiteral("\\A(?:0|[1-9][0-9]{0,17})\\z"));
    return value.isString() && pattern.match(value.toString()).hasMatch();
}

bool userDigest(const QJsonValue &value)
{
    static const QRegularExpression pattern(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    return value.isString() && pattern.match(value.toString()).hasMatch();
}

QString usersCommand(const TwoHopEntryPlan &plan, const QString &mode)
{
    const auto base = "/opt/amnezia/two-hop/" + plan.pairId();
    return "sudo -n python3 -B -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/host_service.py")
        + " --entry --" + mode + " --state-dir " + quote(base + "/state");
}

bool validUsersPlan(const TwoHopEntryPlan &plan)
{
    const auto request = plan.request();
    const QUuid pair(plan.pairId());
    return !pair.isNull() && pair.toString(QUuid::WithoutBraces) == plan.pairId()
        && userDigest(plan.bundleDigest()) && request.size() == 9
        && versionOne(request) && request.value("step").toString() == "prepare-entry";
}

bool usersBusy(const TwoHopEntryPlan &plan, const QJsonObject &receipt)
{
    return receipt.keys() == QStringList({"busy", "pairId", "planDigest", "version"}) && versionOne(receipt)
        && receipt.value("pairId").toString() == plan.pairId()
        && receipt.value("planDigest").toString() == plan.requestDigest()
        && receipt.value("busy").isBool() && receipt.value("busy").toBool();
}

bool validUserName(const QJsonValue &name)
{
    if (!name.isString() || name.toString().size() > 128) return false;
    for (const auto character : name.toString())
        if (character.unicode() < 32 || character.unicode() == 127) return false;
    return true;
}

ErrorCode stageUserAction(const QByteArray &bytes, TwoHopSshTransport &transport, QString &path,
    SecureQSettings &settings, const QString &pairId, quint64 *owner = nullptr)
{
    path.clear();
    QByteArray output;
    auto error = transport.runPublicCommand("id -u", output);
    if (error != ErrorCode::NoError) return error;
    const auto uid = output.trimmed();
    bool parsed = false;
    const auto number = uid.toULongLong(&parsed);
    if (!parsed || number >= 4294967295ULL || QByteArray::number(number) != uid)
        return ErrorCode::SshInternalError;
    if (owner) *owner = number;
    const auto key = "Conf/twoHopStagedUserActions/" + pairId;
    const auto previous = settings.value(key);
    const auto document = QJsonDocument::fromJson(previous.toByteArray());
    if (previous.isValid() && !document.isObject()) return ErrorCode::SshInternalError;
    auto records = document.object();
    const QJsonObject record {{"uid", QString::fromLatin1(uid)}, {"bytes", bytes.size()}};
    const auto transferId = hash(bytes) + "-" + QString::fromLatin1(uid);
    if ((records.contains(transferId) && records.value(transferId) != record)
        || (!records.contains(transferId) && records.size() >= 1024))
        return ErrorCode::SshInternalError;
    records.insert(transferId, record);
    const auto saved = QJsonDocument(records).toJson(QJsonDocument::Compact);
    settings.setValue(key, saved);
    if (!settings.sync() || settings.value(key).toByteArray() != saved) return ErrorCode::SshInternalError;
    const auto directory = "/var/tmp/amnezia-two-hop-user-" + QString::fromLatin1(uid) + "-" + hash(bytes);
    // Only path, size and digest enter argv. The private label/action stays in SFTP.
    const auto script = QStringLiteral(
        "import hashlib,os,pathlib,stat,sys\n"
        "p=pathlib.Path(sys.argv[1]);uid=int(sys.argv[2]);assert os.geteuid()==uid\n"
        "try:p.mkdir(mode=0o700)\n"
        "except FileExistsError:pass\n"
        "s=p.lstat();assert p.resolve()==p and stat.S_ISDIR(s.st_mode) and s.st_uid==uid and s.st_mode&0o7777==0o700\n"
        "f=p/'request.json'\n"
        "try:fd=os.open(f,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)\n"
        "except FileNotFoundError:print('empty');sys.exit(0)\n"
        "with os.fdopen(fd,'rb') as source:\n"
        " a=os.fstat(source.fileno());assert stat.S_ISREG(a.st_mode) and a.st_uid==uid and a.st_nlink==1 and a.st_mode&0o7777==0o600 and a.st_size==int(sys.argv[3])\n"
        " raw=source.read(8193);b=os.fstat(source.fileno())\n"
        " assert len(raw)==a.st_size and (a.st_ino,a.st_dev,a.st_mtime_ns,a.st_ctime_ns,a.st_size)==(b.st_ino,b.st_dev,b.st_mtime_ns,b.st_ctime_ns,b.st_size)\n"
        " assert hashlib.sha256(raw).hexdigest()==sys.argv[4]\n"
        "print('present')\n");
    error = transport.runPublicCommand(publicPython(script) + " " + quote(directory)
        + " " + QString::fromLatin1(uid) + " " + QString::number(bytes.size()) + " " + hash(bytes), output);
    if (error != ErrorCode::NoError) return error;
    if (output.trimmed() != "empty" && output.trimmed() != "present") return ErrorCode::SshInternalError;
    path = directory + "/request.json";
    return output.trimmed() == "present" ? ErrorCode::NoError : transport.uploadPrivate(path, bytes);
}

ErrorCode cleanStagedUserActionMetadata(const QString &path, qint64 size, const QString &digest,
    TwoHopSshTransport &transport, const QString &owner = {})
{
    const auto script = QStringLiteral(
        "import hashlib,os,pathlib,stat,sys\n"
        "p=pathlib.Path(sys.argv[1]);d=p.parent;uid=int(sys.argv[4]) if len(sys.argv)>4 else os.geteuid()\n"
        "assert os.geteuid() in (0,uid)\n"
        "if not os.path.lexists(d):print('cleaned');sys.exit(0)\n"
        "s=d.lstat()\n"
        "assert d.resolve()==d and stat.S_ISDIR(s.st_mode) and s.st_uid==uid and s.st_mode&0o7777==0o700\n"
        "assert set(x.name for x in d.iterdir())<={'request.json'}\n"
        "if not os.path.lexists(p):d.rmdir();print('cleaned');sys.exit(0)\n"
        "fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)\n"
        "with os.fdopen(fd,'rb') as f:\n"
        " s=os.fstat(f.fileno());assert stat.S_ISREG(s.st_mode) and s.st_uid==uid and s.st_nlink==1 and s.st_mode&0o7777==0o600 and s.st_size==int(sys.argv[2])\n"
        " raw=f.read(8193);after=os.fstat(f.fileno())\n"
        " fields=('st_dev','st_ino','st_uid','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')\n"
        " assert all(getattr(s,k)==getattr(after,k) for k in fields) and hashlib.sha256(raw).hexdigest()==sys.argv[3]\n"
        "current=p.lstat();assert all(getattr(after,k)==getattr(current,k) for k in fields)\n"
        "p.unlink();d.rmdir();print('cleaned')\n");
    QByteArray output;
    const auto error = transport.runPublicCommand((owner.isEmpty() ? QString() : QString("sudo -n "))
        + publicPython(script) + " " + quote(path)
        + " " + QString::number(size) + " " + digest + (owner.isEmpty() ? QString() : " " + owner), output);
    return error != ErrorCode::NoError ? error
        : output.trimmed() == "cleaned" ? ErrorCode::NoError : ErrorCode::SshInternalError;
}

ErrorCode cleanStagedUserAction(const QString &path, const QByteArray &bytes, TwoHopSshTransport &transport,
    SecureQSettings &settings, const QString &pairId)
{
    const auto error = cleanStagedUserActionMetadata(path, bytes.size(), hash(bytes), transport);
    if (error != ErrorCode::NoError) return error;
    const auto key = "Conf/twoHopStagedUserActions/" + pairId;
    const auto document = QJsonDocument::fromJson(settings.value(key).toByteArray());
    if (!document.isObject()) return ErrorCode::SshInternalError;
    auto records = document.object();
    const auto owner = path.section("amnezia-two-hop-user-", 1).section('-', 0, 0);
    records.remove(hash(bytes) + "-" + owner);
    settings.setValue(key, QJsonDocument(records).toJson(QJsonDocument::Compact));
    return settings.sync() ? ErrorCode::NoError : ErrorCode::SshInternalError;
}

bool validUserExportAction(const TwoHopEntryPlan &plan, const QJsonObject &action)
{
    return validUsersPlan(plan) && action.keys() == QStringList({
        "pairId", "planDigest", "userId", "usersConfigDigest", "usersRevision", "version"})
        && versionOne(action) && action.value("pairId").toString() == plan.pairId()
        && action.value("planDigest").toString() == plan.requestDigest()
        && userUuid(action.value("userId").toString()) && userRevision(action.value("usersRevision"))
        && userDigest(action.value("usersConfigDigest"));
}

bool validUserSnapshot(const TwoHopEntryPlan &plan, const QJsonObject &action,
                       const QString &materialDigest, const QByteArray &bytes)
{
    const auto snapshot = object(bytes);
    return !bytes.isEmpty() && bytes.size() <= 131072 && snapshot.size() == 7 && versionOne(snapshot)
        && snapshot.value("pairId").toString() == plan.pairId()
        && snapshot.value("requestDigest").toString() == hash(QJsonDocument(action).toJson(QJsonDocument::Compact))
        && snapshot.value("planDigest").toString() == plan.requestDigest()
        && snapshot.value("materialDigest").toString() == materialDigest
        && snapshot.value("protocol") == plan.request().value("runtime").toObject().value("entryProtocol")
        && snapshot.value("nativeProfile").isString() && !snapshot.value("nativeProfile").toString().isEmpty();
}
}

TwoHopWorkerResult TwoHopSshWorker::diagnoseEntry(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport)
{
    if (!validUsersPlan(plan)) return {ErrorCode::SshInternalError, false, {}};
    const auto nonce = QUuid::createUuid().toString(QUuid::WithoutBraces).remove('-');
    QElapsedTimer elapsed;
    elapsed.start();
    QByteArray output;
    const auto error = transport.runPublicCommand(usersCommand(plan, "diagnose")
        + " --diagnostic-nonce " + quote(nonce), output);
    if (error != ErrorCode::NoError || output.size() > 2048)
        return {error == ErrorCode::NoError ? ErrorCode::SshInternalError : error, false, {}};
    const auto receipt = object(output);
    const QStringList codes {"ready", "exit-readiness-failed", "transit-unconfirmed",
                             "adapter-unavailable", "unknown", "stale"};
    const auto instance = receipt.value("instanceId");
    const QUuid instanceId(instance.toString());
    if (receipt.keys() != QStringList({"code", "instanceId", "nonce", "pairId", "planDigest", "version"})
        || !versionOne(receipt) || receipt.value("pairId").toString() != plan.pairId()
        || receipt.value("planDigest").toString() != plan.requestDigest()
        || receipt.value("nonce").toString() != nonce || !codes.contains(receipt.value("code").toString())
        || (!instance.isNull() && (instanceId.isNull()
            || instanceId.toString(QUuid::WithoutBraces) != instance.toString()))
        || (instance.isNull() && receipt.value("code").toString() != "unknown"))
        return {ErrorCode::SshInternalError, false, {}};
    return {ErrorCode::NoError, true, {{"code", elapsed.elapsed() < 5000
        ? receipt.value("code").toString() : QStringLiteral("stale")}}};
}

TwoHopWorkerResult TwoHopSshWorker::listEntryUsers(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport)
{
    if (!validUsersPlan(plan)) return failed();
    QByteArray output;
    const auto error = transport.runPublicCommand(usersCommand(plan, "list-users"), output);
    if (error != ErrorCode::NoError) return failed(error);
    if (output.size() > 262144) return failed();
    const auto receipt = object(output);
    if (usersBusy(plan, receipt)) return {ErrorCode::NoError, false, receipt};
    if (receipt.keys() != QStringList({"baseDigest", "pairId", "planDigest", "revision", "users",
                                      "usersConfigDigest", "version"})
        || !versionOne(receipt) || receipt.value("pairId").toString() != plan.pairId()
        || receipt.value("planDigest").toString() != plan.requestDigest()
        || !userDigest(receipt.value("baseDigest")) || !userDigest(receipt.value("usersConfigDigest"))
        || !userRevision(receipt.value("revision")) || !receipt.value("users").isArray())
        return failed();
    const auto users = receipt.value("users").toArray();
    if (users.size() > 1024) return failed();
    QSet<QString> identifiers;
    for (const auto &value : users) {
        const auto user = value.toObject();
        const auto id = user.value("id").toString();
        if (!value.isObject() || user.keys() != QStringList({"id", "name", "revoked"})
            || !userUuid(id) || identifiers.contains(id) || !validUserName(user.value("name"))
            || !user.value("revoked").isBool()) return failed();
        identifiers.insert(id);
    }
    return {ErrorCode::NoError, true, receipt};
}

ErrorCode TwoHopSshWorker::cleanEntryUserTransfersPersisted(const QString &pairId,
    SecureQSettings &settings, TwoHopSshTransport &transport)
{
    const QUuid pair(pairId);
    if (pair.isNull() || pair.toString(QUuid::WithoutBraces) != pairId) return ErrorCode::SshInternalError;
    const auto key = "Conf/twoHopStagedUserActions/" + pairId;
    const auto saved = settings.value(key);
    if (!saved.isValid()) return ErrorCode::NoError;
    const auto document = QJsonDocument::fromJson(saved.toByteArray());
    if (!document.isObject() || document.object().size() > 1024) return ErrorCode::SshInternalError;
    const auto records = document.object();
    static const QRegularExpression uid(QStringLiteral("\\A(?:0|[1-9][0-9]{0,9})\\z"));
    for (auto it = records.begin(); it != records.end(); ++it) {
        const auto record = it.value().toObject();
        const auto owner = record.value("uid").toString();
        const auto size = record.value("bytes");
        if (it.key() != it.key().left(64) + "-" + owner || !userDigest(it.key().left(64)) || !it.value().isObject()
            || record.keys() != QStringList({"bytes", "uid"}) || !uid.match(owner).hasMatch()
            || owner.toULongLong() >= 4294967295ULL || !size.isDouble()
            || size.toDouble() != size.toInt() || size.toInt() < 1 || size.toInt() > 8192)
            return ErrorCode::SshInternalError;
    }
    auto remaining = records;
    for (auto it = records.begin(); it != records.end(); ++it) {
        const auto record = it.value().toObject();
        const auto path = "/var/tmp/amnezia-two-hop-user-" + record.value("uid").toString()
            + "-" + it.key().left(64) + "/request.json";
        const auto error = cleanStagedUserActionMetadata(path, record.value("bytes").toInt(),
            it.key().left(64), transport, record.value("uid").toString());
        if (error != ErrorCode::NoError) return error;
        remaining.remove(it.key());
        settings.setValue(key, QJsonDocument(remaining).toJson(QJsonDocument::Compact));
        if (!settings.sync()) return ErrorCode::SshInternalError;
    }
    return ErrorCode::NoError;
}

bool TwoHopSshWorker::entryUserExportMatchesCurrentState(const TwoHopEntryPlan &plan,
    const QJsonObject &action, const QJsonObject &users)
{
    if (!validUserExportAction(plan, action) || !versionOne(users)
        || users.keys() != QStringList({"baseDigest", "pairId", "planDigest", "revision", "users",
                                       "usersConfigDigest", "version"})
        || users.value("pairId") != action.value("pairId") || users.value("planDigest") != action.value("planDigest")
        || !userDigest(users.value("baseDigest")) || !users.value("users").isArray()
        || users.value("revision") != action.value("usersRevision")
        || users.value("usersConfigDigest") != action.value("usersConfigDigest")) return false;
    int matches = 0;
    for (const auto &value : users.value("users").toArray()) {
        const auto user = value.toObject();
        if (user.value("id") == action.value("userId")) {
            if (!user.value("revoked").isBool() || user.value("revoked").toBool()) return false;
            ++matches;
        }
    }
    return matches == 1;
}

TwoHopWorkerResult TwoHopSshWorker::manageEntryUserPersisted(const TwoHopEntryPlan &plan,
    const QJsonObject &action, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    const auto failure = [](const char *stage, ErrorCode error = ErrorCode::SshInternalError) {
        qWarning("Two-hop user mutation failed at %s (code %d)", stage, static_cast<int>(error));
        return failed(error);
    };
    if (!validUsersPlan(plan) || action.keys() != QStringList({"action", "expectedRevision", "name", "operationId", "pairId",
                                     "planDigest", "userId", "version"})
        || !versionOne(action) || action.value("pairId").toString() != plan.pairId()
        || action.value("planDigest").toString() != plan.requestDigest()
        || !userUuid(action.value("operationId").toString()) || !userUuid(action.value("userId").toString())
        || !userRevision(action.value("expectedRevision")) || !validUserName(action.value("name"))
        || (action.value("action").toString() != "issue" && action.value("action").toString() != "revoke"
            && action.value("action").toString() != "rotate-shared"))
        return failure("validation");
    const auto bytes = QJsonDocument(action).toJson(QJsonDocument::Compact);
    if (bytes.size() > 8192) return failure("request-size");
    const auto key = "Conf/twoHopUserActions/" + plan.pairId() + "/" + action.value("operationId").toString();
    const auto old = settings.value(key + "/request");
    if (old.isValid() && old.toByteArray() != bytes) return failure("request-conflict");
    settings.setValue(key + "/request", bytes);
    if (!settings.sync() || settings.value(key + "/request").toByteArray() != bytes) return failure("durable-request");
    QString path;
    auto error = stageUserAction(bytes, transport, path, settings, plan.pairId());
    if (error != ErrorCode::NoError) return failure("private-staging", error);
    QByteArray output;
    error = transport.runPublicCommand(usersCommand(plan, "manage-user") + " --user-request " + quote(path)
        + " --user-request-sha256 " + hash(bytes), output);
    if (error != ErrorCode::NoError) return failure("remote-mutation", error);
    const auto receipt = object(output);
    if (usersBusy(plan, receipt)) return {ErrorCode::NoError, false, receipt};
    const auto committed = receipt.value("receipt").toObject();
    if (receipt.size() != 8 || !versionOne(receipt) || receipt.value("pairId").toString() != plan.pairId()
        || receipt.value("planDigest").toString() != plan.requestDigest()
        || receipt.value("actionDigest").toString() != hash(bytes)
        || !receipt.value("committed").isBool() || !receipt.value("committed").toBool()
        || !receipt.value("applied").isBool() || !userRevision(receipt.value("currentRevision"))
        || committed.keys() != QStringList({"action", "baseDigest", "operationId", "requestDigest",
                                           "revision", "userId", "version"})
        || !versionOne(committed) || !userDigest(committed.value("baseDigest"))
        || !userDigest(committed.value("requestDigest")) || !userRevision(committed.value("revision"))
        || committed.value("operationId") != action.value("operationId")
        || committed.value("userId") != action.value("userId") || committed.value("action") != action.value("action")
        || receipt.value("currentRevision").toString().toULongLong() < committed.value("revision").toString().toULongLong())
        return failure("receipt");
    settings.setValue(key + "/receipt", QJsonDocument(receipt).toJson(QJsonDocument::Compact));
    if (!settings.sync()) return failure("durable-receipt");
    error = cleanStagedUserAction(path, bytes, transport, settings, plan.pairId());
    if (error != ErrorCode::NoError) return failure("private-staging-cleanup", error);
    return {ErrorCode::NoError, receipt.value("applied").toBool(), receipt};
}

TwoHopWorkerResult TwoHopSshWorker::setPairDnsPersisted(bool enable, const QString &pairId,
    const TwoHopEntryPlan &entry, const TwoHopExitServicePlan &exitService,
    SecureQSettings &settings, TwoHopSshTransport &entryTransport, TwoHopSshTransport &exitTransport)
{
    const auto failure = [](const char *stage, ErrorCode error = ErrorCode::SshInternalError) {
        qWarning("Two-hop DNS toggle failed at %s (code %d)", stage, static_cast<int>(error));
        return failed(error);
    };
    if (pairId.isEmpty() || entry.pairId() != pairId || exitService.pairId() != pairId)
        return failure("validation");
    // Reuse a durable pending request so a retried toggle keeps one identity.
    // An opposite intent replaces the pending record with a fresh operation.
    const auto key = "Conf/twoHopPendingDns/" + pairId;
    QJsonObject request;
    const auto old = settings.value(key);
    if (old.isValid())
        request = QJsonDocument::fromJson(old.toByteArray()).object();
    if (request.isEmpty() || request.value("pairId").toString() != pairId
        || request.value("action").toString() != (enable ? QStringLiteral("dns-enable") : QStringLiteral("dns-disable"))) {
        request = {{"version", 1}, {"pairId", pairId},
                   {"operationId", QUuid::createUuid().toString(QUuid::WithoutBraces)},
                   {"revision", "1"}, {"action", enable ? "dns-enable" : "dns-disable"}};
    }
    const auto bytes = QJsonDocument(request).toJson(QJsonDocument::Compact);
    if (bytes.size() > 8192) return failure("request-size");
    settings.setValue(key, bytes);
    if (!settings.sync() || settings.value(key).toByteArray() != bytes) return failure("durable-request");
    const auto digest = hash(bytes);
    const auto base = "/opt/amnezia/two-hop/" + pairId;
    const auto encoded = QString::fromLatin1(bytes.toBase64());
    const QStringList commands {
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + exitService.bundleDigest() + "/host_service.py")
            + " --set-dns --state-dir " + quote(base + "/state") + " --request-base64 " + quote(encoded),
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + entry.bundleDigest() + "/host_service.py")
            + " --entry --set-dns --state-dir " + quote(base + "/state") + " --request-base64 " + quote(encoded),
    };
    for (int i = 0; i < commands.size(); ++i) {
        QByteArray output;
        const auto error = (i == 0 ? exitTransport : entryTransport).runPublicCommand(commands[i], output);
        if (error != ErrorCode::NoError)
            return failure(i == 0 ? "exit-host" : "entry-host", error);
        const auto receipt = object(output);
        if (receipt.size() != 5 || !versionOne(receipt) || receipt.value("pairId").toString() != pairId
            || receipt.value("action").toString() != request.value("action").toString()
            || receipt.value("enabled").toBool() != enable
            || receipt.value("requestDigest").toString() != digest)
            return failure("receipt");
    }
    settings.remove(key);
    const auto state = QJsonObject {{"version", 1}, {"enabled", enable},
                                    {"operationId", request.value("operationId")}};
    settings.setValue("Conf/twoHopDns/" + pairId, QJsonDocument(state).toJson(QJsonDocument::Compact));
    if (!settings.sync()) return failure("durable-state");
    return {ErrorCode::NoError, true, state};
}

bool TwoHopSshWorker::pairDnsEnabled(const QString &pairId, const SecureQSettings &settings)
{
    const auto record = QJsonDocument::fromJson(
        settings.value("Conf/twoHopDns/" + pairId).toByteArray()).object();
    return record.value("version").toInt() == 1 && record.value("enabled").toBool();
}

ErrorCode TwoHopSshWorker::fetchEntryUserProfilePersisted(const TwoHopEntryPlan &plan, const QJsonObject &action,
    const QString &materialDigest, SecureQSettings &settings, TwoHopSshTransport &transport, QByteArray &payload,
    bool *pending)
{
    const auto failure = [](const char *stage, ErrorCode error = ErrorCode::SshInternalError) {
        qWarning("Two-hop user export failed at %s (code %d)", stage, static_cast<int>(error));
        return error;
    };
    payload.clear();
    if (pending) *pending = false;
    if (!validUserExportAction(plan, action) || !userDigest(materialDigest)) return failure("validation");
    const auto bytes = QJsonDocument(action).toJson(QJsonDocument::Compact);
    const auto digest = hash(bytes);
    const auto key = "Conf/twoHopUserProfiles/" + plan.pairId() + "/" + digest;
    const auto intent = QJsonDocument(QJsonObject{{"version", 1}, {"plan", plan.request()},
        {"action", action}, {"materialDigest", materialDigest}}).toJson(QJsonDocument::Compact);
    const auto previous = settings.value(key + "/request");
    if (previous.isValid() && previous.toByteArray() != intent) return failure("request-conflict");
    settings.setValue(key + "/request", intent);
    if (!settings.sync()) return failure("durable-request");
    QString staging;
    quint64 uid = 0;
    auto error = stageUserAction(bytes, transport, staging, settings, plan.pairId(), &uid);
    if (error != ErrorCode::NoError) return failure("private-staging", error);
    const auto old = object(settings.value(key + "/export").toByteArray());
    if (!old.isEmpty() && old.value("uid").toDouble(-1) != static_cast<double>(uid)
        && !settings.value(key + "/cleaned").toBool()) return failure("export-owner");
    QByteArray output;
    error = transport.runPublicCommand(usersCommand(plan, "export-user") + " --uid " + QString::number(uid)
        + " --user-request " + quote(staging) + " --user-request-sha256 " + digest, output);
    if (error != ErrorCode::NoError) return failure("remote-export", error);
    const auto receipt = object(output);
    if (usersBusy(plan, receipt)) {
        if (!pending) return failure("pending-without-retry");
        *pending = true;
        return ErrorCode::NoError;
    }
    const auto path = "/var/lib/amnezia-two-hop-user-exports/" + QString::number(uid) + "-" + digest + "/device-profile.json";
    const double size = receipt.value("bytes").toDouble(-1);
    if (receipt.size() != 8 || !versionOne(receipt) || receipt.value("pairId").toString() != plan.pairId()
        || receipt.value("requestDigest").toString() != digest
        || receipt.value("materialDigest").toString() != materialDigest
        || !receipt.value("uid").isDouble() || receipt.value("uid").toDouble() != static_cast<double>(uid)
        || receipt.value("path").toString() != path || size < 1 || size > 131072
        || size != static_cast<qint64>(size) || !userDigest(receipt.value("sha256")))
        return failure("receipt");
    if (!old.isEmpty() && old != receipt && !settings.value(key + "/cleaned").toBool())
        return failure("export-conflict");
    settings.setValue(key + "/export", QJsonDocument(receipt).toJson(QJsonDocument::Compact));
    settings.setValue(key + "/cleaned", false);
    if (!settings.sync()) return failure("durable-export");
    QByteArray candidate;
    error = transport.downloadPrivate(path, static_cast<qint64>(size),
                                      receipt.value("sha256").toString().toLatin1(), candidate);
    if (error != ErrorCode::NoError) return failure("private-download", error);
    if (candidate.size() != static_cast<qint64>(size) || hash(candidate) != receipt.value("sha256").toString()
        || !validUserSnapshot(plan, action, materialDigest, candidate)) return failure("private-snapshot");
    settings.setValue(key + "/private", candidate);
    if (!settings.sync() || settings.value(key + "/private").toByteArray() != candidate)
        return failure("durable-private-snapshot");
    error = cleanStagedUserAction(staging, bytes, transport, settings, plan.pairId());
    if (error != ErrorCode::NoError) return failure("private-staging-cleanup", error);
    payload = candidate;
    return ErrorCode::NoError;
}

ErrorCode TwoHopSshWorker::cleanEntryUserProfilePersisted(const TwoHopEntryPlan &plan, const QJsonObject &action,
    const QString &materialDigest, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    if (!validUserExportAction(plan, action) || !userDigest(materialDigest)) return ErrorCode::SshInternalError;
    const auto bytes = QJsonDocument(action).toJson(QJsonDocument::Compact);
    const auto digest = hash(bytes);
    const auto key = "Conf/twoHopUserProfiles/" + plan.pairId() + "/" + digest;
    const auto payload = settings.value(key + "/private").toByteArray();
    const auto receipt = object(settings.value(key + "/export").toByteArray());
    if (!validUserSnapshot(plan, action, materialDigest, payload)
        || receipt.value("sha256").toString() != hash(payload)) return ErrorCode::SshInternalError;
    QString staging;
    quint64 uid = 0;
    auto error = stageUserAction(bytes, transport, staging, settings, plan.pairId(), &uid);
    if (error != ErrorCode::NoError) return error;
    if (receipt.value("uid").toDouble(-1) != static_cast<double>(uid)) return ErrorCode::SshInternalError;
    QByteArray output;
    error = transport.runPublicCommand(usersCommand(plan, "clean-user-export") + " --uid " + QString::number(uid)
        + " --sha256 " + hash(payload) + " --user-request " + quote(staging)
        + " --user-request-sha256 " + digest, output);
    if (error != ErrorCode::NoError) return error;
    const auto cleaned = object(output);
    if (cleaned.size() != 5 || !versionOne(cleaned) || cleaned.value("pairId").toString() != plan.pairId()
        || cleaned.value("requestDigest").toString() != digest || !cleaned.value("uid").isDouble()
        || cleaned.value("uid").toDouble() != static_cast<double>(uid)
        || !cleaned.value("cleaned").isBool() || !cleaned.value("cleaned").toBool()) return ErrorCode::SshInternalError;
    settings.setValue(key + "/cleaned", true);
    if (!settings.sync()) return ErrorCode::SshInternalError;
    return cleanStagedUserAction(staging, bytes, transport, settings, plan.pairId());
}

ErrorCode TwoHopSshWorker::discardEntryUserProfilePersisted(const TwoHopEntryPlan &plan, const QJsonObject &action,
    const QString &materialDigest, SecureQSettings &settings, TwoHopSshTransport &transport)
{
    const auto failure = [](const char *stage) {
        qWarning("Two-hop private export cancellation failed at %s", stage);
        return ErrorCode::SshInternalError;
    };
    if (!validUserExportAction(plan, action) || !userDigest(materialDigest)) return failure("validation");
    const auto bytes = QJsonDocument(action).toJson(QJsonDocument::Compact);
    const auto digest = hash(bytes);
    const auto key = "Conf/twoHopUserProfiles/" + plan.pairId() + "/" + digest;
    const auto intent = QJsonDocument(QJsonObject{{"version", 1}, {"plan", plan.request()},
        {"action", action}, {"materialDigest", materialDigest}}).toJson(QJsonDocument::Compact);
    const auto previous = settings.value(key + "/request");
    if (previous.isValid() && previous.toByteArray() != intent) return ErrorCode::SshInternalError;
    settings.setValue(key + "/request", intent);
    if (!settings.sync()) return ErrorCode::SshInternalError;
    QString staging;
    quint64 uid = 0;
    auto error = stageUserAction(bytes, transport, staging, settings, plan.pairId(), &uid);
    if (error != ErrorCode::NoError) return failure("private-action-stage");
    QByteArray output;
    const auto arguments = " --uid " + QString::number(uid) + " --user-request " + quote(staging)
        + " --user-request-sha256 " + digest;
    const auto old = object(settings.value(key + "/export").toByteArray());
    if (!old.isEmpty() && old.value("uid").toDouble(-1) != static_cast<double>(uid))
        return ErrorCode::SshInternalError;
    error = transport.runPublicCommand(usersCommand(plan, "inspect-user-export") + arguments, output);
    if (error != ErrorCode::NoError) {
        // Only accept a fixed category, never arbitrary stderr/profile bytes.
        const auto category = QString::fromUtf8(output.trimmed());
        static const QRegularExpression safe(QStringLiteral("\\Atwo_hop_exit_service_failed(?::[a-z_]+)?\\z"));
        if (safe.match(category).hasMatch()) qWarning().noquote() << category;
        return failure("inspect-command");
    }
    const auto receipt = object(output);
    if (!versionOne(receipt) || receipt.value("pairId").toString() != plan.pairId()
        || receipt.value("requestDigest").toString() != digest || !receipt.value("uid").isDouble()
        || receipt.value("uid").toDouble(-1) != static_cast<double>(uid)) return failure("inspect-receipt");
    const bool missing = receipt.size() == 5 && receipt.value("missing").isBool()
        && receipt.value("missing").toBool();
    if (!missing) {
        const auto path = "/var/lib/amnezia-two-hop-user-exports/" + QString::number(uid) + "-" + digest + "/device-profile.json";
        const auto size = receipt.value("bytes").toDouble(-1);
        if (receipt.size() != 8 || receipt.value("materialDigest").toString() != materialDigest
            || receipt.value("path").toString() != path || size < 1 || size > 131072
            || size != static_cast<qint64>(size) || !userDigest(receipt.value("sha256"))
            || (!old.isEmpty() && old != receipt)) return ErrorCode::SshInternalError;
        // Persist the recovered public hash before deleting anything remotely.
        settings.setValue(key + "/export", QJsonDocument(receipt).toJson(QJsonDocument::Compact));
        if (!settings.sync()) return ErrorCode::SshInternalError;
        error = transport.runPublicCommand(usersCommand(plan, "clean-user-export") + arguments
            + " --sha256 " + receipt.value("sha256").toString(), output);
        if (error != ErrorCode::NoError) return error;
        const auto cleaned = object(output);
        if (cleaned.size() != 5 || !versionOne(cleaned) || cleaned.value("pairId").toString() != plan.pairId()
            || cleaned.value("requestDigest").toString() != digest || !cleaned.value("uid").isDouble()
            || cleaned.value("uid").toDouble(-1) != static_cast<double>(uid)
            || !cleaned.value("cleaned").isBool() || !cleaned.value("cleaned").toBool())
            return ErrorCode::SshInternalError;
    }
    error = cleanStagedUserAction(staging, bytes, transport, settings, plan.pairId());
    if (error != ErrorCode::NoError) return failure("private-action-cleanup");
    settings.remove(key + "/private");
    settings.remove(key + "/converted");
    settings.setValue(key + "/cleaned", true);
    return settings.sync() ? ErrorCode::NoError : ErrorCode::SshInternalError;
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
    QByteArray output, diagnostics;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -B -E -s " + quote(base + "/workers/" + plan.bundleDigest() + "/host_service.py")
        + (entry ? " --entry" : "")
        + " --state-dir " + quote(base + "/state")
        + " --request-base64 " + quote(QString::fromLatin1(
            QJsonDocument(plan.request()).toJson(QJsonDocument::Compact).toBase64()))
        + (install ? " --install" : " --poll"), output, diagnostics);
    if (error != ErrorCode::NoError)
        return failed(error, twoHopPublicDiagnostic(diagnostics));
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
    const TwoHopEntryPlan &plan, SecureQSettings &settings, TwoHopSshTransport &transport,
    const TwoHopProgressFn &progress)
{
    // Reuse reviewed private staging; pending operation/request is durable
    // before either staging or unit installation. Preparation need not yet be
    // complete: the installed supervisor owns ongoing closed reconciliation.
    if (!TwoHopEntryPlan::resume(operation, plan.request())
        || !persistPending(settings, "Conf/twoHopPendingEntry/" + plan.pairId(), operation, plan.request()))
        return failed();
    // Only the installed supervisor reconciles runtime state. The legacy
    // prepareEntry path also runs host_job.py and would race that supervisor.
    const auto staged = stageEntry(plan, transport, &settings, progress);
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
    const QByteArray &privateSnapshot, const QJsonObject &network, const QJsonObject &runtime,
    const QJsonObject &proxyTargets)
{
    if (!TwoHopExitMaterialPlan::resume(exitOperation, materialPlan.request())
        || materialReceipt(materialPlan, completedMaterialReceipt).error != ErrorCode::NoError
        || !entryOperation.isValid() || entryOperation.step != TwoHopOperation::Step::PrepareEntry
        || !entryOperation.pending || entryOperation.id != exitOperation.id
        || entryOperation.topology.toJson() != exitOperation.topology.toJson()
        || entryOperation.revision != exitOperation.revision + 1)
        return std::nullopt;
    const auto snapshot = serviceClientSnapshot(materialPlan, completedMaterialReceipt, privateSnapshot);
    static const QRegularExpression interfaceName(QStringLiteral("\\A[a-zA-Z][a-zA-Z0-9_-]{0,14}\\z"));
    static const QRegularExpression address(QStringLiteral("\\A(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\z"));
    static const QRegularExpression bridge(QStringLiteral("\\A(?:[0-9]{1,3}\\.){3}[0-9]{1,3}/(?:2[4-9]|30)\\z"));
    if (snapshot.isEmpty() || network.size() != 4
        || !interfaceName.match(network.value("wan").toString()).hasMatch()
        || !address.match(network.value("healthAddress").toString()).hasMatch()
        || !bridge.match(network.value("bridgeAddress").toString()).hasMatch()
        || !network.value("healthPort").isDouble()
        || network.value("healthPort").toDouble() != network.value("healthPort").toInt()
        || network.value("healthPort").toInt() < 1 || network.value("healthPort").toInt() > 65535)
        return std::nullopt;
    const auto spec = materialPlan.request().value("protocolSpec").toObject();
    const auto topology = entryOperation.topology.toJson();
    QJsonObject gateway {
        {"version", 1}, {"pairId", entryOperation.topology.id},
        {"entryProtocol", topology.value("entryProtocol")}, {"exitProtocol", topology.value("exitProtocol")},
        {"wan", network.value("wan")}, {"nativeProfile", snapshot.value("nativeProfile")},
        {"endpoint", spec.value("endpoint")}, {"mtu", spec.value("mtu")},
        {"bridgeAddress", network.value("bridgeAddress")},
        {"health", QJsonObject {{"address", network.value("healthAddress")},
                                {"port", network.value("healthPort")}, {"key", snapshot.value("adminKey")}}}
    };
    if (!proxyTargets.isEmpty()) {
        if ((entryOperation.topology.entryProtocol != DockerContainer::SSXray
             && entryOperation.topology.entryProtocol != DockerContainer::Xray)
            || proxyTargets.value("address") != network.value("healthAddress")
            || proxyTargets.value("adminPort") != network.value("healthPort"))
            return std::nullopt;
        gateway.insert("proxyTargets", proxyTargets);
    }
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

TwoHopWorkerResult TwoHopSshWorker::prepareEntry(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport,
    SecureQSettings *settings)
{
    const auto staged = stageEntry(plan, transport, settings);
    if (staged.error != ErrorCode::NoError)
        return staged;
    return pollEntry(plan, transport);
}

TwoHopWorkerResult TwoHopSshWorker::stageEntry(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport,
    SecureQSettings *settings, const TwoHopProgressFn &progress)
{
    if (plan.m_requestBytes.isEmpty())
        return failed();
    const auto staging = plan.m_bundle.stage(plan.pairId(), plan.requestDigest(),
        {{"gateway.pending", plan.m_gateway}, {"request.pending", plan.m_requestBytes}}, transport, settings, "entry", progress);
    if (staging.error != ErrorCode::NoError)
        return failed(staging.error, staging.diagnostic);
    QByteArray output, diagnostics;
    auto error = ErrorCode::NoError;
    for (const auto &kind : {QStringLiteral("gateway"), QStringLiteral("request")}) {
        const auto &payload = kind == "gateway" ? plan.m_gateway : plan.m_requestBytes;
        const auto source = staging.directory + "/" + kind + ".pending";
        error = transport.runPublicCommand(
            "sudo -n python3 -E -s " + quote(staging.workers + "/import_staged.py")
            + " --directory " + quote(staging.state) + " --source " + quote(source) + " --source-uid " + staging.uid
            + " --pair-id " + quote(plan.pairId()) + " --kind " + kind + " --sha256 " + hash(payload),
            output, diagnostics);
        if (error != ErrorCode::NoError)
            return failed(error, twoHopPublicDiagnostic(diagnostics));
        const auto receipt = object(output);
        if (receipt.size() != 5 || !versionOne(receipt) || receipt.value("pairId").toString() != plan.pairId()
            || receipt.value("kind").toString() != kind || receipt.value("sha256").toString() != hash(payload)
            || !receipt.value("bytes").isDouble() || receipt.value("bytes").toDouble() != payload.size())
            return failed();
    }
    QString cleanupDiagnostic;
    error = staging.cleanup(transport, &cleanupDiagnostic);
    if (error != ErrorCode::NoError)
        return failed(error, cleanupDiagnostic);
    return {ErrorCode::NoError, false, {}};
}

TwoHopWorkerResult TwoHopSshWorker::pollEntry(const TwoHopEntryPlan &plan, TwoHopSshTransport &transport)
{
    if (plan.m_requestBytes.isEmpty())
        return failed();
    const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
    const QString workers = base + "/workers/" + plan.bundleDigest();
    const QString state = base + "/state";
    QByteArray output, diagnostics;
    const auto error = transport.runPublicCommand(
        "sudo -n python3 -E -s " + quote(workers + "/host_job.py") + " --state-dir " + quote(state)
        + " --request " + quote(state + "/request.json"), output, diagnostics);
    if (error != ErrorCode::NoError)
        return failed(error, twoHopPublicDiagnostic(diagnostics));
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
