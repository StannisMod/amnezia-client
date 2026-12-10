#include "twoHopWorkerBundle.h"
#include "twoHopSshWorker.h"
#include "secureQSettings.h"

#include <QCryptographicHash>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <limits>

namespace amnezia {
namespace {
QString hash(const QByteArray &bytes)
{
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}
QString quote(QString text)
{
    return "'" + text.replace('\'', QStringLiteral("'\\''")) + "'";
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
}

std::optional<TwoHopWorkerBundle> TwoHopWorkerBundle::packaged()
{
    // The worker roster lives once in the embedded modules.json; the client
    // never duplicates it and the server-side scripts enforce only its shape.
    QFile rosterResource(":/server_scripts/two_hop/modules.json");
    if (!rosterResource.open(QIODevice::ReadOnly) || rosterResource.size() > 65536)
        return std::nullopt;
    const auto roster = QJsonDocument::fromJson(rosterResource.readAll()).object();
    static const QRegularExpression module(QStringLiteral("\\A[a-z0-9_]+\\.py\\z"));
    const auto names = [&roster](const char *field) -> std::optional<QStringList> {
        QStringList result;
        const auto array = roster.value(QLatin1String(field)).toArray();
        if (array.isEmpty())
            return std::nullopt;
        for (const auto &entry : array) {
            const auto name = entry.toString();
            if (!module.match(name).hasMatch() || result.contains(name))
                return std::nullopt;
            result.append(name);
        }
        return result;
    };
    const auto modules = names("bundle");
    const auto delivery = names("delivery");
    if (!modules || !delivery || modules->isEmpty() || delivery->isEmpty()
        || roster.value(QStringLiteral("version")).toDouble() != 1)
        return std::nullopt;
    for (const auto &name : *delivery)
        if (modules->contains(name))
            return std::nullopt;
    TwoHopWorkerBundle bundle;
    QJsonObject manifest;
    for (const auto &name : *modules) {
        QFile resource(":/server_scripts/two_hop/" + name);
        if (!resource.open(QIODevice::ReadOnly))
            return std::nullopt;
        const auto bytes = resource.readAll();
        if (bytes.isEmpty() || bytes.size() > 2 * 1024 * 1024)
            return std::nullopt;
        bundle.m_modules.insert(name, bytes);
        manifest.insert(name, hash(bytes));
    }
    for (const auto &name : *delivery) {
        QFile resource(":/server_scripts/two_hop/" + name);
        if (!resource.open(QIODevice::ReadOnly))
            return std::nullopt;
        const auto bytes = resource.readAll();
        if (bytes.isEmpty() || bytes.size() > 65536)
            return std::nullopt;
        if (name == QStringLiteral("bootstrap_workers.py"))
            bundle.m_bootstrap = bytes;
        else if (name == QStringLiteral("stage_transfer.py"))
            bundle.m_transfer = bytes;
        else
            return std::nullopt;
    }
    if (bundle.m_bootstrap.isEmpty() || bundle.m_transfer.isEmpty())
        return std::nullopt;
    bundle.m_manifest = QJsonDocument(manifest).toJson(QJsonDocument::Compact);
    bundle.m_digest = hash(bundle.m_manifest);
    return bundle;
}

TwoHopStagedTransfer TwoHopWorkerBundle::stage(const QString &pairId, const QString &requestDigest,
    const QMap<QString, QByteArray> &payloads, TwoHopSshTransport &transport,
    SecureQSettings *settings, const QString &role, const TwoHopProgressFn &progress) const
{
    TwoHopStagedTransfer result;
    result.error = ErrorCode::SshRequestDeniedError;
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    static const QRegularExpression pair(QStringLiteral(
        "\\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\z"));
    if (m_modules.isEmpty() || m_digest.isEmpty() || !digest.match(requestDigest).hasMatch() || !pair.match(pairId).hasMatch()
        || pairId == "00000000-0000-0000-0000-000000000000"
        || (settings && role != "entry" && role != "exit"))
        return result;
    const QStringList payloadNames = payloads.keys();
    if (!payloadNames.isEmpty() && payloadNames != QStringList {"gateway.pending", "request.pending"}
        && payloadNames != QStringList {"runtime-context.pending"})
        return result;
    QJsonObject manifest;
    for (auto file = m_modules.cbegin(); file != m_modules.cend(); ++file)
        manifest.insert(file.key(), hash(file.value()));
    for (auto file = payloads.cbegin(); file != payloads.cend(); ++file) {
        if (file.value().size() > 2 * 1024 * 1024)
            return result;
        manifest.insert(file.key(), hash(file.value()));
    }
    const auto program = QStringLiteral("exec(__import__('base64').b64decode('%1'))")
        .arg(QString::fromLatin1(m_transfer.toBase64()));
    const auto command = "python3 -I -c " + quote(program) + " --request-digest " + requestDigest
        + " --manifest-base64 " + quote(QString::fromLatin1(
            QJsonDocument(manifest).toJson(QJsonDocument::Compact).toBase64()));
    QByteArray output, diagnostics;
    auto error = transport.runPublicCommand(command, output, diagnostics);
    if (error != ErrorCode::NoError) {
        result.error = error;
        result.diagnostic = twoHopPublicDiagnostic(diagnostics);
        return result;
    }
    const auto staging = object(output);
    const auto uidValue = staging.value("uid");
    if (staging.size() != 4 || !versionOne(staging) || !uidValue.isDouble()
        || uidValue.toDouble() < 0 || uidValue.toDouble() > std::numeric_limits<quint32>::max()
        || uidValue.toDouble() != static_cast<quint32>(uidValue.toDouble())
        || !staging.value("complete").isArray()) {
        result.diagnostic = twoHopPublicDiagnostic(diagnostics);
        return result;
    }
    result.uid = QString::number(static_cast<quint32>(uidValue.toDouble()));
    result.directory = "/tmp/amnezia-two-hop-" + result.uid + "-" + requestDigest;
    if (staging.value("directory").toString() != result.directory) {
        result.diagnostic = twoHopPublicDiagnostic(diagnostics);
        return result;
    }
    QStringList complete;
    for (const auto &value : staging.value("complete").toArray()) {
        if (!value.isString() || !manifest.contains(value.toString()) || complete.contains(value.toString())) {
            result.diagnostic = twoHopPublicDiagnostic(diagnostics);
            return result;
        }
        complete.append(value.toString());
    }
    // Live progress for the install UI: the server's complete list is the
    // resume baseline, every successful upload advances it.
    const int progressTotal = m_modules.count() + payloads.count();
    int progressDone = complete.count();
    if (progress) progress(progressDone, progressTotal);
    for (auto file = m_modules.cbegin(); file != m_modules.cend(); ++file) {
        if (!complete.contains(file.key())) {
            error = transport.uploadPrivate(result.directory + "/" + file.key(), file.value());
            if (error != ErrorCode::NoError) {
                result.error = error;
                // Fixed client-side category: an interrupted staged upload is
                // the one failure no server job can token (nothing is running
                // remotely yet). The literal is fixed, never remote text, and
                // staging resumes on the next attempt from the complete list.
                result.diagnostic = QStringLiteral("two_hop_transfer_failed:staged_upload");
                return result;
            }
            if (progress) progress(++progressDone, progressTotal);
        }
    }
    const auto bootstrap = QStringLiteral("exec(__import__('base64').b64decode('%1'))")
        .arg(QString::fromLatin1(m_bootstrap.toBase64()));
    error = transport.runPublicCommand(
        "sudo -n mkdir -p /opt/amnezia && sudo -n python3 -I -c " + quote(bootstrap)
        + " --staging " + quote(result.directory) + " --source-uid " + result.uid + " --pair-id " + quote(pairId)
        + " --manifest-base64 " + quote(QString::fromLatin1(m_manifest.toBase64())), output, diagnostics);
    if (error != ErrorCode::NoError) {
        result.error = error;
        result.diagnostic = twoHopPublicDiagnostic(diagnostics);
        return result;
    }
    const auto installed = object(output);
    const QString base = "/opt/amnezia/two-hop/" + pairId;
    result.workers = base + "/workers/" + m_digest;
    result.state = base + "/state";
    if (installed.size() != 5 || !versionOne(installed) || installed.value("pairId").toString() != pairId
        || installed.value("bundleDigest").toString() != m_digest
        || installed.value("workersDirectory").toString() != result.workers
        || installed.value("stateDirectory").toString() != result.state) {
        result.diagnostic = twoHopPublicDiagnostic(diagnostics);
        return result;
    }
    result.cleanupCommand = command + " --clean-transfer";
    if (settings) {
        result.settings = settings;
        result.journalKey = "Conf/twoHopStagedTransfers/" + pairId + "/" + role;
        result.requestDigest = requestDigest;
        const auto previous = settings->value(result.journalKey);
        const auto document = QJsonDocument::fromJson(previous.toByteArray());
        if (previous.isValid() && !document.isObject()) return result;
        auto records = document.object();
        const QJsonObject record {{"uid", result.uid}, {"manifest", manifest}};
        if ((records.contains(requestDigest) && records.value(requestDigest) != record)
            || (!records.contains(requestDigest) && records.size() >= 64)) return result;
        records.insert(requestDigest, record);
        const auto bytes = QJsonDocument(records).toJson(QJsonDocument::Compact);
        settings->setValue(result.journalKey, bytes);
        if (!settings->sync() || settings->value(result.journalKey).toByteArray() != bytes) return result;
    }
    for (auto file = payloads.cbegin(); file != payloads.cend(); ++file) {
        if (!complete.contains(file.key())) {
            error = transport.uploadPrivate(result.directory + "/" + file.key(), file.value());
            if (error != ErrorCode::NoError) {
                result.error = error;
                // Same fixed client-side category as the module uploads.
                result.diagnostic = QStringLiteral("two_hop_transfer_failed:staged_upload");
                return result;
            }
            if (progress) progress(++progressDone, progressTotal);
        }
    }
    result.error = ErrorCode::NoError;
    return result;
}

ErrorCode TwoHopStagedTransfer::cleanup(TwoHopSshTransport &transport, QString *diagnosticOut) const
{
    if (error != ErrorCode::NoError || cleanupCommand.isEmpty())
        return ErrorCode::SshRequestDeniedError;
    QByteArray output, diagnostics;
    const auto error = transport.runPublicCommand(cleanupCommand, output, diagnostics);
    if (error != ErrorCode::NoError) {
        if (diagnosticOut)
            *diagnosticOut = twoHopPublicDiagnostic(diagnostics);
        return error;
    }
    const auto receipt = object(output);
    const bool cleaned = receipt.size() == 3 && versionOne(receipt) && receipt.value("directory").toString() == directory
            && receipt.value("cleaned").isBool() && receipt.value("cleaned").toBool();
    if (!cleaned) {
        if (diagnosticOut)
            *diagnosticOut = twoHopPublicDiagnostic(diagnostics);
        return ErrorCode::SshRequestDeniedError;
    }
    if (settings) {
        const auto document = QJsonDocument::fromJson(settings->value(journalKey).toByteArray());
        if (!document.isObject()) return ErrorCode::SshInternalError;
        auto records = document.object();
        records.remove(requestDigest);
        settings->setValue(journalKey, QJsonDocument(records).toJson(QJsonDocument::Compact));
        if (!settings->sync()) return ErrorCode::SshInternalError;
    }
    return ErrorCode::NoError;
}

ErrorCode TwoHopWorkerBundle::cleanRoleTransfers(const QString &pairId, const QString &role,
    SecureQSettings &settings, TwoHopSshTransport &transport) const
{
    if (role != "entry" && role != "exit") return ErrorCode::SshInternalError;
    const auto key = "Conf/twoHopStagedTransfers/" + pairId + "/" + role;
    const auto saved = settings.value(key);
    if (!saved.isValid()) return ErrorCode::NoError;
    const auto document = QJsonDocument::fromJson(saved.toByteArray());
    if (!document.isObject() || document.object().size() > 64) return ErrorCode::SshInternalError;
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    static const QRegularExpression uid(QStringLiteral("\\A(?:0|[1-9][0-9]{0,9})\\z"));
    const auto records = document.object();
    // Validate the whole journal before any remote cleanup.
    for (auto it = records.begin(); it != records.end(); ++it) {
        const auto record = it.value().toObject();
        const auto owner = record.value("uid").toString();
        if (!digest.match(it.key()).hasMatch() || !it.value().isObject()
            || record.keys() != QStringList({"manifest", "uid"}) || !uid.match(owner).hasMatch()
            || owner.toULongLong() > std::numeric_limits<quint32>::max()
            || !record.value("manifest").isObject() || record.value("manifest").toObject().isEmpty())
            return ErrorCode::SshInternalError;
        const auto manifest = record.value("manifest").toObject();
        QStringList payloads;
        for (auto file = manifest.begin(); file != manifest.end(); ++file)
            if (!m_modules.contains(file.key())) payloads.append(file.key());
        if (!payloads.isEmpty() && payloads != QStringList({"gateway.pending", "request.pending"})
            && payloads != QStringList({"runtime-context.pending"})) return ErrorCode::SshInternalError;
        // Cleanup is not installation: an older durable transfer need not
        // contain public modules added by the upgraded client.
        for (const auto &module : {"gateway_runtime.py", "host_runtime.py", "host_job.py", "import_staged.py"})
            if (!manifest.contains(module)) return ErrorCode::SshInternalError;
        for (const auto &value : manifest)
            if (!value.isString() || !digest.match(value.toString()).hasMatch()) return ErrorCode::SshInternalError;
    }
    for (auto it = records.begin(); it != records.end(); ++it) {
        const auto record = it.value().toObject();
        TwoHopStagedTransfer transfer;
        transfer.error = ErrorCode::NoError;
        transfer.directory = "/tmp/amnezia-two-hop-" + record.value("uid").toString() + "-" + it.key();
        const auto program = QStringLiteral("exec(__import__('base64').b64decode('%1'))")
            .arg(QString::fromLatin1(m_transfer.toBase64()));
        transfer.cleanupCommand = "python3 -I -c " + quote(program) + " --request-digest " + it.key()
            + " --manifest-base64 " + quote(QString::fromLatin1(
                QJsonDocument(record.value("manifest").toObject()).toJson(QJsonDocument::Compact).toBase64()))
            + " --clean-transfer";
        transfer.settings = &settings;
        transfer.journalKey = key;
        transfer.requestDigest = it.key();
        const auto error = transfer.cleanup(transport);
        if (error != ErrorCode::NoError) return error;
    }
    return ErrorCode::NoError;
}
}
