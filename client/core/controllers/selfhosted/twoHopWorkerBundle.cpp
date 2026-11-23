#include "twoHopWorkerBundle.h"
#include "twoHopSshWorker.h"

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
    TwoHopWorkerBundle bundle;
    const QStringList modules {"client_config.py", "network_policy.py", "health.py", "gateway_runtime.py",
        "host_runtime.py", "host_job.py", "import_staged.py", "exit_proxy_config.py", "image_job.py",
        "exit_identity_job.py", "exit_material_job.py", "exit_protocol_data.py", "openvpn_material.py", "exit_runtime.py", "host_service.py",
        "entry_material_job.py"};
    QJsonObject manifest;
    for (const auto &name : modules) {
        QFile resource(":/server_scripts/two_hop/" + name);
        if (!resource.open(QIODevice::ReadOnly))
            return std::nullopt;
        const auto bytes = resource.readAll();
        if (bytes.isEmpty() || bytes.size() > 2 * 1024 * 1024)
            return std::nullopt;
        bundle.m_modules.insert(name, bytes);
        manifest.insert(name, hash(bytes));
    }
    for (const auto &name : {QStringLiteral("bootstrap_workers.py"), QStringLiteral("stage_transfer.py")}) {
        QFile resource(":/server_scripts/two_hop/" + name);
        if (!resource.open(QIODevice::ReadOnly))
            return std::nullopt;
        const auto bytes = resource.readAll();
        if (bytes.isEmpty() || bytes.size() > 65536)
            return std::nullopt;
        (name == "bootstrap_workers.py" ? bundle.m_bootstrap : bundle.m_transfer) = bytes;
    }
    bundle.m_manifest = QJsonDocument(manifest).toJson(QJsonDocument::Compact);
    bundle.m_digest = hash(bundle.m_manifest);
    return bundle;
}

TwoHopStagedTransfer TwoHopWorkerBundle::stage(const QString &pairId, const QString &requestDigest,
    const QMap<QString, QByteArray> &payloads, TwoHopSshTransport &transport) const
{
    TwoHopStagedTransfer result;
    result.error = ErrorCode::SshRequestDeniedError;
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    static const QRegularExpression pair(QStringLiteral(
        "\\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\z"));
    if (m_modules.isEmpty() || m_digest.isEmpty() || !digest.match(requestDigest).hasMatch() || !pair.match(pairId).hasMatch()
        || pairId == "00000000-0000-0000-0000-000000000000")
        return result;
    const QStringList payloadNames = payloads.keys();
    if (payloadNames != QStringList {"gateway.pending", "request.pending"}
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
    QByteArray output;
    auto error = transport.runPublicCommand(command, output);
    if (error != ErrorCode::NoError) {
        result.error = error;
        return result;
    }
    const auto staging = object(output);
    const auto uidValue = staging.value("uid");
    if (staging.size() != 4 || !versionOne(staging) || !uidValue.isDouble()
        || uidValue.toDouble() < 0 || uidValue.toDouble() > std::numeric_limits<quint32>::max()
        || uidValue.toDouble() != static_cast<quint32>(uidValue.toDouble())
        || !staging.value("complete").isArray())
        return result;
    result.uid = QString::number(static_cast<quint32>(uidValue.toDouble()));
    result.directory = "/tmp/amnezia-two-hop-" + result.uid + "-" + requestDigest;
    if (staging.value("directory").toString() != result.directory)
        return result;
    QStringList complete;
    for (const auto &value : staging.value("complete").toArray()) {
        if (!value.isString() || !manifest.contains(value.toString()) || complete.contains(value.toString()))
            return result;
        complete.append(value.toString());
    }
    for (auto file = m_modules.cbegin(); file != m_modules.cend(); ++file) {
        if (!complete.contains(file.key())) {
            error = transport.uploadPrivate(result.directory + "/" + file.key(), file.value());
            if (error != ErrorCode::NoError) {
                result.error = error;
                return result;
            }
        }
    }
    const auto bootstrap = QStringLiteral("exec(__import__('base64').b64decode('%1'))")
        .arg(QString::fromLatin1(m_bootstrap.toBase64()));
    error = transport.runPublicCommand(
        "sudo -n mkdir -p /opt/amnezia && sudo -n python3 -I -c " + quote(bootstrap)
        + " --staging " + quote(result.directory) + " --source-uid " + result.uid + " --pair-id " + quote(pairId)
        + " --manifest-base64 " + quote(QString::fromLatin1(m_manifest.toBase64())), output);
    if (error != ErrorCode::NoError) {
        result.error = error;
        return result;
    }
    const auto installed = object(output);
    const QString base = "/opt/amnezia/two-hop/" + pairId;
    result.workers = base + "/workers/" + m_digest;
    result.state = base + "/state";
    if (installed.size() != 5 || !versionOne(installed) || installed.value("pairId").toString() != pairId
        || installed.value("bundleDigest").toString() != m_digest
        || installed.value("workersDirectory").toString() != result.workers
        || installed.value("stateDirectory").toString() != result.state)
        return result;
    for (auto file = payloads.cbegin(); file != payloads.cend(); ++file) {
        if (!complete.contains(file.key())) {
            error = transport.uploadPrivate(result.directory + "/" + file.key(), file.value());
            if (error != ErrorCode::NoError) {
                result.error = error;
                return result;
            }
        }
    }
    result.cleanupCommand = command + " --clean-transfer";
    result.error = ErrorCode::NoError;
    return result;
}

ErrorCode TwoHopStagedTransfer::cleanup(TwoHopSshTransport &transport) const
{
    if (error != ErrorCode::NoError || cleanupCommand.isEmpty())
        return ErrorCode::SshRequestDeniedError;
    QByteArray output;
    const auto error = transport.runPublicCommand(cleanupCommand, output);
    if (error != ErrorCode::NoError)
        return error;
    const auto receipt = object(output);
    return receipt.size() == 3 && versionOne(receipt) && receipt.value("directory").toString() == directory
            && receipt.value("cleaned").isBool() && receipt.value("cleaned").toBool()
        ? ErrorCode::NoError : ErrorCode::SshRequestDeniedError;
}
}
