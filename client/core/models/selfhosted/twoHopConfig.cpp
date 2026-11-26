#include "twoHopConfig.h"

#include <QJsonValue>
#include <QRegularExpression>
#include <QUuid>
#include <limits>

namespace amnezia {
namespace {
bool reject(QString *error, const char *message)
{
    if (error)
        *error = QString::fromLatin1(message);
    return false;
}

bool validId(const QString &id)
{
    // Pair/operation identifiers also form remote resource names. Accept only a
    // canonical UUID, never a path, user-supplied shell fragment or empty UUID.
    const QUuid uuid(id);
    return !uuid.isNull() && uuid.toString(QUuid::WithoutBraces) == id;
}

QString protocolName(DockerContainer protocol)
{
    switch (protocol) {
    case DockerContainer::Awg: return QStringLiteral("amnezia-awg");
    case DockerContainer::Awg2: return QStringLiteral("amnezia-awg2");
    case DockerContainer::WireGuard: return QStringLiteral("amnezia-wireguard");
    case DockerContainer::OpenVpn: return QStringLiteral("amnezia-openvpn");
    case DockerContainer::Xray: return QStringLiteral("amnezia-xray");
    case DockerContainer::SSXray: return QStringLiteral("amnezia-ssxray");
    default: return {};
    }
}

DockerContainer parseProtocol(const QString &name)
{
    for (const auto &protocol : TwoHopConfig::protocols()) {
        if (protocolName(protocol.container) == name)
            return protocol.container;
    }
    return DockerContainer::None;
}

bool exactKeys(const QJsonObject &json, const QStringList &keys)
{
    // A misspelled security field must not silently acquire a weaker default.
    if (json.size() != keys.size())
        return false;
    for (const auto &key : keys) {
        if (!json.contains(key))
            return false;
    }
    return true;
}

bool versionOne(const QJsonValue &value)
{
    return value.isDouble() && value.toDouble() == 1;
}

std::optional<TwoHopOperation::Step> parseStep(const QString &name)
{
    using Step = TwoHopOperation::Step;
    for (const auto step : {Step::Preflight, Step::PrepareExit, Step::PrepareEntry,
                            Step::Verify, Step::Activate, Step::Complete,
                            Step::RemoveEntry, Step::RemoveExit, Step::Removed}) {
        if (TwoHopOperation::stepName(step) == name)
            return step;
    }
    return std::nullopt;
}
} // namespace

QVector<TwoHopProtocol> TwoHopConfig::protocols()
{
    return {
        {DockerContainer::Awg, TwoHopTransport::IpTunnel},
        {DockerContainer::Awg2, TwoHopTransport::IpTunnel},
        {DockerContainer::WireGuard, TwoHopTransport::IpTunnel},
        {DockerContainer::OpenVpn, TwoHopTransport::IpTunnel},
        {DockerContainer::Xray, TwoHopTransport::Proxy},
        {DockerContainer::SSXray, TwoHopTransport::Proxy},
    };
}

bool TwoHopConfig::supports(DockerContainer container)
{
    for (const auto &protocol : protocols()) {
        if (protocol.container == container)
            return true;
    }
    return false;
}

bool TwoHopConfig::isValid(QString *error) const
{
    if (error)
        error->clear();
    if (!validId(id))
        return reject(error, "Invalid two-hop identity");
    if (entryServerId.isEmpty() || exitServerId.isEmpty()
        || entryServerId != entryServerId.trimmed() || exitServerId != exitServerId.trimmed()
        || entryServerId.size() > 256 || exitServerId.size() > 256)
        return reject(error, "Invalid two-hop server reference");
    if (entryServerId == exitServerId)
        return reject(error, "Two-hop requires two distinct server records");
    if (!supports(entryProtocol) || !supports(exitProtocol))
        return reject(error, "Unsupported two-hop VPN protocol");
    return true;
}

QJsonObject TwoHopConfig::toJson() const
{
    return {
        {"version", formatVersion},
        {"id", id},
        {"entryServerId", entryServerId},
        {"exitServerId", exitServerId},
        {"entryProtocol", protocolName(entryProtocol)},
        {"exitProtocol", protocolName(exitProtocol)},
        // Explicit, immutable safety policy, not optional permissive defaults.
        {"failClosed", true},
        {"dnsPath", QStringLiteral("exit")},
        {"ipv6Policy", QStringLiteral("block")}
    };
}

std::optional<TwoHopConfig> TwoHopConfig::fromJson(const QJsonObject &json, QString *error)
{
    if (error)
        error->clear();
    if (!exactKeys(json, {"version", "id", "entryServerId", "exitServerId",
                          "entryProtocol", "exitProtocol", "failClosed", "dnsPath", "ipv6Policy"})
        || !versionOne(json.value("version"))
        || !json.value("failClosed").isBool() || !json.value("failClosed").toBool()
        || json.value("dnsPath").toString() != QLatin1String("exit")
        || json.value("ipv6Policy").toString() != QLatin1String("block")) {
        reject(error, "Invalid or unsupported two-hop configuration");
        return std::nullopt;
    }
    TwoHopConfig config;
    config.id = json.value("id").toString();
    config.entryServerId = json.value("entryServerId").toString();
    config.exitServerId = json.value("exitServerId").toString();
    config.entryProtocol = parseProtocol(json.value("entryProtocol").toString());
    config.exitProtocol = parseProtocol(json.value("exitProtocol").toString());
    if (!config.isValid(error))
        return std::nullopt;
    return config;
}

QString TwoHopOperation::stepName(Step step)
{
    switch (step) {
    case Step::Preflight: return QStringLiteral("preflight");
    case Step::PrepareExit: return QStringLiteral("prepare-exit");
    case Step::PrepareEntry: return QStringLiteral("prepare-entry");
    case Step::Verify: return QStringLiteral("verify");
    case Step::Activate: return QStringLiteral("activate");
    case Step::Complete: return QStringLiteral("complete");
    case Step::RemoveEntry: return QStringLiteral("remove-entry");
    case Step::RemoveExit: return QStringLiteral("remove-exit");
    case Step::Removed: return QStringLiteral("removed");
    }
    return {};
}

bool TwoHopOperation::isValid(QString *error) const
{
    if (error)
        error->clear();
    if (!topology.isValid(error))
        return false;
    if (!validId(id) || stepName(step).isEmpty() || revision == std::numeric_limits<quint64>::max())
        return reject(error, "Invalid two-hop operation");
    if (pending && (step == Step::Complete || step == Step::Removed))
        return reject(error, "A terminal two-hop operation cannot be pending");
    return true;
}

bool TwoHopOperation::begin(QString *error)
{
    if (!isValid(error))
        return false;
    if (pending)
        return reject(error, "Reconcile the pending action before retrying");
    if (step == Step::Complete || step == Step::Removed)
        return reject(error, "Two-hop operation is already terminal");
    if (revision >= std::numeric_limits<quint64>::max() - 1)
        return reject(error, "Two-hop operation revision exhausted");
    pending = true;
    ++revision;
    return true;
}

bool TwoHopOperation::acknowledge(const QString &operationId, Step completedStep,
                                quint64 expectedRevision, QString *error)
{
    if (!isValid(error))
        return false;
    if (!pending || operationId != id || completedStep != step || expectedRevision != revision)
        return reject(error, "Stale or mismatched two-hop action receipt");
    switch (step) {
    case Step::Preflight: step = Step::PrepareExit; break;
    case Step::PrepareExit: step = Step::PrepareEntry; break;
    case Step::PrepareEntry: step = Step::Verify; break;
    case Step::Verify: step = Step::Activate; break;
    case Step::Activate: step = Step::Complete; break;
    case Step::RemoveEntry: step = Step::RemoveExit; break;
    case Step::RemoveExit: step = Step::Removed; break;
    default: return reject(error, "Cannot acknowledge a terminal two-hop operation");
    }
    pending = false;
    return true;
}

bool TwoHopOperation::requestRemoval(QString *error)
{
    if (!isValid(error))
        return false;
    if (pending)
        return reject(error, "Reconcile the pending action before removing two-hop");
    if (step == Step::Removed || step == Step::RemoveEntry || step == Step::RemoveExit)
        return reject(error, "Two-hop removal is already requested");
    // Entry must be stopped/isolated first. Deleting the exit before this receipt
    // would leave the entry running against an already dismantled topology.
    step = Step::RemoveEntry;
    return true;
}

bool TwoHopOperation::canIssueProfiles() const
{
    return isValid() && step == Step::Complete && !pending;
}

bool TwoHopOperation::interruptForRemoval(QString *error)
{
    if (!isValid(error) || !pending || step == Step::RemoveEntry || step == Step::RemoveExit)
        return reject(error, "Only a pending installation can be interrupted");
    // This is not an acknowledgement. The journal must retain the interrupted
    // operation before this transition; remote effects still require rollback.
    pending = false;
    return requestRemoval(error);
}

QJsonObject TwoHopOperation::toJson() const
{
    return {
        {"version", 1},
        {"id", id},
        {"topology", topology.toJson()},
        {"step", stepName(step)},
        {"pending", pending},
        // Never serialize counters as JSON doubles.
        {"revision", QString::number(revision)}
    };
}

std::optional<TwoHopOperation> TwoHopOperation::fromJson(const QJsonObject &json, QString *error)
{
    if (error)
        error->clear();
    static const QRegularExpression decimal(QStringLiteral("\\A(?:0|[1-9][0-9]{0,19})\\z"));
    const QString revisionString = json.value("revision").toString();
    bool revisionOk = false;
    const quint64 revision = revisionString.toULongLong(&revisionOk);
    if (!exactKeys(json, {"version", "id", "topology", "step", "pending", "revision"})
        || !versionOne(json.value("version")) || !json.value("topology").isObject()
        || !json.value("pending").isBool() || !decimal.match(revisionString).hasMatch() || !revisionOk) {
        reject(error, "Invalid two-hop journal");
        return std::nullopt;
    }
    const auto config = TwoHopConfig::fromJson(json.value("topology").toObject(), error);
    if (!config)
        return std::nullopt;
    const auto step = parseStep(json.value("step").toString());
    if (!step) {
        reject(error, "Unknown two-hop operation step");
        return std::nullopt;
    }
    TwoHopOperation operation;
    operation.topology = *config;
    operation.id = json.value("id").toString();
    operation.step = *step;
    operation.pending = json.value("pending").toBool();
    operation.revision = revision;
    if (!operation.isValid(error))
        return std::nullopt;
    return operation;
}
} // namespace amnezia
