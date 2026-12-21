#include "twoHopSshPortMove.h"
#include <QUuid>

#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include "core/utils/errorCodes.h"
#include "twoHopSshWorker.h"
#include "secureQSettings.h"

namespace amnezia {
namespace {
QString key(const QString &pairId) { return "Conf/twoHopSshPortPlan/" + pairId; }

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

bool validPort(const QJsonValue &value, int low)
{
    return value.isDouble() && value.toDouble() == value.toInt() && value.toInt() >= low
        && value.toInt() <= 65535;
}

QJsonObject nodeToJson(const TwoHopSshPortNode &node)
{
    return QJsonObject {{"enabled", node.enabled}, {"from", node.from}, {"to", node.to},
        {"state", node.state}, {"failure", node.failure}};
}

std::optional<TwoHopSshPortNode> nodeFromJson(const QJsonObject &value)
{
    if (value.size() != 5 || !value.value("enabled").isBool())
        return std::nullopt;
    const auto state = value.value("state").toString();
    const auto failure = value.value("failure").toString();
    TwoHopSshPortNode node {value.value("enabled").toBool(), value.value("from").toInt(),
        value.value("to").toInt(), state, failure};
    // A disabled node carries no ports and no history; an enabled one is
    // fully specified and its target is an unprivileged moving target.
    if (!node.enabled)
        return node.from == 0 && node.to == 0 && state.isEmpty() && failure.isEmpty()
            ? std::optional<TwoHopSshPortNode>(node) : std::nullopt;
    if (!validPort(value.value("from"), 1) || !validPort(value.value("to"), 1024)
        || node.to == node.from)
        return std::nullopt;
    if (state.isEmpty() && failure.isEmpty())
        return node;
    if (state == QStringLiteral("failed") && TwoHopSshPortMove::failureTokens().contains(failure))
        return node;
    if (state == QStringLiteral("finalized") && failure.isEmpty())
        return node;
    return std::nullopt;
}

std::optional<TwoHopSshPortPlan> parsePlan(const QString &pairId, const QJsonObject &record)
{
    static const QRegularExpression operation(QStringLiteral(
        "\\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\z"));
    if (record.size() != 5 || record.value("version").toInt() != 1
        || !operation.match(record.value("operationId").toString()).hasMatch()
        || record.value("pairId").toString() != pairId)
        return std::nullopt;
    const auto entry = nodeFromJson(record.value("entry").toObject());
    const auto exit = nodeFromJson(record.value("exit").toObject());
    if (!entry || !exit || (!entry->enabled && !exit->enabled))
        return std::nullopt;
    return TwoHopSshPortPlan {pairId, record.value("operationId").toString(), *entry, *exit};
}
}

const QStringList &TwoHopSshPortMove::failureTokens()
{
    static const QStringList tokens {QStringLiteral("staging"), QStringLiteral("transport"),
        QStringLiteral("worker"), QStringLiteral("target-unreachable"),
        QStringLiteral("target-host-key-changed"), QStringLiteral("target-authentication-failed"),
        QStringLiteral("target-key-decryption"), QStringLiteral("target-identity"),
        QStringLiteral("persist"), QStringLiteral("record"), QStringLiteral("connect"),
        QStringLiteral("connect-auth"), QStringLiteral("connect-host-key")};
    return tokens;
}

QString TwoHopSshPortMove::verifyFailureToken(const QString &connectCategory)
{
    // PinnedSshSession connect categories are a fixed set; map each onto the
    // plan's failure vocabulary instead of forwarding libssh text.
    if (connectCategory == QLatin1String("host_key_changed"))
        return QStringLiteral("target-host-key-changed");
    if (connectCategory == QLatin1String("authentication_failed"))
        return QStringLiteral("target-authentication-failed");
    if (connectCategory == QLatin1String("private_key_needs_decryption"))
        return QStringLiteral("target-key-decryption");
    if (connectCategory == QLatin1String("invalid_approved_identity"))
        return QStringLiteral("target-identity");
    // Jump-only categories: the target verification of an exit node rides
    // the entry node's forwarding channel.
    if (connectCategory == QLatin1String("entry_not_connected"))
        return QStringLiteral("target-entry");
    if (connectCategory == QLatin1String("entry_forwarding_denied"))
        return QStringLiteral("target-forwarding");
    // connection_failed and unknown_failure both mean the reviewed target
    // port did not answer from the verifying vantage point.
    return QStringLiteral("target-unreachable");
}

QString TwoHopSshPortMove::connectFailureToken(const QString &connectCategory)
{
    // The management session itself (the port the client already uses)
    // refused to open: distinct from a target-port verification failure.
    if (connectCategory == QLatin1String("host_key_changed"))
        return QStringLiteral("connect-host-key");
    if (connectCategory == QLatin1String("authentication_failed")
        || connectCategory == QLatin1String("private_key_needs_decryption"))
        return QStringLiteral("connect-auth");
    // Jump-only categories: the exit node's management session rides the
    // entry node, so these name the entry or its forwarding policy.
    if (connectCategory == QLatin1String("entry_not_connected"))
        return QStringLiteral("connect-entry");
    if (connectCategory == QLatin1String("entry_forwarding_denied"))
        return QStringLiteral("connect-forwarding");
    return QStringLiteral("connect");
}

bool TwoHopSshPortPlan::allFinalized() const
{
    return (!entry.enabled || entry.state == QLatin1String("finalized"))
        && (!exit.enabled || exit.state == QLatin1String("finalized"));
}

std::optional<TwoHopSshPortPlan> TwoHopSshPortMove::load(const QString &pairId, SecureQSettings &settings)
{
    static const QRegularExpression pair(QStringLiteral(
        "\\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\z"));
    if (!pair.match(pairId).hasMatch())
        return std::nullopt;
    const auto stored = settings.value(key(pairId)).toByteArray();
    if (stored.isEmpty() || stored.size() > 4096)
        return std::nullopt;
    return parsePlan(pairId, object(stored));
}

bool TwoHopSshPortMove::save(const TwoHopSshPortPlan &plan, SecureQSettings &settings)
{
    const QJsonObject record {{"version", 1}, {"pairId", plan.pairId},
        {"operationId", plan.operationId}, {"entry", nodeToJson(plan.entry)},
        {"exit", nodeToJson(plan.exit)}};
    // Re-parse validation: a record this class refuses to load is never
    // written, so a bug cannot strand a pair behind an unreadable plan.
    if (!parsePlan(plan.pairId, record))
        return false;
    const auto bytes = QJsonDocument(record).toJson(QJsonDocument::Compact);
    if (bytes.size() > 4096)
        return false;
    settings.setValue(key(plan.pairId), bytes);
    return settings.sync() && settings.value(key(plan.pairId)).toByteArray() == bytes;
}

std::optional<TwoHopSshPortPlan> TwoHopSshPortMove::create(const QString &pairId,
    const std::optional<int> &entryFrom, int entryTo,
    const std::optional<int> &exitFrom, int exitTo)
{
    static const QRegularExpression pair(QStringLiteral(
        "\\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\z"));
    if (!pair.match(pairId).hasMatch())
        return std::nullopt;
    const auto node = [](const std::optional<int> &from, int to) -> std::optional<TwoHopSshPortNode> {
        if (!from)
            return TwoHopSshPortNode {false, 0, 0, QString(), QString()};
        if (*from < 1 || *from > 65535 || to < 1024 || to > 65535 || to == *from)
            return std::nullopt;
        return TwoHopSshPortNode {true, *from, to, QString(), QString()};
    };
    const auto entry = node(entryFrom, entryTo);
    const auto exit = node(exitFrom, exitTo);
    if (!entry || !exit || (!entry->enabled && !exit->enabled))
        return std::nullopt;
    return TwoHopSshPortPlan {pairId,
        QUuid::createUuid().toString(QUuid::WithoutBraces), *entry, *exit};
}

QString TwoHopSshPortMove::runNode(const TwoHopSshPortPlan &plan, bool exitNode, SecureQSettings &settings,
    TwoHopSshTransport &transport, const std::function<bool(int port)> &persistPort,
    const std::function<QString(int port)> &verifyTarget, const TwoHopProgressFn &progress)
{
    const auto &node = exitNode ? plan.exit : plan.entry;
    if (!node.enabled || node.state == QLatin1String("finalized"))
        return {};
    if (plan.pairId.isEmpty() || !persistPort || !verifyTarget)
        return QStringLiteral("persist");
    const auto bundle = TwoHopWorkerBundle::packaged();
    if (!bundle)
        return QStringLiteral("staging");

    // The worker request is stable per node except for the phase; the staging
    // digest covers the phaseless identity so one staged upload serves every
    // phase of this operation.
    QJsonObject identity {{"version", 1}, {"pairId", plan.pairId}, {"operationId", plan.operationId},
        {"revision", QStringLiteral("1")},
        {"step", exitNode ? QStringLiteral("prepare-exit") : QStringLiteral("prepare-entry")},
        {"workerBundle", bundle->digest()},
        {"role", exitNode ? QStringLiteral("exit") : QStringLiteral("entry")},
        {"currentPort", node.from}, {"targetPort", node.to}};
    const auto stagingDigest = hash(QJsonDocument(identity).toJson(QJsonDocument::Compact));
    const auto staged = bundle->stage(plan.pairId, stagingDigest, {}, transport, &settings,
        exitNode ? QStringLiteral("exit") : QStringLiteral("entry"), progress);
    if (staged.error != ErrorCode::NoError)
        return QStringLiteral("staging");

    auto invoke = [&](const QString &phase) -> std::optional<QJsonObject> {
        auto request = identity;
        request.insert(QStringLiteral("phase"), phase);
        const auto bytes = QJsonDocument(request).toJson(QJsonDocument::Compact);
        QByteArray output, diagnostics;
        const auto error = transport.runPublicCommand(
            "sudo -n python3 -B -E -s " + quote(staged.workers + "/ssh_port_job.py")
            + " --state-dir " + quote(staged.state)
            + " --request-base64 " + quote(QString::fromLatin1(bytes.toBase64())),
            output, diagnostics);
        if (error != ErrorCode::NoError || output.size() > 65536)
            return std::nullopt;
        const auto receipt = object(output);
        // Echo validation mirrors the other host jobs: the receipt must
        // repeat the request identity and the exact request digest, report
        // a bool completion and a bounded port list.
        if (receipt.size() != 9 || !receipt.value("complete").isBool()
            || receipt.value("requestDigest").toString() != hash(bytes))
            return std::nullopt;
        for (const auto &field : {"version", "pairId", "operationId", "revision", "step", "phase"})
            if (receipt.value(QLatin1String(field)) != request.value(QLatin1String(field)))
                return std::nullopt;
        const auto ports = receipt.value("ports").toArray();
        if (ports.size() < 1 || ports.size() > 64)
            return std::nullopt;
        for (const auto &port : ports)
            if (!validPort(port, 1))
                return std::nullopt;
        return receipt;
    };
    auto phaseFailed = [&invoke](const QString &token) {
        // The worker already self-healed the listener to the pre-phase
        // overrides; nothing was persisted, so the stored port still points
        // at a listening port.
        invoke(QStringLiteral("rollback"));
        return token;
    };

    // 1. dual: both ports listen; nothing is lost yet.
    const auto dual = invoke(QStringLiteral("dual"));
    if (!dual || !dual->value("complete").toBool())
        return phaseFailed(QStringLiteral("worker"));

    // 2. verify the target with a real SSH exchange on the new port - the
    // same pinned host key end to end - while both ports still listen. The
    // entry node is verified from this client directly; the exit node is
    // verified through the entry node's forwarding channel, so nothing from
    // this client ever dials the exit directly. A port that cannot answer
    // from its verifying vantage point must never become the only port.
    const auto verifyError = verifyTarget(node.to);
    if (!verifyError.isEmpty())
        return phaseFailed(verifyFailureToken(verifyError));

    // 3. persist the new port BEFORE finalize: with both ports listening,
    // either credential port is valid, so an interruption between here and
    // the finalize never strands the client.
    if (!persistPort(node.to))
        return phaseFailed("persist");

    // 4. finalize: drop the scanner-exposed port. On refusal or a
    // non-converged result the worker restored the pre-dual listener (the
    // old port), so the persisted port must follow the actual listener.
    const auto finalized = invoke(QStringLiteral("finalize"));
    if (!finalized || !finalized->value("complete").toBool()) {
        invoke(QStringLiteral("rollback"));
        persistPort(node.from);
        return QStringLiteral("worker");
    }

    // 5. durable success: record the finalized node. A lost record re-runs
    // the whole sequence idempotently and converges here again.
    auto updated = plan;
    auto &record = exitNode ? updated.exit : updated.entry;
    record.state = QStringLiteral("finalized");
    record.failure.clear();
    return save(updated, settings) ? QString() : QStringLiteral("record");
}
}
