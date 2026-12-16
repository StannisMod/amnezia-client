#include "twoHopDeploymentJournal.h"

#include <QHostAddress>
#include <QJsonDocument>
#include <QMutex>
#include <QMutexLocker>
#include <QRegularExpression>
#include <QUuid>
#include "secureQSettings.h"

namespace amnezia {
namespace {
QMutex journalMutex;

bool keys(const QJsonObject &value, QStringList expected)
{
    expected.sort();
    return value.keys() == expected;
}

bool digest(const QString &value)
{
    static const QRegularExpression expression(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    return expression.match(value).hasMatch();
}

QJsonObject review(const ServerCredentials &credentials, const SshIdentity &identity)
{
    return {{"hostName", credentials.hostName}, {"userName", credentials.userName}, {"port", credentials.port},
            {"address", identity.address}, {"fingerprint", identity.fingerprint}, {"algorithm", identity.algorithm}};
}

bool validReview(const QJsonObject &value)
{
    static const QRegularExpression fingerprint(QStringLiteral("\\ASHA256:[A-Za-z0-9+/]{43}\\z"));
    static const QRegularExpression algorithm(QStringLiteral("\\A[A-Za-z0-9@._+-]{1,128}\\z"));
    const QHostAddress address(value.value("address").toString());
    return keys(value, {"hostName", "userName", "port", "address", "fingerprint", "algorithm"})
        && value.value("hostName").isString() && !value.value("hostName").toString().isEmpty()
        && value.value("hostName").toString().size() <= 253
        && value.value("userName").isString() && !value.value("userName").toString().isEmpty()
        && value.value("userName").toString().size() <= 128
        && value.value("port").isDouble() && value.value("port").toDouble() == value.value("port").toInt()
        && value.value("port").toInt() > 0 && value.value("port").toInt() <= 65535
        && !address.isNull() && !address.isMulticast() && address.toString() == value.value("address").toString()
        && fingerprint.match(value.value("fingerprint").toString()).hasMatch()
        && algorithm.match(value.value("algorithm").toString()).hasMatch();
}

QString key(const QString &pairId) { return "Conf/twoHopDeployment/" + pairId; }
}

std::optional<TwoHopDeploymentJournal> TwoHopDeploymentJournal::create(const TwoHopConfig &topology,
    const ServerCredentials &entry, const SshIdentity &reviewedEntry,
    const ServerCredentials &exit, const SshIdentity &reviewedExit)
{
    if (!topology.isValid() || !reviewedEntry.valid() || !reviewedExit.valid())
        return std::nullopt;
    TwoHopDeploymentJournal journal;
    journal.m_operation.topology = topology;
    journal.m_operation.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    journal.m_entry = review(entry, reviewedEntry);
    journal.m_exit = review(exit, reviewedExit);
    return fromJson(journal.toJson());
}

QJsonObject TwoHopDeploymentJournal::toJson() const
{
    QJsonObject result {{"version", 1}, {"operation", m_operation.toJson()}, {"entryReview", m_entry},
            {"exitReview", m_exit}, {"history", m_history}};
    if (m_interrupted) result.insert("interrupted", m_interrupted->toJson());
    return result;
}

std::optional<TwoHopDeploymentJournal> TwoHopDeploymentJournal::fromJson(const QJsonObject &record)
{
    auto fields = record;
    fields.remove("interrupted");
    if (!keys(fields, {"version", "operation", "entryReview", "exitReview", "history"})
        || !record.value("version").isDouble() || record.value("version").toDouble() != 1
        || !record.value("operation").isObject() || !record.value("entryReview").isObject()
        || !record.value("exitReview").isObject() || !record.value("history").isArray()
        || QJsonDocument(record).toJson(QJsonDocument::Compact).size() > 16384)
        return std::nullopt;
    const auto operation = TwoHopOperation::fromJson(record.value("operation").toObject());
    const auto entry = record.value("entryReview").toObject(), exit = record.value("exitReview").toObject();
    if (!operation || !validReview(entry) || !validReview(exit)
        || (entry.value("address") == exit.value("address") && entry.value("port") == exit.value("port")))
        return std::nullopt;
    TwoHopOperation replay;
    replay.id = operation->id;
    replay.topology = operation->topology;
    std::optional<TwoHopOperation> interrupted;
    if (record.contains("interrupted")) {
        if (!record.value("interrupted").isObject()) return std::nullopt;
        interrupted = TwoHopOperation::fromJson(record.value("interrupted").toObject());
        if (!interrupted || !interrupted->pending) return std::nullopt;
    }
    bool consumed = false;
    const auto remove = [&]() {
        if (!interrupted) return replay.requestRemoval();
        if (consumed || !replay.begin() || replay.toJson() != interrupted->toJson())
            return false;
        consumed = true;
        return replay.interruptForRemoval();
    };
    const auto history = record.value("history").toArray();
    if (history.size() > 7)
        return std::nullopt;
    for (const auto &item : history) {
        if (!item.isObject())
            return std::nullopt;
        const auto ack = item.toObject();
        if (!keys(ack, {"step", "revision", "requestDigest", "receiptDigest"})
            || !digest(ack.value("requestDigest").toString()) || !digest(ack.value("receiptDigest").toString()))
            return std::nullopt;
        if (ack.value("step").toString() == "remove-entry" && !remove())
            return std::nullopt;
        if (!replay.begin() || ack.value("step").toString() != TwoHopOperation::stepName(replay.step)
            || ack.value("revision").toString() != QString::number(replay.revision)
            || !replay.acknowledge(replay.id, replay.step, replay.revision))
            return std::nullopt;
    }
    if (operation->step == TwoHopOperation::Step::RemoveEntry && replay.step != operation->step
        && !remove())
        return std::nullopt;
    if (operation->pending && !replay.begin())
        return std::nullopt;
    if (replay.toJson() != operation->toJson() || (interrupted && !consumed))
        return std::nullopt;
    TwoHopDeploymentJournal journal;
    journal.m_operation = *operation;
    journal.m_entry = entry;
    journal.m_exit = exit;
    journal.m_history = history;
    journal.m_interrupted = interrupted;
    return journal;
}

QByteArray TwoHopDeploymentJournal::bytes() const
{
    return QJsonDocument(toJson()).toJson(QJsonDocument::Compact);
}

std::optional<TwoHopDeploymentJournal> TwoHopDeploymentJournal::load(const QString &pairId, SecureQSettings &settings)
{
    QMutexLocker lock(&journalMutex);
    if (!settings.sync())
        return std::nullopt;
    const auto journal = fromJson(QJsonDocument::fromJson(settings.value(key(pairId)).toByteArray()).object());
    return journal && journal->operation().topology.id == pairId ? journal : std::nullopt;
}

bool TwoHopDeploymentJournal::persistInitial(SecureQSettings &settings)
{
    QMutexLocker lock(&journalMutex);
    if (!fromJson(toJson()) || m_operation.revision != 0 || m_operation.pending || !m_history.isEmpty())
        return false;
    const auto name = key(m_operation.topology.id);
    const auto previous = settings.value(name);
    if (previous.isValid() && previous.toByteArray() != bytes())
        return false;
    settings.setValue(name, bytes());
    return settings.sync() && settings.value(name).toByteArray() == bytes();
}

bool TwoHopDeploymentJournal::replace(const TwoHopDeploymentJournal &next, SecureQSettings &settings)
{
    QMutexLocker lock(&journalMutex);
    const auto name = key(m_operation.topology.id);
    if (!fromJson(next.toJson()) || settings.value(name).toByteArray() != bytes())
        return false;
    settings.setValue(name, next.bytes());
    if (!settings.sync() || settings.value(name).toByteArray() != next.bytes())
        return false;
    *this = next;
    return true;
}

bool TwoHopDeploymentJournal::begin(SecureQSettings &settings)
{
    auto next = *this;
    return next.m_operation.begin() && replace(next, settings);
}

bool TwoHopDeploymentJournal::acknowledge(const TwoHopOperation &expected, const QString &requestDigest,
    const QString &receiptDigest, SecureQSettings &settings)
{
    if (expected.toJson() != m_operation.toJson() || !digest(requestDigest) || !digest(receiptDigest))
        return false;
    auto next = *this;
    if (!next.m_operation.acknowledge(expected.id, expected.step, expected.revision))
        return false;
    next.m_history.append(QJsonObject {{"step", TwoHopOperation::stepName(expected.step)},
        {"revision", QString::number(expected.revision)}, {"requestDigest", requestDigest}, {"receiptDigest", receiptDigest}});
    return replace(next, settings);
}

bool TwoHopDeploymentJournal::requestRemoval(SecureQSettings &settings)
{
    auto next = *this;
    if (next.m_operation.pending) {
        if (next.m_interrupted) return false;
        next.m_interrupted = next.m_operation;
        if (!next.m_operation.interruptForRemoval()) return false;
    } else if (!next.m_operation.requestRemoval()) {
        return false;
    }
    return replace(next, settings);
}

bool TwoHopDeploymentJournal::updateReviewedPort(bool exitNode, int port, SecureQSettings &settings)
{
    if (port < 1 || port > 65535) return false;
    auto next = *this;
    auto &endpoint = exitNode ? next.m_exit : next.m_entry;
    if (endpoint.value("port").toInt() == port) return true;
    // Only the port field moves; every other reviewed value (hostName,
    // userName, address, fingerprint, algorithm) stays exactly as reviewed,
    // and the full fromJson replay still has to accept the record.
    endpoint.insert("port", port);
    return replace(next, settings);
}

SshIdentity TwoHopDeploymentJournal::reviewedIdentity(bool exit, const ServerCredentials &credentials) const
{
    const auto &value = exit ? m_exit : m_entry;
    if (credentials.hostName != value.value("hostName").toString()
        || credentials.userName != value.value("userName").toString() || credentials.port != value.value("port").toInt())
        return {{}, {}, {}, "two_hop_reviewed_endpoint_changed"};
    return {value.value("address").toString(), value.value("fingerprint").toString(),
            value.value("algorithm").toString(), {}};
}
}
