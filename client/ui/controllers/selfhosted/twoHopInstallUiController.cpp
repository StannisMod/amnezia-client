#include "twoHopInstallUiController.h"
#include "core/controllers/connectionController.h"

#include <QMetaObject>
#include <QRunnable>
#include <QUuid>
#include <QJsonArray>
#include <QJsonDocument>
#include <QCryptographicHash>
#include <QCoreApplication>
#include <QRandomGenerator>
#include <condition_variable>
#include <chrono>
#include <mutex>
#include "core/controllers/selfhosted/importController.h"
#include "core/controllers/selfhosted/twoHopSshPortMove.h"
#include "core/utils/constants/protocolConstants.h"
#include "secureQSettings.h"

using namespace amnezia;

namespace {
QString replacementKey(const QString &id) { return "Conf/twoHopReplacements/" + id; }
struct Replacement {
    TwoHopDeploymentJournal source, target;
    TwoHopDeploymentCoordinator::Inputs inputs;
};
bool sameDeployment(const TwoHopDeploymentJournal &left, const TwoHopDeploymentJournal &right)
{
    return left.operation().id == right.operation().id
        && left.operation().topology.toJson() == right.operation().topology.toJson()
        && left.toJson().value("entryReview") == right.toJson().value("entryReview")
        && left.toJson().value("exitReview") == right.toJson().value("exitReview");
}
std::optional<Replacement> replacement(SecureQSettings &settings, const QString &sourceId)
{
    const auto record = QJsonDocument::fromJson(settings.value(replacementKey(sourceId)).toByteArray()).object();
    if (record.keys() != QStringList({"inputs", "source", "target", "version"})
        || !record.value("version").isDouble() || record.value("version").toDouble() != 1)
        return std::nullopt;
    const auto source = TwoHopDeploymentJournal::fromJson(record.value("source").toObject());
    const auto target = TwoHopDeploymentJournal::fromJson(record.value("target").toObject());
    if (!source || !target || source->operation().topology.id != sourceId
        || source->operation().step != TwoHopOperation::Step::Complete || source->operation().pending
        || target->operation().step != TwoHopOperation::Step::Preflight || target->operation().pending
        || sourceId == target->operation().topology.id
        || source->toJson().value("entryReview") != target->toJson().value("entryReview")
        || source->toJson().value("exitReview") != target->toJson().value("exitReview"))
        return std::nullopt;
    const auto inputs = TwoHopDeploymentCoordinator::Inputs::fromJson(
        record.value("inputs").toObject(), target->operation().topology);
    if (!inputs) return std::nullopt;
    return Replacement {*source, *target, *inputs};
}
}

TwoHopInstallUiController::TwoHopInstallUiController(SecureQSettings *settings, ImportController *importer, QObject *parent,
                                                   ConnectionController *connections)
    : QObject(parent), m_settings(settings), m_importer(importer)
{
    m_connections = connections;
    m_requireDisconnected = connections != nullptr;
    m_pool.setMaxThreadCount(1);
    // The controller, not the Share page, owns the parked-users retry: a
    // page-local timer died with the page and left the spinner pending
    // forever while every list reply returned busy (measured 2026-12-13).
    m_usersRetryTimer.setSingleShot(true);
    m_usersRetryTimer.setTimerType(Qt::CoarseTimer);
    connect(&m_usersRetryTimer, &QTimer::timeout, this, [this] { autoRetryUsers(); });
    const auto previous = TwoHopDeploymentJournal::load(resumePairId(), *m_settings);
    if (previous && previous->operation().step == TwoHopOperation::Step::Removed)
        TwoHopDeploymentCoordinator::retireRemovedPrivateState(*previous, *m_settings);
}

TwoHopInstallUiController::~TwoHopInstallUiController()
{
    m_stopping->store(true);
    m_pool.waitForDone(); // Private-save waiter observes stop; no blocking queued invocation.
    if (m_connections) m_connections->releaseDeployment(this);
}

std::optional<ServerCredentials> TwoHopInstallUiController::credentials(const QJsonObject &value)
{
    if (value.keys() != QStringList({"hostName", "port", "secretData", "userName"})
        || !value.value("hostName").isString() || !value.value("userName").isString()
        || !value.value("secretData").isString() || !value.value("port").isDouble()
        || value.value("port").toDouble() != value.value("port").toInt())
        return std::nullopt;
    ServerCredentials result {value.value("hostName").toString(), value.value("userName").toString(),
        value.value("secretData").toString(), value.value("port").toInt()};
    return result.isValid() && result.port <= 65535 ? std::optional<ServerCredentials>(result) : std::nullopt;
}

namespace {
QJsonObject credentialsJson(const ServerCredentials &value)
{
    return {{"hostName", value.hostName}, {"userName", value.userName},
            {"secretData", value.secretData}, {"port", value.port}};
}
} // namespace

void TwoHopInstallUiController::savePairCredentials()
{
    // Parity with ordinary self-hosted servers: SSH logins persist encrypted at
    // rest (and inside the encrypted-at-rest settings backup), so reinstalling
    // or reopening the pair never demands them again. forgetSavedPair removes them.
    if (m_pairId.isEmpty() || !m_entry.isValid() || !m_exit.isValid()) return;
    m_settings->setValue("Conf/twoHopCredentials/" + m_pairId,
        QJsonDocument(QJsonObject {{"version", 1}, {"entry", credentialsJson(m_entry)},
                                   {"exit", credentialsJson(m_exit)}}).toJson(QJsonDocument::Compact));
    m_settings->sync();
}

bool TwoHopInstallUiController::restorePairCredentials(const QString &pair)
{
    const auto stored = QJsonDocument::fromJson(
        m_settings->value("Conf/twoHopCredentials/" + pair).toByteArray()).object();
    if (stored.value("version").toInt() != 1) return false;
    const auto entry = credentials(stored.value("entry").toObject());
    const auto exit = credentials(stored.value("exit").toObject());
    const auto journal = TwoHopDeploymentJournal::load(pair, *m_settings);
    if (!entry || !exit || !journal) return false;
    const auto first = journal->reviewedIdentity(false, *entry), second = journal->reviewedIdentity(true, *exit);
    if (!first.valid() || !second.valid()) return false;
    m_entry = *entry;
    m_exit = *exit;
    m_entryPin = first;
    m_exitPin = second;
    return true;
}

bool TwoHopInstallUiController::installWithCredentials(const QJsonObject &entryCredentials, const QJsonObject &exitCredentials,
    const QString &entryProtocol, const QString &exitProtocol, int entryPort, int exitPort,
    const QString &wan, const QString &entryOpenVpnTransport, const QString &exitOpenVpnTransport,
    bool entryHeaderProtection, bool exitHeaderProtection, const QJsonArray &exitResolvers,
    int entrySshPortTarget, int exitSshPortTarget)
{
    if (m_busy || replacementQueued() || (!m_pairId.isEmpty() && phase() != "removed"))
        return false;
    const auto entry = credentials(entryCredentials), exit = credentials(exitCredentials);
    if (!entry || !exit) {
        finish(tr("Invalid SSH credentials."));
        return false;
    }
    // An unfinished saved chain for the same two endpoints must be resumed
    // or forgotten, never silently duplicated by a fresh install over the
    // same servers (two journals, two staging directories, one reality).
    if (m_pairId.isEmpty()) {
        const auto savedId = resumablePairId();
        if (!savedId.isEmpty()) {
            const auto saved = TwoHopDeploymentJournal::load(savedId, *m_settings);
            if (saved) {
                const auto sameEndpoint = [](const ServerCredentials &value, const QJsonObject &review) {
                    return value.hostName == review.value("hostName").toString()
                        && value.port == review.value("port").toInt();
                };
                const auto entryReview = saved->reviewedEndpoint(false);
                const auto exitReview = saved->reviewedEndpoint(true);
                if ((sameEndpoint(*entry, entryReview) && sameEndpoint(*exit, exitReview))
                    || (sameEndpoint(*entry, exitReview) && sameEndpoint(*exit, entryReview))) {
                    finish(tr("An unfinished saved chain for these same two servers already exists on this device. "
                              "Use Resume to continue it, or forget it to start over."));
                    return false;
                }
            }
        }
    }
    m_entry = *entry;
    m_exit = *exit;
    m_entryPin = {};
    m_exitPin = {};
    m_busy = true;
    m_error.clear();
    emit changed();
    m_pool.start(QRunnable::create([this, entry = *entry, exit = *exit, entryProtocol, exitProtocol,
                                    entryPort, exitPort, wan, entryOpenVpnTransport, exitOpenVpnTransport,
                                    entryHeaderProtection, exitHeaderProtection, exitResolvers,
                                    entrySshPortTarget, exitSshPortTarget] {
        // Trust on first use: identities are pinned here and verified on every
        // subsequent connection; the user never reviews fingerprints manually.
        // Nothing from this client ever dials the exit node: its identity is
        // discovered through an authenticated session to the entry node, and
        // its credentials are only ever sent inside that tunnel after the
        // pinned key has matched end to end.
        QString installRefusal;
        const auto first = PinnedSshSession::discover(entry.hostName, entry.port);
        SshIdentity second;
        if (!first.valid()) {
            installRefusal = tr("Cannot identify the SSH host key of the entry node %1: "
                                "the host is unreachable or its key changed.").arg(entry.hostName);
        } else {
            PinnedSshSession entrySession;
            const auto entryError = entrySession.connect(entry, first);
            if (!entryError.isEmpty()) {
                installRefusal = reviewedConnectErrorText(entryError, false);
            } else {
                second = PinnedSshSession::discoverViaJump(entrySession, exit.hostName, exit.port);
                if (!second.valid()) {
                    if (second.error == QLatin1String("entry_forwarding_denied"))
                        installRefusal = reviewedConnectErrorText(second.error, true);
                    else
                        installRefusal = tr("The entry node %1 could not reach the exit node %2 to "
                                            "identify its SSH key: the exit node is offline, "
                                            "unreachable from the entry node, or its SSH port is "
                                            "wrong.").arg(entry.hostName, exit.hostName);
                }
            }
        }
        if (m_stopping->load()) return;
        QMetaObject::invokeMethod(this, [this, first, second, installRefusal, entryProtocol, exitProtocol,
                                         entryPort, exitPort, wan, entryOpenVpnTransport, exitOpenVpnTransport,
                                         entryHeaderProtection, exitHeaderProtection, exitResolvers,
                                         entrySshPortTarget, exitSshPortTarget] {
            m_busy = false;
            if (!installRefusal.isEmpty()) {
                finish(installRefusal);
                return;
            }
            m_entryPin = first;
            m_exitPin = second;
            if (!approveNative(entryProtocol, exitProtocol, entryPort, exitPort, wan,
                               entryOpenVpnTransport, exitOpenVpnTransport,
                               entryHeaderProtection, exitHeaderProtection, exitResolvers))
                finish(tr("Cannot save this installation. Check the selected settings."));
            else if (entrySshPortTarget > 0 || exitSshPortTarget > 0) {
                // Durable port-move plan for the pair just created: it runs
                // automatically once the chain completes. A refused plan
                // (bad target port) is honest and non-fatal - the install
                // itself never depends on the move.
                const auto plan = TwoHopSshPortMove::create(m_pairId,
                    entrySshPortTarget > 0 ? std::optional<int>(m_entry.port) : std::optional<int>(),
                    entrySshPortTarget,
                    exitSshPortTarget > 0 ? std::optional<int>(m_exit.port) : std::optional<int>(),
                    exitSshPortTarget);
                if (!plan || !TwoHopSshPortMove::save(*plan, *m_settings))
                    qWarning("Two-hop SSH port move plan refused: invalid target port");
            }
            emit changed();
        }, Qt::QueuedConnection);
    }));
    return true;
}

QVariantList TwoHopInstallUiController::installProgress() const
{
    // Map the durable journal phase onto three user-visible stages. Details
    // come from the per-step pending records, so a stalled stage shows what
    // exactly it is waiting for instead of a frozen screen.
    const auto current = phase();
    if (current.isEmpty() || current == "removed") {
        // Stage zero: SSH discovery and journal creation right after the click,
        // and the attach flow, both previously showed no progress at all.
        if (m_busy && m_pairId.isEmpty())
            return {QVariantMap {{"title", tr("Connecting to servers")}, {"state", "active"}, {"detail", QString()}}};
        return {};
    }
    const auto rank = [](const QString &phase) {
        if (phase == "preflight" || phase == "prepare-exit") return 0;
        if (phase == "prepare-entry") return 1;
        return 2; // verify, activate, complete
    };
    // Removal steps get honest stage titles: the fixed install titles made
    // an in-flight removal read as "Checking" while rollback files uploaded
    // (measured 2026-12-15: remove-* mapped to rank 2 and the verification
    // title covered the actual server cleanup work).
    const bool removing = current == "remove-exit" || current == "remove-entry";
    const int active = removing ? (current == "remove-exit" ? 0 : 1) : rank(current);
    const bool done = current == "complete";
    const bool failed = !m_error.isEmpty();
    QString detail;
    if (!done && !failed && !removing) {
        if (!m_settings->value("Conf/twoHopPendingImage/" + m_pairId + "/exit").toByteArray().isEmpty()
            || !m_settings->value("Conf/twoHopPendingImage/" + m_pairId + "/entry").toByteArray().isEmpty())
            detail = tr("runtime image");
        static const struct { const char *key; const char *label; } steps[] = {
            {"twoHopPendingExitIdentity", QT_TR_NOOP("node identity")},
            {"twoHopPendingExitMaterial", QT_TR_NOOP("node materials")},
            {"twoHopPendingExitService", QT_TR_NOOP("node service")},
            {"twoHopPendingEntryMaterial", QT_TR_NOOP("node materials")},
            {"twoHopPendingEntry", QT_TR_NOOP("node service")},
            {"twoHopPendingEntryActivation", QT_TR_NOOP("activation")},
        };
        for (const auto &step : steps) {
            const auto key = QString::fromLatin1(step.key);
            if (!m_settings->value("Conf/" + key + "/" + m_pairId).toByteArray().isEmpty())
                detail = tr(step.label);
        }
    }
    QVariantList stages;
    const QStringList titles = removing
        ? QStringList {tr("Removing from the exit node"), tr("Removing from the intermediate node"),
                       tr("Finishing the removal")}
        : QStringList {tr("Exit node setup"), tr("Intermediate node setup"), tr("Verification")};
    for (int i = 0; i < 3; ++i) {
        QString state = i < active || done ? "done" : i == active ? "active" : "pending";
        if (i == active && failed) state = "failed";
        QVariantMap stage {{"title", titles[i]}, {"state", state}};
        if (i == active && !done && !failed && m_progressTotal > 0) {
            stage.insert("progress", qreal(m_progressDone) / qreal(m_progressTotal));
            // The live upload counter serves both directions: install stages
            // upload worker files, removal stages upload the cleanup worker
            // (measured 2026-12-22: a removal showed "Uploading worker
            // files" and read as a second installation).
            detail = removing
                ? tr("Uploading cleanup files: %1/%2").arg(m_progressDone).arg(m_progressTotal)
                : tr("Uploading worker files: %1/%2").arg(m_progressDone).arg(m_progressTotal);
        }
        stage.insert("detail", i == active ? detail : QString());
        stages.append(stage);
    }
    return stages;
}

void TwoHopInstallUiController::publishAdminRecoveryIfNeeded()
{
    if (m_busy || !hasCredentials() || phase() != "complete") return;
    const auto record = TwoHopSshWorker::assembleAdminRecovery(*m_settings, m_pairId);
    if (record.isEmpty()) return;
    const auto digest = QString::fromLatin1(QCryptographicHash::hash(record, QCryptographicHash::Sha256).toHex());
    if (m_settings->value("Conf/twoHopAdminRecoveryPublished/" + m_pairId).toString() == digest) return;
    const auto pair = m_pairId;
    const auto entry = m_entry;
    const auto pin = m_entryPin;
    m_pool.start(QRunnable::create([this, pair, entry, pin, record, digest] {
        PinnedSshSession session;
        ErrorCode error = ErrorCode::SshInternalError;
        if (session.connect(entry, pin).isEmpty() && !m_stopping->load()) {
            TwoHopPinnedTransport transport(session);
            error = TwoHopSshWorker::uploadAdminRecovery(transport, pair, record);
        }
        if (m_stopping->load()) return;
        QMetaObject::invokeMethod(this, [this, pair, digest, error] {
            if (pair == m_pairId && error == ErrorCode::NoError) {
                m_settings->setValue("Conf/twoHopAdminRecoveryPublished/" + pair, digest);
                m_settings->sync();
            }
        }, Qt::QueuedConnection);
    }));
}

QJsonObject TwoHopInstallUiController::adminShareConfig() const
{
    if (m_pairId.isEmpty() || !m_entry.isValid() || !m_exit.isValid())
        return {};
    return {{"type", "amnezia_two_hop_admin"}, {"version", 1}, {"pairId", m_pairId},
            {"entry", credentialsJson(m_entry)}, {"exit", credentialsJson(m_exit)}};
}

bool TwoHopInstallUiController::persistSshPortRole(const QString &pair, bool exitNode, int port)
{
    // Worker-thread half of the port move. The stored pair credentials and
    // the journal's reviewed endpoint are the durable truth every future
    // session open compares against; the in-memory copy follows via a
    // queued invocation. Both writes are compare-before-write and
    // idempotent, so a replay after an interrupted move converges.
    const auto key = "Conf/twoHopCredentials/" + pair;
    const auto stored = QJsonDocument::fromJson(m_settings->value(key).toByteArray()).object();
    if (stored.value("version").toInt() != 1)
        return false;
    auto entry = stored.value("entry").toObject(), exit = stored.value("exit").toObject();
    auto &node = exitNode ? exit : entry;
    node.insert("port", port);
    const QJsonObject updated {{"version", 1}, {"entry", entry}, {"exit", exit}};
    if (!credentials(updated.value("entry").toObject()) || !credentials(updated.value("exit").toObject()))
        return false;
    const auto bytes = QJsonDocument(updated).toJson(QJsonDocument::Compact);
    m_settings->setValue(key, bytes);
    if (!m_settings->sync() || m_settings->value(key).toByteArray() != bytes)
        return false;
    auto journal = TwoHopDeploymentJournal::load(pair, *m_settings);
    if (!journal || !journal->updateReviewedPort(exitNode, port, *m_settings))
        return false;
    QMetaObject::invokeMethod(this, [this, pair, exitNode, port] {
        if (pair != m_pairId)
            return;
        auto &creds = exitNode ? m_exit : m_entry;
        if (creds.isValid() && creds.port != port) {
            creds.port = port;
            emit changed();
        }
    }, Qt::QueuedConnection);
    return true;
}

void TwoHopInstallUiController::applySshPortMoveIfNeeded(bool retryFailed)
{
    if (m_busy || m_sshPortMoveRunning || m_pairId.isEmpty() || !hasCredentials())
        return;
    if (phase() != "complete")
        return;
    const auto plan = TwoHopSshPortMove::load(m_pairId, *m_settings);
    if (!plan || plan->allFinalized() || !plan->anyWork())
        return;
    m_sshPortMoveRunning = true;
    emit changed();
    const auto pair = m_pairId;
    m_pool.start(QRunnable::create([this, pair, plan = *plan, retryFailed,
                                    entryCreds = m_entry, exitCreds = m_exit,
                                    entryPin = m_entryPin, exitPin = m_exitPin] {
        auto live = plan;
        std::unique_ptr<PinnedSshSession> sessions[2];
        for (bool exitNode : {false, true}) {
            auto &node = exitNode ? live.exit : live.entry;
            if (!node.enabled || node.state == QStringLiteral("finalized"))
                continue;
            if (!retryFailed && node.state == QStringLiteral("failed"))
                continue;
            if (m_stopping->load())
                break;
            const auto &creds = exitNode ? exitCreds : entryCreds;
            const auto &pin = exitNode ? exitPin : entryPin;
            std::unique_ptr<PinnedSshSession> session;
            QString openError;
            if (exitNode) {
                // The exit node's management session and its target
                // verification ride the entry node's forwarding channel:
                // nothing from this client ever dials the exit node
                // directly. Reuse this pass's entry session when the entry
                // node itself moved, otherwise open a carrier first.
                if (!sessions[0]) {
                    sessions[0] = std::make_unique<PinnedSshSession>();
                    const auto carrierError = sessions[0]->connect(entryCreds, entryPin);
                    if (!carrierError.isEmpty()) {
                        sessions[0].reset();
                        node.state = QStringLiteral("failed");
                        node.failure = TwoHopSshPortMove::connectFailureToken(carrierError);
                        continue;
                    }
                }
                session = std::make_unique<PinnedSshSession>();
                openError = session->connect(creds, pin, sessions[0].get());
            } else {
                session = std::make_unique<PinnedSshSession>();
                openError = session->connect(creds, pin);
            }
            if (!openError.isEmpty() && openError == QLatin1String("connection_failed")
                && node.from != creds.port) {
                // Heal a half-finished move: the stored port may point at the
                // target while the listener rolled back to the original. With
                // both ports of this operation known, probe the other one and
                // make the stored port follow the port that actually answers.
                auto alternate = creds;
                alternate.port = node.from;
                const auto retryError = exitNode
                    ? session->connect(alternate, pin, sessions[0].get())
                    : session->connect(alternate, pin);
                if (retryError.isEmpty()) {
                    openError.clear();
                    persistSshPortRole(pair, exitNode, node.from);
                }
            }
            if (!openError.isEmpty()) {
                node.state = QStringLiteral("failed");
                node.failure = TwoHopSshPortMove::connectFailureToken(openError);
                continue;
            }
            TwoHopPinnedTransport transport(*session);
            const auto failure = TwoHopSshPortMove::runNode(live, exitNode, *m_settings, transport,
                [&](int port) { return persistSshPortRole(pair, exitNode, port); },
                [&](int port) {
                    auto target = creds;
                    target.port = port;
                    PinnedSshSession probe;
                    return exitNode ? probe.connect(target, pin, sessions[0].get())
                                    : probe.connect(target, pin);
                });
            sessions[exitNode ? 1 : 0] = std::move(session);
            if (failure.isEmpty()) {
                node.state = QStringLiteral("finalized");
                node.failure.clear();
            } else {
                node.state = QStringLiteral("failed");
                node.failure = failure;
                qWarning().noquote() << "Two-hop SSH port move failed:"
                                     << (exitNode ? "exit" : "entry") << node.failure;
            }
        }
        TwoHopSshPortMove::save(live, *m_settings);
        // Hygiene only: with every enabled node finalized, the staged worker
        // transfers of this operation have no future replay to serve.
        if (live.allFinalized()) {
            const auto bundle = TwoHopWorkerBundle::packaged();
            for (bool exitNode : {false, true}) {
                auto &session = sessions[exitNode ? 1 : 0];
                if (!bundle || !session)
                    continue;
                TwoHopPinnedTransport transport(*session);
                bundle->cleanRoleTransfers(pair, exitNode ? "exit" : "entry", *m_settings, transport);
            }
        }
        if (m_stopping->load())
            return;
        QMetaObject::invokeMethod(this, [this, pair] {
            if (pair == m_pairId) {
                m_sshPortMoveRunning = false;
                emit changed();
            }
        }, Qt::QueuedConnection);
    }));
}

bool TwoHopInstallUiController::requestSshPortMove(int entryTarget, int exitTarget)
{
    if (m_busy || m_sshPortMoveRunning || m_pairId.isEmpty() || !hasCredentials()) {
        finish(tr("The SSH port move needs a completed chain with saved logins on this device."));
        return false;
    }
    if (phase() != "complete") {
        finish(tr("The SSH port move is available only for a completed chain."));
        return false;
    }
    auto plan = TwoHopSshPortMove::load(m_pairId, *m_settings);
    if (!plan) {
        // No saved plan (chain installed by an older build, or the wizard
        // move was declined): pick a random high port for every node still
        // listening on the scanner-exposed reviewed port. A user-chosen
        // non-standard port is respected as-is - nothing to move there.
        const auto random = [] { return QRandomGenerator::global()->bounded(20000, 60001); };
        const auto pick = [&](const ServerCredentials &creds, int target) {
            if (target > 0)
                return target;
            return creds.port == 22 ? random() : 0;
        };
        const auto entry = pick(m_entry, entryTarget), exit = pick(m_exit, exitTarget);
        plan = TwoHopSshPortMove::create(m_pairId,
            entry > 0 ? std::optional<int>(m_entry.port) : std::optional<int>(), entry,
            exit > 0 ? std::optional<int>(m_exit.port) : std::optional<int>(), exit);
        if (!plan) {
            finish(tr("Both nodes already use a non-standard SSH port; there is nothing to move."));
            return false;
        }
        if (!TwoHopSshPortMove::save(*plan, *m_settings)) {
            finish(tr("Cannot save the SSH port move plan for this chain. Retry."));
            return false;
        }
    }
    applySshPortMoveIfNeeded(true);
    return true;
}

QVariantMap TwoHopInstallUiController::sshPortMoveStatus() const
{
    QVariantMap status {{QStringLiteral("running"), m_sshPortMoveRunning},
        {QStringLiteral("pairId"), m_pairId}};
    const auto node = [](const TwoHopSshPortNode &value) {
        return QVariantMap {{QStringLiteral("enabled"), value.enabled},
            {QStringLiteral("from"), value.from}, {QStringLiteral("to"), value.to},
            {QStringLiteral("state"), value.state}, {QStringLiteral("failure"), value.failure}};
    };
    const auto plan = m_pairId.isEmpty() ? std::nullopt : TwoHopSshPortMove::load(m_pairId, *m_settings);
    if (plan) {
        status.insert(QStringLiteral("entry"), node(plan->entry));
        status.insert(QStringLiteral("exit"), node(plan->exit));
        status.insert(QStringLiteral("allFinalized"), plan->allFinalized());
    }
    // The management page offers the move exactly when a reviewed port is
    // still the scanner-exposed 22 and no finalized plan covers it.
    const bool offered = plan ? !plan->allFinalized()
        : (m_entry.isValid() && m_exit.isValid() && (m_entry.port == 22 || m_exit.port == 22));
    status.insert(QStringLiteral("offered"), offered && phase() == "complete" && !m_sshPortMoveRunning);
    return status;
}

QString TwoHopInstallUiController::reviewedConnectErrorText(const QString &category, bool exitNode) const
{
    // Fixed categories only - never remote text, never libssh strings. The
    // exit node is always managed through the entry node's tunnel, so its
    // wording names the entry as the connecting party.
    if (category == QLatin1String("entry_not_connected"))
        return tr("The session to the entry node is no longer open, so the exit node cannot be "
                  "managed through it. Retry the action.");
    if (category == QLatin1String("entry_forwarding_denied"))
        return tr("The entry node refuses TCP forwarding (AllowTcpForwarding), so the exit node "
                  "cannot be managed through it. Enable forwarding in the entry node's sshd_config "
                  "and retry.");
    if (category == QLatin1String("host_key_changed"))
        return exitNode
            ? tr("The exit node's SSH host key changed. Check the server manually through the "
                 "entry node before retrying.")
            : tr("The entry node's SSH host key changed. Connect manually and check the server "
                 "before retrying.");
    if (category == QLatin1String("authentication_failed"))
        return exitNode
            ? tr("The exit node refused the SSH login sent through the entry node. Check the saved "
                 "login and retry.")
            : tr("The entry node refused the SSH login. Check the login and retry.");
    if (category == QLatin1String("private_key_needs_decryption"))
        return tr("The saved SSH key cannot be decrypted. Re-enter the login details.");
    if (category == QLatin1String("invalid_approved_identity"))
        return tr("The saved node identity no longer matches the entered server. Re-enter the SSH "
                  "host and port of both nodes exactly as they were set up.");
    if (exitNode)
        return tr("The entry node could not reach the exit node over SSH. Check that the exit node "
                  "is online and reachable from the entry node, then retry.");
    return tr("Cannot connect to the entry node over SSH. Check the network and retry.");
}

QString TwoHopInstallUiController::sshPortMoveErrorText(const QString &token) const
{
    // Fixed tokens only - never remote text, never libssh strings.
    if (token == QLatin1String("connect"))
        return tr("Cannot connect to the node over SSH. Check the network and retry.");
    if (token == QLatin1String("connect-auth"))
        return tr("The node refused the SSH login. Check the saved logins and retry.");
    if (token == QLatin1String("connect-host-key"))
        return tr("The node's SSH host key changed. Connect manually and check the server before retrying.");
    // Jump-only tokens: the exit node's management session and target
    // verification ride the entry node's forwarding channel.
    if (token == QLatin1String("connect-entry"))
        return tr("The entry node, which carries all management of the exit node, cannot be reached "
                  "over SSH. Check the entry node and retry.");
    if (token == QLatin1String("connect-forwarding"))
        return tr("The entry node refuses TCP forwarding (AllowTcpForwarding), so the exit node "
                  "cannot be managed through it. Enable forwarding in the entry node's sshd_config "
                  "and retry.");
    if (token == QLatin1String("target-entry"))
        return tr("The entry node connection dropped while the exit node's new port was being "
                  "verified. The move was cancelled; the chain keeps working on the current port.");
    if (token == QLatin1String("target-forwarding"))
        return tr("The entry node refused TCP forwarding while the exit node's new port was being "
                  "verified. The move was cancelled; the chain keeps working on the current port. "
                  "Enable AllowTcpForwarding on the entry node.");
    if (token == QLatin1String("target-unreachable"))
        return tr("The new SSH port does not answer from your provider. The move was cancelled; "
                  "the chain keeps working on the current port.");
    if (token == QLatin1String("target-host-key-changed"))
        return tr("A different host key answers on the new port. The move was cancelled; "
                  "the chain keeps working on the current port.");
    if (token == QLatin1String("target-authentication-failed"))
        return tr("The login was refused on the new port. The move was cancelled; "
                  "the chain keeps working on the current port.");
    if (token == QLatin1String("target-key-decryption"))
        return tr("The saved SSH key cannot be decrypted for the new port. The move was cancelled; "
                  "the chain keeps working on the current port.");
    if (token == QLatin1String("target-identity"))
        return tr("The reviewed node identity does not match the new port. The move was cancelled.");
    if (token == QLatin1String("persist"))
        return tr("Cannot save the new SSH port on this device. Retry; the retry is safe.");
    if (token == QLatin1String("record"))
        return tr("Cannot record the finished port move. Retry; the retry is safe.");
    // staging, transport, worker: the server-side phase failed after the
    // worker restored the previous listener.
    return tr("The port move failed on the server; the previous port still works. Retry later.");
}

QString TwoHopInstallUiController::importAdminShare(const QJsonObject &config)
{
    if (config.value("type").toString() != QLatin1String("amnezia_two_hop_admin")
        || config.value("version").toInt() != 1)
        return tr("This share is not a two-hop administration share.");
    // Every synchronous refusal reason must reach the user verbatim: the
    // share page previously collapsed them into one generic sentence, so a
    // busy attach looked like a stuck two-hop operation (measured 2026-01-01
    // on the phone: "finish or remove the current two-hop operation" while
    // the real cause was an attach still retrying in the background).
    return attach(config.value("entry").toObject(), config.value("exit").toObject());
}

QString TwoHopInstallUiController::attach(const QJsonObject &entryCredentials, const QJsonObject &exitCredentials)
{
    const auto refusal = attachInternal(entryCredentials, exitCredentials);
    if (!refusal.isEmpty())
        qInfo().noquote() << "Two-hop attach refused:" << refusal;
    return refusal;
}

QString TwoHopInstallUiController::attachInternal(const QJsonObject &entryCredentials, const QJsonObject &exitCredentials)
{
    if (m_busy)
        return tr("An action is still running. Wait for it to finish, then retry.");
    if (!m_pairId.isEmpty() && phase() != "removed")
        return tr("A chain is already selected on this device. Finish or remove it before attaching another.");
    const auto entry = credentials(entryCredentials), exit = credentials(exitCredentials);
    if (!entry)
        return tr("The intermediate node form is incomplete: enter the SSH host and the password or private key.");
    if (!exit)
        return tr("The exit node form is incomplete: enter the SSH host and the password or private key.");
    // The attach's own SSH must leave this device directly. While a VPN is
    // connected, Android routes the app's sockets into the tunnel, the
    // discover budget burns inside the device's own tunnel and the user
    // sees a misleading network failure while the entry server sees no
    // traffic at all (measured 2026-01-01). Same reservation lifetime as
    // the deployment advance: every refusal below this gate returns
    // without it, failures release through finish(), success releases in
    // the completion, and a settled attach leaves the VPN connectable again.
    if (m_requireDisconnected && (!m_connections || !m_connections->reserveDeployment(this)))
        return tr("Disconnect the VPN before attaching the pair.");
    m_entry = *entry;
    m_exit = *exit;
    m_busy = true;
    m_error.clear();
    emit changed();
    const auto knownEntry = m_entryPin, knownExit = m_exitPin;
    m_pool.start(QRunnable::create([this, entry = *entry, exit = *exit, knownEntry, knownExit] {
        // Auto-discover both identities (TOFU); no manual fingerprint step.
        // The exit identity is discovered through the authenticated entry
        // session: nothing from this client ever dials the exit node.
        const auto entryPin = knownEntry.valid() ? knownEntry : PinnedSshSession::discover(entry.hostName, entry.port);
        PinnedSshSession session;
        ErrorCode error = ErrorCode::SshInternalError;
        QByteArray record;
        QString pair;
        // Exact async refusal cause: the UI must tell the user whether
        // nothing is deployed on the servers (use Install/Resume), the hosts
        // are unreachable, or the record itself is unusable.
        QString cause = QStringLiteral("recovery");
        QString detail;
        SshIdentity exitPin;
        if (!entryPin.valid()) {
            cause = QStringLiteral("discover");
            detail = entry.hostName;
        } else {
            const auto connectError = session.connect(entry, entryPin);
            if (!connectError.isEmpty()) {
                if (!m_stopping->load()) {
                    cause = QStringLiteral("connect");
                    detail = entry.hostName + ": " + connectError;
                }
            } else if (knownExit.valid()) {
                exitPin = knownExit;
            } else if (!m_stopping->load()) {
                exitPin = PinnedSshSession::discoverViaJump(session, exit.hostName, exit.port);
                if (!exitPin.valid()) {
                    cause = QStringLiteral("discover-exit");
                    detail = exit.hostName;
                }
            }
            if (cause == QLatin1String("recovery") && exitPin.valid() && !m_stopping->load()) {
            TwoHopPinnedTransport transport(session);
            // The pair id is discovered from the single owned state directory.
            QByteArray listing;
            const auto listed = transport.runPublicCommand(
                "sudo ls /opt/amnezia/two-hop/", listing);
            if (listed != ErrorCode::NoError) {
                cause = QStringLiteral("listing");
                detail = entry.hostName;
            } else {
                int pairs = 0;
                for (const auto &line : listing.split('\n')) {
                    const auto candidate = line.trimmed();
                    if (QUuid::fromString(candidate).toString(QUuid::WithoutBraces) == candidate) {
                        ++pairs;
                        pair = candidate;
                    }
                }
                if (pairs == 0) {
                    pair.clear();
                    cause = QStringLiteral("absent");
                } else if (pairs > 1) {
                    pair.clear();
                    cause = QStringLiteral("ambiguous");
                }
            }
            if (!pair.isEmpty())
                error = TwoHopSshWorker::downloadAdminRecovery(transport, pair, record);
            }
        }
        if (m_stopping->load()) return;
        QMetaObject::invokeMethod(this, [this, pair, record, error, entryPin, exitPin, cause, detail] {
            m_busy = false;
            if (error != ErrorCode::NoError || pair.isEmpty()
                || !TwoHopSshWorker::restoreAdminRecovery(*m_settings, pair, record)) {
                QString refusal;
                if (cause == QLatin1String("absent"))
                    refusal = tr("No two-hop chain was found on the intermediate server. "
                                 "Nothing is attached. Use Install to deploy a new chain, "
                                 "or Resume to continue a saved installation.");
                else if (cause == QLatin1String("ambiguous"))
                    refusal = tr("More than one two-hop chain exists on the intermediate server. "
                                 "Import an admin share file to choose the exact chain.");
                else if (cause == QLatin1String("discover"))
                    refusal = tr("Cannot identify the SSH host key of %1: the host is unreachable "
                                 "or its key changed.").arg(detail);
                else if (cause == QLatin1String("discover-exit"))
                    refusal = tr("The entry node cannot reach the exit node %1 to identify its SSH "
                                 "key: the exit node is offline, unreachable from the entry node, "
                                 "or its SSH port is wrong. Also check that the entry node allows "
                                 "TCP forwarding (AllowTcpForwarding).").arg(detail);
                else if (cause == QLatin1String("connect"))
                    refusal = tr("Cannot open an SSH session to the intermediate server (%1). "
                                 "Check that the login and the password or key are correct.").arg(detail);
                else if (cause == QLatin1String("listing"))
                    refusal = tr("Cannot list the saved chains on the intermediate server %1: "
                                 "SSH failed. Retry, or check the server manually.").arg(detail);
                else
                    refusal = tr("The saved chain record on the intermediate server could not be "
                                 "read or restored (damaged record or incompatible version). If "
                                 "another device was removing this chain, finish that removal on "
                                 "it — this cleans the servers.");
                // Pins are stored only on success: a failed attach must not
                // lock the entry forms in the fresh wizard.
                qInfo().noquote() << "Two-hop attach failed:" << refusal;
                finish(refusal);
                return;
            }
            // Success: the reservation only guarded the attach's own SSH
            // phase (the failure path releases through finish()).
            if (m_connections) m_connections->releaseDeployment(this);
            m_entryPin = entryPin;
            m_exitPin = exitPin;
            m_pairId = pair;
            m_settings->setValue("Conf/twoHopLastPair", pair);
            savePairCredentials();
    publishAdminRecoveryIfNeeded();
            m_settings->sync();
            m_error.clear();
            emit changed();
            publishAdminRecoveryIfNeeded();
            applySshPortMoveIfNeeded();
            // Every attached administrator gets a working connection: issue
            // and import this device's profile automatically when none exists.
            if (m_importer->twoHopDeviceSnapshot(pair).isEmpty()) {
                if (sharedUsers()) {
                    m_exportSharedAfterList = true; // export once the list arrives
                } else {
                    m_importIssuedProfile = true;
                    issueAndExport(tr("Administrator device"));
                }
            }
            refreshUsers();
        }, Qt::QueuedConnection);
    }));
    return QString();
}

QString TwoHopInstallUiController::phase() const
{
    const auto journal = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    return journal ? TwoHopOperation::stepName(journal->operation().step) : QString();
}

QString TwoHopInstallUiController::resumePairId() const
{
    return m_settings->value("Conf/twoHopLastPair").toString();
}

QString TwoHopInstallUiController::resumablePairId() const
{
    const auto pair = resumePairId();
    const auto journal = TwoHopDeploymentJournal::load(pair, *m_settings);
    if (!journal) return {};
    const auto step = journal->operation().step;
    if (step == TwoHopOperation::Step::Complete || step == TwoHopOperation::Step::Removed) return {};
    return pair;
}

QVariantMap TwoHopInstallUiController::resumableEndpoints() const
{
    const auto pair = resumablePairId();
    if (pair.isEmpty())
        return {};
    const auto journal = TwoHopDeploymentJournal::load(pair, *m_settings);
    if (!journal)
        return {};
    // The reviewed endpoints are the resume authority: recover() only accepts
    // SSH logins for exactly these hosts and ports.
    const auto endpoint = [&journal](bool exit) {
        const auto review = journal->reviewedEndpoint(exit);
        return QVariantMap {
            {"hostName", review.value("hostName").toString()},
            {"port", review.value("port").toInt()},
            {"userName", review.value("userName").toString()}};
    };
    return QVariantMap {{"entry", endpoint(false)}, {"exit", endpoint(true)}};
}

bool TwoHopInstallUiController::approveNative(const QString &entryProtocol, const QString &exitProtocol,
    int entryPort, int exitPort, const QString &wan,
    const QString &entryOpenVpnTransport, const QString &exitOpenVpnTransport,
    bool entryHeaderProtection, bool exitHeaderProtection, const QJsonArray &exitResolvers, bool replaceExisting)
{
    if ((entryOpenVpnTransport != "udp" && entryOpenVpnTransport != "tcp")
        || (exitOpenVpnTransport != "udp" && exitOpenVpnTransport != "tcp")
        || (entryHeaderProtection && entryProtocol != "amnezia-awg2")
        || (exitHeaderProtection && exitProtocol != "amnezia-awg2"))
        return false;
    const auto id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QJsonObject topology {{"version", 1}, {"id", id}, {"entryServerId", id + "-entry"},
        {"exitServerId", id + "-exit"}, {"entryProtocol", entryProtocol}, {"exitProtocol", exitProtocol},
        {"failClosed", true}, {"dnsPath", "exit"}, {"ipv6Policy", "block"}};
    const auto spec = [](const QString &protocol, const QString &endpoint, int port, const QString &network,
                         const QString &openVpnTransport, bool headerProtection) {
        if (protocol == "amnezia-xray")
            return QJsonObject {{"protocol", protocol}, {"endpoint", endpoint}, {"port", port},
                {"network", network}, {"mtu", 1280}, {"transport", "tcp"},
                {"serverName", protocols::xray::defaultSni}, {"realityTarget", protocols::xray::defaultSite}};
        if (protocol == "amnezia-ssxray" || protocol == "amnezia-openvpn")
            return QJsonObject {{"protocol", protocol}, {"endpoint", endpoint}, {"port", port},
                {"network", network}, {"mtu", 1280},
                {"transport", protocol == "amnezia-ssxray" ? "tcp+udp" : openVpnTransport}};
        const QJsonObject awg = protocol == "amnezia-awg2"
            ? QJsonObject {{"Jc", "4"}, {"Jmin", "40"}, {"Jmax", "70"}} : QJsonObject {};
        QJsonObject result {{"protocol", protocol}, {"endpoint", endpoint}, {"port", port},
            {"network", network}, {"mtu", 1280}, {"awg", awg}};
        if (headerProtection) result.insert("headerProtection", true);
        return result;
    };
    const QJsonObject inputs {
        {"entryProtocolSpec", spec(entryProtocol, m_entryPin.address, entryPort, "10.201.0.0/24",
                                   entryOpenVpnTransport, entryHeaderProtection)},
        {"exitProtocolSpec", spec(exitProtocol, m_exitPin.address, exitPort, "10.200.0.0/24",
                                  exitOpenVpnTransport, exitHeaderProtection)},
        {"exitHealth", QJsonObject {{"address", "10.202.0.1"}, {"adminPort", 18080}, {"clientPort", 18081},
            {"resolvers", exitResolvers.isEmpty() ? QJsonArray {"1.1.1.1", "8.8.8.8"} : exitResolvers}}},
        {"entryNetwork", QJsonObject {{"wan", wan}, {"bridgeAddress", "172.31.255.1/30"},
            {"healthAddress", "10.202.0.1"}, {"healthPort", 18080}}},
        {"entryRuntime", QJsonObject {{"entryProtocol", entryProtocol}, {"entryPort", entryPort},
            {"entryTransport", entryProtocol == "amnezia-ssxray" ? "tcp+udp"
                : entryProtocol == "amnezia-xray" ? "tcp"
                : entryProtocol == "amnezia-openvpn" ? entryOpenVpnTransport : "udp"}}}
    };
    return replaceExisting ? queueReplacement(topology, inputs) : approve(topology, inputs);
}

bool TwoHopInstallUiController::replacementQueued() const
{
    return !m_pairId.isEmpty() && m_settings->value(replacementKey(m_pairId)).isValid();
}

QString TwoHopInstallUiController::diagnostic() const
{
    if (m_diagnosticPair != m_pairId) return QStringLiteral("unknown");
    // One minute, matched to the management page's single on-entry refresh:
    // with the original 5 s window the label flipped to "stale" almost
    // immediately after every observation (measured on the test stand as a
    // permanently twitching page).
    return m_diagnosticAge.isValid() && m_diagnosticAge.elapsed() >= 60000
        ? QStringLiteral("stale") : m_diagnostic;
}

void TwoHopInstallUiController::expireDiagnostic()
{
    if (m_diagnosticAge.isValid() && m_diagnosticAge.elapsed() >= 120000) {
        m_diagnostic = QStringLiteral("stale");
        m_diagnosticAge.invalidate();
        emit changed();
    }
}

bool TwoHopInstallUiController::hasSharablePair() const
{
    // Cheap on purpose: reads the in-memory settings cache only (no sync),
    // so QML bindings can re-evaluate it on every changed() without disk
    // hits. A pair is sharable while its journal exists and is not removed.
    for (const auto &key : m_settings->allKeys()) {
        if (!key.startsWith(QStringLiteral("Conf/twoHopDeployment/"))) continue;
        const auto pair = key.section('/', -1);
        if (pair.isEmpty()) continue;
        const auto journal = TwoHopDeploymentJournal::fromJson(QJsonDocument::fromJson(
            m_settings->value(key).toByteArray()).object());
        if (journal && journal->operation().step != TwoHopOperation::Step::Removed)
            return true;
    }
    return false;
}

void TwoHopInstallUiController::refreshDiagnostic()
{
    // A read-only observation never blocks operations: it runs under its own
    // diagnosticPending flag (busy is reserved for state-changing workers).
    // Measured on the test stand: riding on busy made every management
    // button flicker disabled for the duration of each periodic check.
    if (m_busy || m_diagnosticPending) return;
    m_diagnostic = QStringLiteral("unknown");
    m_diagnosticAge.invalidate();
    const auto journal = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    const auto plan = TwoHopSshWorker::pendingEntry(m_pairId, *m_settings);
    const auto pin = journal ? journal->reviewedIdentity(false, m_entry) : SshIdentity {};
    if (!plan || !pin.valid() || !m_entry.isValid()) { emit changed(); return; }
    m_diagnosticPending = true;
    emit changed();
    m_pool.start(QRunnable::create([this, plan = *plan, entry = m_entry, pin] {
        PinnedSshSession session;
        const auto error = session.connect(entry, pin);
        QElapsedTimer observed;
        observed.start();
        QString code = error == "connection_failed" ? QStringLiteral("entry-unreachable") : QStringLiteral("unknown");
        if (error.isEmpty()) {
            TwoHopPinnedTransport transport(session);
            const auto result = TwoHopSshWorker::diagnoseEntry(plan, transport);
            if (result.error == ErrorCode::NoError && result.complete)
                code = result.receipt.value("code").toString();
        }
        if (!m_stopping->load())
            QMetaObject::invokeMethod(this, [this, pair = plan.pairId(), code, observed] {
                m_diagnostic = pair == m_pairId ? code : QStringLiteral("unknown");
                m_diagnosticPair = pair;
                m_diagnosticAge = observed;
                m_diagnosticPending = false;
                emit changed();
            }, Qt::QueuedConnection);
    }));
}

bool TwoHopInstallUiController::dnsEnabled() const
{
    return !m_pairId.isEmpty() && amnezia::TwoHopSshWorker::pairDnsEnabled(m_pairId, *m_settings);
}

bool TwoHopInstallUiController::enableDns()
{
    return toggleDns(true);
}

bool TwoHopInstallUiController::disableDns()
{
    return toggleDns(false);
}

bool TwoHopInstallUiController::toggleDns(bool enable)
{
    if (m_busy || m_dnsBusy || m_pairId.isEmpty() || !m_entry.isValid() || !m_exit.isValid()) {
        // A user-invokable control must never no-op silently: the DNS install
        // gave zero feedback and the user could not tell whether it had run
        // (measured 2026-12-14 - the operation itself succeeded on both
        // hosts in under a second).
        m_dnsError = tr("DNS change is unavailable: the chain is not selected or another operation is in progress.");
        emit changed();
        return false;
    }
    const auto journal = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    const auto entryPlan = amnezia::TwoHopSshWorker::pendingEntry(m_pairId, *m_settings);
    const auto exitPlan = amnezia::TwoHopSshWorker::pendingExitService(m_pairId, *m_settings);
    if (!journal || !entryPlan || !exitPlan) {
        m_dnsError = tr("DNS change is unavailable: this device lacks the chain state. "
                        "Reopen this page or finish the chain removal first.");
        emit changed();
        return false;
    }
    m_dnsBusy = true;
    m_dnsError.clear();
    emit changed();
    const auto entryPin = journal->reviewedIdentity(false, m_entry);
    const auto exitPin = journal->reviewedIdentity(true, m_exit);
    m_pool.start(QRunnable::create([this, pair = m_pairId, entry = m_entry, exit = m_exit, entryPin, exitPin,
                                    preparedEntry = *entryPlan, preparedExit = *exitPlan, enable] {
        // The exit session rides the entry node's forwarding channel: nothing
        // from this client ever dials the exit node directly.
        PinnedSshSession entrySession, exitSession;
        amnezia::ErrorCode error = amnezia::ErrorCode::SshInternalError;
        QString connectCategory;
        bool exitSide = false;
        const auto entryError = entrySession.connect(entry, entryPin);
        if (!entryError.isEmpty()) {
            connectCategory = entryError;
        } else {
            const auto exitError = exitSession.connect(exit, exitPin, &entrySession);
            if (!exitError.isEmpty()) {
                connectCategory = exitError;
                exitSide = true;
            } else if (!m_stopping->load()) {
                TwoHopPinnedTransport entryTransport(entrySession), exitTransport(exitSession);
                const auto result = amnezia::TwoHopSshWorker::setPairDnsPersisted(
                    enable, pair, preparedEntry, preparedExit, *m_settings, entryTransport, exitTransport);
                error = result.error;
                if (error == amnezia::ErrorCode::NoError)
                    m_importer->applyTwoHopDnsToSavedDevice(pair, enable);
            }
        }
        const QString message = !connectCategory.isEmpty()
            ? reviewedConnectErrorText(connectCategory, exitSide)
            : error == amnezia::ErrorCode::NoError
                ? QString() : tr("DNS toggle failed (code %1)")
                    .arg(static_cast<int>(error));
        if (!m_stopping->load())
            QMetaObject::invokeMethod(this, [this, pair, enable, error, message] {
                if (pair == m_pairId) {
                    m_dnsBusy = false;
                    m_dnsError = error == amnezia::ErrorCode::NoError ? QString() : message;
                }
                emit changed();
            }, Qt::QueuedConnection);
    }));
    return true;
}

bool TwoHopInstallUiController::queueReplacement(const QJsonObject &topologyJson, const QJsonObject &inputsJson)
{
    if (m_busy || !hasCredentials() || usersPending() || replacementQueued()) return false;
    const auto source = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    const auto topology = TwoHopConfig::fromJson(topologyJson);
    const auto inputs = topology ? TwoHopDeploymentCoordinator::Inputs::fromJson(inputsJson, *topology) : std::nullopt;
    const auto target = topology ? TwoHopDeploymentJournal::create(
        *topology, m_entry, m_entryPin, m_exit, m_exitPin) : std::nullopt;
    if (!source || source->operation().step != TwoHopOperation::Step::Complete
        || source->operation().pending || !target || !inputs || topology->id == m_pairId
        || source->toJson().value("entryReview") != target->toJson().value("entryReview")
        || source->toJson().value("exitReview") != target->toJson().value("exitReview"))
        return false;
    const auto bytes = QJsonDocument(QJsonObject {{"version", 1}, {"source", source->toJson()},
        {"target", target->toJson()}, {"inputs", inputs->toJson()}}).toJson(QJsonDocument::Compact);
    // New public intent is durable BEFORE revoking either old role. Original
    // deployment inputs, user credentials and health pins are never overwritten.
    m_settings->setValue(replacementKey(m_pairId), bytes);
    if (!m_settings->sync() || m_settings->value(replacementKey(m_pairId)).toByteArray() != bytes)
        return false;
    return requestRemoval().isEmpty();
}

bool TwoHopInstallUiController::startReplacementAfterRemoval()
{
    const auto plan = replacement(*m_settings, m_pairId);
    const auto source = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    if (!plan || !source || !hasCredentials() || !sameDeployment(*source, plan->source)
        || source->operation().step != TwoHopOperation::Step::Removed || source->operation().pending
        // The old pair's server residue must be purged before the
        // replacement switches the selection to the new pair; otherwise the
        // old leftovers are orphaned with no journal pointing at them.
        || !m_settings->value("Conf/twoHopPurged/" + m_pairId).toBool()
        || !TwoHopDeploymentCoordinator::retireRemovedPrivateState(*source, *m_settings))
        return false;
    const auto targetId = plan->target.operation().topology.id;
    auto target = TwoHopDeploymentJournal::load(targetId, *m_settings);
    if (target && !sameDeployment(*target, plan->target)) return false;
    if (!target) {
        target = plan->target;
        if (!target->persistInitial(*m_settings)) return false;
    }
    if (!TwoHopDeploymentCoordinator::saveInputs(*target, plan->inputs, *m_settings)) return false;
    // Replaying after a crash between target creation and selection binds the
    // same generation; it must never synthesize another pair or installation.
    m_settings->setValue("Conf/twoHopLastPair", targetId);
    if (!m_settings->sync() || resumePairId() != targetId) return false;
    m_pairId = targetId;
    m_users = {};
    m_usersRefreshPending = false;
    return true;
}

QString TwoHopInstallUiController::review() const
{
    if (!m_entryPin.valid() || !m_exitPin.valid()) {
        const auto journal = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
        if (!journal) return {};
        const auto entry = journal->toJson().value("entryReview").toObject();
        const auto exit = journal->toJson().value("exitReview").toObject();
        return tr("Entry: %1\n%2\n\nExit: %3\n%4")
            .arg(entry.value("address").toString(), entry.value("fingerprint").toString(),
                 exit.value("address").toString(), exit.value("fingerprint").toString());
    }
    return tr("Entry: %1\n%2\n\nExit: %3\n%4")
        .arg(m_entryPin.address, m_entryPin.fingerprint, m_exitPin.address, m_exitPin.fingerprint);
}

void TwoHopInstallUiController::finish(const QString &error)
{
    if (m_connections) m_connections->releaseDeployment(this);
    m_busy = false;
    m_error = error;
    if (error.isEmpty() && phase() == "removed") {
        // The chain is gone on the servers; this device's connection
        // profile for it is dead weight in the server list (previously the
        // user had to delete it by hand after every removal). The
        // replacement flow re-saves the new pair's profile at activation.
        if (!m_importer->discardTwoHopDevice(m_pairId))
            m_error = tr("Cannot delete this chain's saved profile from the server list. "
                         "Remove the server entry manually.");
        if (replacementQueued()) {
            if (!startReplacementAfterRemoval())
                m_error = tr("The old pair is removed. Re-enter both reviewed SSH logins and retry the saved replacement.");
            emit changed();
            return;
        }
        m_entry = {};
        m_exit = {};
        m_entryPin = {};
        m_exitPin = {};
        m_users = {};
        m_usersRefreshPending = false;
        // A finished removal must deselect the pair: the wizard kept the
        // removed pair selected and hid Install/Attach behind "hasPair",
        // leaving a dead page with a silent Continue button (measured
        // 2026-12-15). The replacement flow above still needs the selection,
        // so only this branch clears it.
        m_pairId.clear();
    }
    emit changed();
}

void TwoHopInstallUiController::discover(const QJsonObject &entryCredentials, const QJsonObject &exitCredentials)
{
    if (m_busy)
        return;
    const auto entry = credentials(entryCredentials), exit = credentials(exitCredentials);
    if (!entry || !exit) {
        finish(tr("Invalid SSH credentials."));
        return;
    }
    m_entry = *entry;
    m_exit = *exit;
    m_entryPin = {};
    m_exitPin = {};
    m_pairId.clear();
    m_error.clear();
    m_busy = true;
    emit changed();
    m_pool.start(QRunnable::create([this, entry = *entry, exit = *exit] {
        // The exit identity rides an authenticated entry session: nothing
        // from this client ever dials the exit node directly.
        const auto first = PinnedSshSession::discover(entry.hostName, entry.port);
        SshIdentity second;
        QString refusal;
        if (!first.valid()) {
            refusal = tr("Cannot identify the SSH host key of the entry node: "
                         "the host is unreachable or its key changed.");
        } else {
            PinnedSshSession entrySession;
            const auto entryError = entrySession.connect(entry, first);
            if (!entryError.isEmpty()) {
                refusal = reviewedConnectErrorText(entryError, false);
            } else {
                second = PinnedSshSession::discoverViaJump(entrySession, exit.hostName, exit.port);
                if (!second.valid()) {
                    refusal = second.error == QLatin1String("entry_forwarding_denied")
                        ? reviewedConnectErrorText(second.error, true)
                        : tr("The entry node could not reach the exit node to identify its SSH "
                             "key: the exit node is offline, unreachable from the entry node, or "
                             "its SSH port is wrong.");
                }
            }
        }
        if (m_stopping->load())
            return;
        QMetaObject::invokeMethod(this, [this, first, second, refusal] {
            m_entryPin = first;
            m_exitPin = second;
            finish(first.valid() && second.valid() ? QString() : refusal);
        }, Qt::QueuedConnection);
    }));
}

bool TwoHopInstallUiController::approve(const QJsonObject &topologyJson, const QJsonObject &inputsJson)
{
    if (m_busy || replacementQueued() || (!m_pairId.isEmpty() && phase() != "removed"))
        return false;
    const auto topology = TwoHopConfig::fromJson(topologyJson);
    const auto inputs = topology ? TwoHopDeploymentCoordinator::Inputs::fromJson(inputsJson, *topology) : std::nullopt;
    const auto journal = topology ? TwoHopDeploymentJournal::create(*topology, m_entry, m_entryPin, m_exit, m_exitPin) : std::nullopt;
    if (!inputs || !journal)
        return false;
    auto saved = *journal;
    if (!saved.persistInitial(*m_settings) || !TwoHopDeploymentCoordinator::saveInputs(saved, *inputs, *m_settings))
        return false;
    m_pairId = topology->id;
    m_settings->setValue("Conf/twoHopLastPair", m_pairId);
    savePairCredentials();
    if (!m_settings->sync())
        return false;
    m_error.clear();
    emit changed();
    return true;
}

QString TwoHopInstallUiController::recover(const QString &pairId, const QJsonObject &entryCredentials,
    const QJsonObject &exitCredentials)
{
    const auto refusal = recoverInternal(pairId, entryCredentials, exitCredentials);
    if (!refusal.isEmpty())
        qInfo().noquote() << "Two-hop resume refused:" << refusal;
    return refusal;
}

QString TwoHopInstallUiController::recoverInternal(const QString &pairId, const QJsonObject &entryCredentials,
    const QJsonObject &exitCredentials)
{
    if (m_busy)
        return tr("An action is still running. Wait for it to finish, then retry.");
    const auto entry = credentials(entryCredentials), exit = credentials(exitCredentials);
    if (!entry)
        return tr("The intermediate node form is incomplete: enter the SSH host and the password or private key.");
    if (!exit)
        return tr("The exit node form is incomplete: enter the SSH host and the password or private key.");
    const auto journal = TwoHopDeploymentJournal::load(pairId, *m_settings);
    if (!journal)
        return tr("No usable saved chain record exists on this device for pair %1. "
                  "Use Install to deploy again or attach to an existing chain.").arg(pairId);
    if (!TwoHopDeploymentCoordinator::loadInputs(*journal, *m_settings))
        return tr("The saved installation settings for this chain are damaged on this device. "
                  "The servers keep their state; remove the chain and install it again to rebuild the local record.");
    auto entryUsed = entry, exitUsed = exit;
    auto first = journal->reviewedIdentity(false, *entryUsed);
    auto second = journal->reviewedIdentity(true, *exitUsed);
    if (!first.valid() || !second.valid()) {
        // Host-based matching: the wizard prefills the first screen's server
        // into the exit field, so crossed nodes are the common case. Match
        // each host against the review it belongs to instead of failing the
        // positional comparison.
        auto crossedFirst = journal->reviewedIdentity(false, *exitUsed);
        auto crossedSecond = journal->reviewedIdentity(true, *entryUsed);
        if (crossedFirst.valid() && crossedSecond.valid()) {
            std::swap(entryUsed, exitUsed);
            first = crossedFirst;
            second = crossedSecond;
        } else {
            const auto endpointRefusal = [this](bool exitSide, const QJsonObject &expected) {
                const auto side = exitSide ? tr("exit") : tr("intermediate");
                return tr("The %1 node must be reached at %2 port %3 as user %4 — "
                          "the saved chain was reviewed with that endpoint. "
                          "Enter it in the matching node's form.")
                    .arg(side, expected.value("hostName").toString())
                    .arg(expected.value("port").toInt())
                    .arg(expected.value("userName").toString());
            };
            if (!first.valid())
                return endpointRefusal(false, journal->reviewedEndpoint(false));
            return endpointRefusal(true, journal->reviewedEndpoint(true));
        }
    }
    m_entry = *entryUsed;
    m_exit = *exitUsed;
    m_entryPin = first;
    m_exitPin = second;
    m_pairId = pairId;
    m_error.clear();
    savePairCredentials();
    if (journal->operation().step == TwoHopOperation::Step::Complete && replacementQueued()) {
        const auto plan = replacement(*m_settings, m_pairId);
        // Recover the crash window between durable replacement intent and the
        // old journal's removal transition. No remote effects occur here.
        if (!plan || !sameDeployment(*journal, plan->source))
            return tr("The saved replacement plan is damaged. Remove the old chain "
                      "(stop button) and queue the replacement again.");
        if (!requestRemoval().isEmpty())
            return tr("Cannot save the stop request for the saved replacement. Retry.");
    }
    if (journal->operation().step == TwoHopOperation::Step::Removed && replacementQueued()) {
        finish(QString());
        return m_error;
    }
    if (journal->operation().step == TwoHopOperation::Step::Removed) {
        // A removed pair cannot be resumed: there is nothing on the servers
        // to manage. Previously recover() re-selected it silently and the
        // wizard showed management controls over a dead pair.
        return tr("This chain is already removed. Use Install to deploy a new one, "
                  "or Forget to clear its saved record from this device.");
    }
    emit changed();
    return QString();
}

namespace {
QString twoHopStepName(TwoHopOperation::Step step)
{
    switch (step) {
    case TwoHopOperation::Step::Preflight: return QStringLiteral("preflight");
    case TwoHopOperation::Step::PrepareExit: return QStringLiteral("prepare-exit");
    case TwoHopOperation::Step::PrepareEntry: return QStringLiteral("prepare-entry");
    case TwoHopOperation::Step::Verify: return QStringLiteral("verify");
    case TwoHopOperation::Step::Activate: return QStringLiteral("activate");
    case TwoHopOperation::Step::Complete: return QStringLiteral("complete");
    case TwoHopOperation::Step::RemoveEntry: return QStringLiteral("remove-entry");
    case TwoHopOperation::Step::RemoveExit: return QStringLiteral("remove-exit");
    case TwoHopOperation::Step::Removed: return QStringLiteral("removed");
    }
    return QString();
}

// The saved journal keeps the failing step; the result carries the fixed
// failure token collected from worker stderr (already regex-validated).
// Explicit context: this is a free function, and QObject::tr would look the
// strings up under "QObject", where the ru_RU catalog has none of them (the
// translated lines sat unreachable next to the controller's own messages).
QString twoHopStepError(const std::optional<TwoHopDeploymentJournal> &journal,
    const TwoHopWorkerResult &result)
{
    const auto tr = [](const char *source) {
        return QCoreApplication::translate("TwoHopInstallUiController", source);
    };
    QString error = tr("Two-hop step failed. The saved operation can be retried.");
    const auto step = journal ? twoHopStepName(journal->operation().step) : QString();
    if (!step.isEmpty())
        error += "\n" + tr("Step: %1").arg(step);
    if (!result.diagnostic.isEmpty())
        error += "\n" + result.diagnostic;
    // The one failure a server job can never token: nothing runs remotely
    // yet. Say what actually happened and that retry resumes, not just the
    // fixed category (measured 2026-12-14: the bare token read as "error
    // without details" while the user's proxied link was the real cause).
    if (result.diagnostic == QStringLiteral("two_hop_transfer_failed:staged_upload"))
        error += "\n" + tr("The worker upload stopped on a slow or dropped connection. "
                           "Retrying continues from the interrupted file.");
    if (result.diagnostic == QStringLiteral("two_hop_purge_failed"))
        error += "\n" + tr("The chain is removed, but deleting its leftover files "
                           "from the servers failed. Retry to finish the cleanup.");
    if (result.diagnostic == QStringLiteral("two_hop_preflight_failed:foreign_pair"))
        error += "\n" + tr("Another two-hop chain is already deployed on these servers. "
                           "Remove the old chain and install the new one, or attach to the existing "
                           "chain instead: both actions are offered below.");
    // A stuck install must never trap the user: the local escape hatch is
    // always named (measured 2026-12-15: a dead-ended step left no visible
    // way out of the wizard).
    if (journal && journal->operation().step != TwoHopOperation::Step::Complete
        && journal->operation().step != TwoHopOperation::Step::Removed)
        error += "\n" + tr("You can also forget this chain on this device and start over: "
                           "use the Forget action on the installation page.");
    return error;
}
}

void TwoHopInstallUiController::advance()
{
    if (m_busy || m_pairId.isEmpty()) {
        // Unreachable through the visible controls (buttons are disabled
        // while busy and hidden without a pair); only automation timers or
        // a click race can land here. Refusing is correct for them, but
        // never as a fully silent no-op: the cause stays readable in logs.
        qWarning("Two-hop advance refused: busy=%d, pair-empty=%d",
                 int(m_busy), int(m_pairId.isEmpty()));
        return;
    }
    // Every UI route (timer, retry, direct invocation) meets the same guard.
    // A destroyed production connection owner must not turn this into fail-open.
    if (m_requireDisconnected && (!m_connections || !m_connections->reserveDeployment(this))) {
        finish(tr("Disconnect the VPN before advancing the two-hop deployment."));
        return;
    }
    const auto terminal = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    if (terminal && terminal->operation().step == TwoHopOperation::Step::Complete && replacementQueued()) {
        const auto plan = replacement(*m_settings, m_pairId);
        if (!plan || !sameDeployment(*terminal, plan->source) || !requestRemoval().isEmpty()) {
            finish(tr("Cannot resume the saved replacement removal."));
            return;
        }
    }
    if (terminal && terminal->operation().step == TwoHopOperation::Step::Removed) {
        if (m_settings->value("Conf/twoHopPurged/" + m_pairId).toBool()) {
            finish(TwoHopDeploymentCoordinator::retireRemovedPrivateState(*terminal, *m_settings) ? QString()
                : tr("Cannot finish clearing this pair's private transfer cache. Retry."));
            return;
        }
        if (!hasCredentials()) {
            // The servers still hold the removed pair's leftover files and
            // only reviewed SSH sessions can delete them. Say exactly that
            // instead of silently succeeding: the login form plus Resume
            // (or the Finish-removal button) is the way back in. The local
            // retire is not skipped permanently - finishRemoval runs it once
            // the purge completes with the re-entered logins.
            finish(tr("Enter both nodes' SSH logins to finish deleting "
                      "this chain's leftover files from the servers."));
            return;
        }
        // Not yet purged and logins are available: fall through to the
        // worker path; the coordinator's Removed step purges both hosts and
        // records the durable purge marker.
    }
    const bool retryPrerequisites = !m_error.isEmpty();
    m_busy = true;
    m_error.clear();
    emit changed();
    m_pool.start(QRunnable::create([this, pair = m_pairId, entry = m_entry, exit = m_exit, retryPrerequisites,
        foreignEntry = m_replaceArmed ? m_foreignEntry : QStringList(),
        foreignExit = m_replaceArmed ? m_foreignExit : QStringList()] {
        auto journal = TwoHopDeploymentJournal::load(pair, *m_settings);
        const auto inputs = journal ? TwoHopDeploymentCoordinator::loadInputs(*journal, *m_settings) : std::nullopt;
        QString connectCategory;
        bool entrySideFailure = false;
        auto sessions = journal && inputs
            ? TwoHopReviewedSessions::open(*journal, entry, exit, &connectCategory, &entrySideFailure)
            : nullptr;
        const bool sessionsOpen = bool(sessions);
        if (!journal) qWarning("Two-hop advance failed at local-journal");
        else if (!inputs) qWarning("Two-hop advance failed at immutable-inputs");
        else if (!sessions) {
            qWarning("Two-hop advance failed at reviewed-sessions");
            qWarning().noquote() << "Two-hop reviewed SSH category:" << connectCategory;
        }
        // Live staged-upload progress, marshalled to the GUI thread. The
        // counters reset for every step attempt; a step without uploads
        // simply reports no progress instead of a frozen fraction.
        const auto progress = [this](int done, int total) {
            QMetaObject::invokeMethod(this, [this, done, total] {
                m_progressDone = done;
                m_progressTotal = total;
                emit changed();
            }, Qt::QueuedConnection);
        };
        QMetaObject::invokeMethod(this, [this] {
            m_progressDone = 0;
            m_progressTotal = 0;
            emit changed();
        }, Qt::QueuedConnection);
        TwoHopWorkerResult result {ErrorCode::SshInternalError, false, {}};
        if (sessions && !m_stopping->load()) {
            if (journal->operation().step != TwoHopOperation::Step::Activate) {
                result = TwoHopDeploymentCoordinator::advance(*journal, *inputs, *m_settings, *sessions, *m_importer,
                    retryPrerequisites, progress, foreignEntry, foreignExit);
            } else {
                const auto health = TwoHopDeploymentCoordinator::preparedExitHealth(*journal, *m_settings);
                if (health) {
                    const auto topology = journal->operation().topology;
                    result = TwoHopDeploymentCoordinator::activateAndSaveDevice(*journal, *m_settings, sessions->entry(),
                        [this, topology, health = *health](const QByteArray &snapshot) {
                            struct Save {
                                std::mutex mutex;
                                std::condition_variable changed;
                                bool done = false;
                                ErrorCode error = ErrorCode::SshInternalError;
                            };
                            const auto save = std::make_shared<Save>();
                            QMetaObject::invokeMethod(this, [this, save, snapshot, topology, health] {
                                std::lock_guard<std::mutex> lock(save->mutex);
                                const auto current = TwoHopDeploymentJournal::load(topology.id, *m_settings);
                                if (!m_stopping->load() && current
                                    && current->operation().step == TwoHopOperation::Step::Activate
                                    && current->operation().pending)
                                    save->error = m_importer->saveTwoHopDevice(snapshot, topology, health);
                                save->done = true;
                                save->changed.notify_all();
                            }, Qt::QueuedConnection);
                            std::unique_lock<std::mutex> lock(save->mutex);
                            while (!save->done && !m_stopping->load())
                                save->changed.wait_for(lock, std::chrono::milliseconds(100));
                            return save->done ? save->error : ErrorCode::SshInternalError;
                        });
                }
            }
        }
        if (!m_stopping->load())
            QMetaObject::invokeMethod(this, [this, result, sessionsOpen, connectCategory, entrySideFailure,
                hadRecord = bool(journal), hadInputs = bool(inputs),
                wasInstalling = journal && !journal->interruptedOperation(),
                wasComplete = journal && journal->operation().step == TwoHopOperation::Step::Complete] {
                const auto current = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
                // The foreign-pair refusal carries the exact per-node target
                // lists the servers themselves enumerated: the replace
                // action is armed from them. Any other outcome disarms it -
                // a stale list must never offer a destructive button.
                if (result.diagnostic == QStringLiteral("two_hop_preflight_failed:foreign_pair")) {
                    const auto toList = [](const QJsonValue &value) {
                        QStringList ids;
                        const auto array = value.toArray();
                        if (array.isEmpty() || array.size() > 8) return QStringList();
                        for (const auto &entry : array) {
                            const auto id = entry.toString();
                            if (id.size() != 36 || QUuid::fromString(id).toString(QUuid::WithoutBraces) != id)
                                return QStringList();
                            ids.append(id);
                        }
                        return ids;
                    };
                    m_foreignEntry = toList(result.receipt.value("foreignEntry"));
                    m_foreignExit = toList(result.receipt.value("foreignExit"));
                } else if (!(result.error == ErrorCode::NoError && !result.complete)) {
                    // A pending step (teardown or prerequisites activating)
                    // keeps the armed lists: the next advance must keep
                    // polling the same durable teardown, not drop the
                    // targets and hit the refusal a second time. Any
                    // definitive outcome disarms a stale list.
                    m_foreignEntry.clear();
                    m_foreignExit.clear();
                }
                const bool removing = wasInstalling && current && current->interruptedOperation()
                    && (current->operation().step == TwoHopOperation::Step::RemoveEntry
                        || current->operation().step == TwoHopOperation::Step::RemoveExit);
                if (result.error == ErrorCode::NoError)
                    finish(QString());
                else if (hadRecord && hadInputs && !sessionsOpen) {
                    // The reviewed sessions never opened: name the node and
                    // the fixed SSH category instead of a bare step failure.
                    // Mid-removal this was previously swallowed whole (a
                    // reinstalled exit node left Stop silently doing nothing)
                    // and the local Forget escape must be named.
                    auto refusal = reviewedConnectErrorText(connectCategory, !entrySideFailure);
                    if (removing)
                        refusal += "\n" + tr("You can also forget this chain on this device and start over: "
                                             "use the Forget action on the installation page.");
                    finish(refusal);
                }
                else if (removing)
                    finish(QString());
                else
                    finish(twoHopStepError(current, result));
                // The pair just became (or already is) complete: make sure the
                // public admin-recovery record exists on the entry host, and
                // run the saved SSH port-move plan (pending nodes only; a
                // failure retries through the management action).
                publishAdminRecoveryIfNeeded();
                applySshPortMoveIfNeeded();
                // The preflight was acknowledged (or the pair left the
                // server-check step any other way): the replace arming has
                // served its purpose and must not leak destructive targets
                // into later retries. Pending windows keep it: the durable
                // teardown is still being polled.
                if (current && current->operation().step != TwoHopOperation::Step::Preflight)
                    m_replaceArmed = false;
                // Mirror the standard installer: completion is announced
                // (notification + exit), never a silent progress screen.
                if (!wasComplete && current && current->operation().step == TwoHopOperation::Step::Complete)
                    emit operationCompleted();
            }, Qt::QueuedConnection);
    }));
}

QString TwoHopInstallUiController::requestRemoval()
{
    const auto refusal = requestRemovalInternal();
    if (!refusal.isEmpty())
        qInfo().noquote() << "Two-hop removal request refused:" << refusal;
    return refusal;
}

QString TwoHopInstallUiController::replaceForeignChain()
{
    if (m_busy)
        return tr("An action is still running. Wait for it to finish, then retry.");
    if (m_foreignEntry.isEmpty() && m_foreignExit.isEmpty())
        return tr("No saved list of the chains found on these servers. Retry the installation step first.");
    const auto journal = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    if (!journal || journal->operation().step != TwoHopOperation::Step::Preflight)
        return tr("The replace action applies only while the installation is paused at the server check. "
                  "Use Retry current step instead.");
    // The foreign-pair error is still set, so this advance retries with the
    // teardown enabled: the coordinator tears exactly the listed chains off
    // both nodes, then re-runs the preflight and the install continues.
    // Arming is what separates this from a plain Retry: only this explicit
    // action ever passes destructive targets to the coordinator.
    m_replaceArmed = true;
    advance();
    return QString();
}

QString TwoHopInstallUiController::requestRemovalInternal()
{
    auto journal = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    // An in-flight installation remains owned by the single worker. Persist
    // cancellation now; teardown dispatch waits for that worker to return.
    if (m_busy && (!journal || !journal->operation().pending
        || journal->operation().step == TwoHopOperation::Step::RemoveEntry
        || journal->operation().step == TwoHopOperation::Step::RemoveExit)) {
        if (journal && (journal->operation().step == TwoHopOperation::Step::RemoveEntry
                        || journal->operation().step == TwoHopOperation::Step::RemoveExit))
            return tr("The removal is already running; it will finish on its own.");
        return tr("An action is still running. The stop request will be applied when it returns; retry then.");
    }
    if (!journal)
        return tr("No usable saved chain record exists on this device, so there is nothing to stop.");
    const auto changed = journal->requestRemoval(*m_settings);
    if (!changed)
        return tr("The saved chain record refused the stop request (it is already removing or removed). "
                  "If the chain is gone from the servers, use the local forget action.");
    emit this->changed();
    return QString();
}

void TwoHopInstallUiController::clearCredentials()
{
    if (m_busy)
        return;
    m_entry = {};
    m_exit = {};
    m_diagnostic = QStringLiteral("unknown");
    m_diagnosticAge.invalidate();
    m_entryPin = {};
    m_exitPin = {};
    m_users = {};
    m_usersRefreshPending = false;
    emit changed();
}

bool TwoHopInstallUiController::usersPending() const
{
    return !m_pairId.isEmpty() && (m_usersRefreshPending
        || m_settings->value("Conf/twoHopUserPending/" + m_pairId).isValid()
        || m_settings->value("Conf/twoHopUserExportPending/" + m_pairId).isValid());
}

bool TwoHopInstallUiController::sharedUsers() const
{
    const auto journal = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    return journal && journal->operation().topology.entryProtocol == DockerContainer::SSXray;
}

QJsonObject TwoHopInstallUiController::publicPair() const
{
    const auto journal = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    if (!journal) return {};
    const auto inputs = TwoHopDeploymentCoordinator::loadInputs(*journal, *m_settings);
    const auto record = journal->toJson();
    const auto values = inputs ? inputs->toJson() : QJsonObject {};
    return {{"entry", record.value("entryReview")}, {"exit", record.value("exitReview")},
            {"entrySpec", values.value("entryProtocolSpec")}, {"exitSpec", values.value("exitProtocolSpec")},
            {"resolvers", values.value("exitHealth").toObject().value("resolvers")}};
}

bool TwoHopInstallUiController::canManagePair(const QString &pair) const
{
    const auto journal = TwoHopDeploymentJournal::load(pair, *m_settings);
    if (!journal) return false;
    if (journal->operation().step != TwoHopOperation::Step::Removed) return true;
    const auto plan = replacement(*m_settings, pair);
    if (!plan) return false;
    const auto target = TwoHopDeploymentJournal::load(plan->target.operation().topology.id, *m_settings);
    return !target || (target->operation().step != TwoHopOperation::Step::Complete
                       && target->operation().step != TwoHopOperation::Step::Removed);
}

QStringList TwoHopInstallUiController::orphanPairIds() const
{
    QStringList result;
    for (const auto &key : m_settings->allKeys()) {
        if (!key.startsWith(QStringLiteral("Conf/twoHopDeployment/"))) continue;
        const auto pair = key.section('/', -1);
        if (pair.isEmpty() || !restorePairCredentialsProbe(pair)) continue;
        const auto journal = TwoHopDeploymentJournal::load(pair, *m_settings);
        if (!journal || journal->operation().step != TwoHopOperation::Step::Complete) continue;
        if (m_importer->twoHopDeviceSnapshot(pair).isEmpty())
            result.append(pair);
    }
    return result;
}

bool TwoHopInstallUiController::restorePairCredentialsProbe(const QString &pair) const
{
    const auto stored = QJsonDocument::fromJson(
        m_settings->value("Conf/twoHopCredentials/" + pair).toByteArray()).object();
    return stored.value("version").toInt() == 1;
}

QString TwoHopInstallUiController::restoreOrphan(const QString &pairId)
{
    const auto refusal = restoreOrphanInternal(pairId);
    if (!refusal.isEmpty())
        qInfo().noquote() << "Two-hop orphan restore refused:" << refusal;
    return refusal;
}

QString TwoHopInstallUiController::restoreOrphanInternal(const QString &pairId)
{
    if (m_busy)
        return tr("An action is still running. Wait for it to finish, then retry.");
    const auto journal = TwoHopDeploymentJournal::load(pairId, *m_settings);
    if (!journal)
        return tr("The saved chain record for this pair is damaged on this device. "
                  "Use the local forget action to remove it, then install again.");
    if (!selectPair(pairId))
        return tr("Cannot select the saved chain right now. Retry.");
    if (!restorePairCredentials(pairId))
        return tr("The stored SSH logins for this chain are damaged or no longer match the "
                  "saved endpoints. Enter both SSH logins below and use Resume.");
    emit changed();
    if (m_importer->twoHopDeviceSnapshot(pairId).isEmpty()) {
        if (sharedUsers()) {
            m_exportSharedAfterList = true;
        } else {
            m_importIssuedProfile = true;
            issueAndExport(tr("Administrator device"));
        }
    }
    refreshUsers();
    return QString();
}

bool TwoHopInstallUiController::selectPair(const QString &pair)
{
    if (m_busy || !TwoHopDeploymentJournal::load(pair, *m_settings)) return false;
    clearCredentials();
    m_pairId = pair;
    restorePairCredentials(pair);
    emit changed();
    // Opening the management page resumes a port move interrupted mid-way
    // (pending nodes only - failures retry through the explicit action).
    applySshPortMoveIfNeeded();
    return true;
}

bool TwoHopInstallUiController::beginNewSetup()
{
    // A stuck pending user action must not trap the user in the old pair's
    // UI: starting a new setup only clears the in-memory selection; the
    // pending record stays durable and harmless.
    if (m_busy) return false;
    m_pairId.clear();
    m_users = {};
    m_error.clear();
    m_exportAfterIssue.clear();
    m_issueAfterList.clear();
    emit changed();
    return true;
}

bool TwoHopInstallUiController::forgetSavedPair()
{
    // A stuck pending user action must never block the local purge: this is
    // the escape hatch for unrecoverable pairs, and it touches only local
    // records. Only a running worker (which may hold a journal snapshot)
    // still defers it.
    if (m_busy) return false;
    const auto pair = m_pairId.isEmpty() ? resumePairId() : m_pairId;
    if (pair.isEmpty()) return false;
    // A removed chain's connection profile is dead weight; forgetting a
    // removed pair must take the profile with it. Complete (still deployed)
    // pairs keep theirs: the profile keeps connecting after the local
    // journal is forgotten.
    const auto journal = TwoHopDeploymentJournal::load(pair, *m_settings);
    if (journal && journal->operation().step == TwoHopOperation::Step::Removed)
        m_importer->discardTwoHopDevice(pair);
    for (const auto &group : {"twoHopDeployment", "twoHopDeploymentInputs", "twoHopEntryPreparation",
                             "twoHopExitPreparation", "twoHopPendingEntry", "twoHopPendingEntryActivation",
                             "twoHopPendingEntryMaterial", "twoHopPendingExitIdentity",
                             "twoHopPendingExitMaterial", "twoHopPendingExitService", "twoHopPendingImage",
                             "twoHopPendingRemoval", "twoHopPendingVerification", "twoHopPrerequisites",
                             "twoHopPurged", "twoHopReplacements", "twoHopStagedTransfers",
                             "twoHopStagedUserActions", "twoHopUserActions", "twoHopUserExportPending",
                             "twoHopUserPending", "twoHopUserProfiles"}) {
        m_settings->remove("Conf/" + QString::fromLatin1(group) + "/" + pair);
    }
    m_settings->remove("Conf/twoHopCredentials/" + pair);
    if (resumePairId() == pair) m_settings->remove("Conf/twoHopLastPair");
    if (!m_settings->sync()) return false;
    if (m_pairId == pair) {
        m_pairId.clear();
        m_users = {};
    }
    m_error.clear();
    m_exportAfterIssue.clear();
    m_issueAfterList.clear();
    emit changed();
    return true;
}

void TwoHopInstallUiController::refreshUsers()
{
    runUserOperation("list");
}

bool TwoHopInstallUiController::queueUserAction(const QString &kind, const QString &id, const QString &name)
{
    const QUuid identifier(id);
    if (m_busy || replacementQueued() || phase() != "complete" || usersPending() || m_users.isEmpty()
        || !m_entry.isValid() || !m_entryPin.valid() || identifier.version() != QUuid::Random
        || identifier.toString(QUuid::WithoutBraces) != id || name.size() > 128) return false;
    for (const auto character : name)
        if (character.unicode() < 32 || character.unicode() == 127) return false;
    const auto plan = TwoHopSshWorker::pendingEntry(m_pairId, *m_settings);
    if (!plan) return false;
    const QJsonObject action {{"version", 1}, {"pairId", m_pairId}, {"planDigest", plan->requestDigest()},
        {"operationId", QUuid::createUuid().toString(QUuid::WithoutBraces)}, {"expectedRevision", m_users.value("revision")},
        {"action", kind}, {"userId", id}, {"name", name}};
    if (kind == "rotate-shared") {
        const auto expected = m_importer->twoHopDeviceSnapshot(m_pairId);
        if (expected.isEmpty()) return false;
        m_settings->setValue("Conf/twoHopUserPending/" + m_pairId + "/expectedAdmin",
                             QJsonDocument(expected).toJson(QJsonDocument::Compact));
    }
    m_settings->setValue("Conf/twoHopUserPending/" + m_pairId, QJsonDocument(action).toJson(QJsonDocument::Compact));
    if (!m_settings->sync()) return false;
    runUserOperation("mutate", action);
    return true;
}

bool TwoHopInstallUiController::createUser(const QString &name)
{
    return !sharedUsers() && queueUserAction("issue", QUuid::createUuid().toString(QUuid::WithoutBraces), name);
}

bool TwoHopInstallUiController::issueAndExport(const QString &name)
{
    if (sharedUsers()) return false;
    if (m_users.isEmpty()) {
        // The membership list is loaded on demand; issue right after it arrives.
        if (m_busy || usersPending()) return false;
        m_issueAfterList = name;
        refreshUsers();
        return true;
    }
    const auto id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    if (!queueUserAction("issue", id, name)) return false;
    m_exportAfterIssue = id;
    return true;
}

bool TwoHopInstallUiController::revokeUser(const QString &id)
{
    if (sharedUsers()) return false;
    for (const auto &value : m_users.value("users").toArray()) {
        const auto user = value.toObject();
        if (user.value("id").toString() == id && !user.value("revoked").toBool())
            return queueUserAction("revoke", id, user.value("name").toString());
    }
    return false;
}

bool TwoHopInstallUiController::rotateSharedIdentity()
{
    const auto users = m_users.value("users").toArray();
    return sharedUsers() && users.size() == 1
        && queueUserAction("rotate-shared", users.first().toObject().value("id").toString(), QString());
}

bool TwoHopInstallUiController::sharedRotationLocalConflict() const
{
    const auto key = "Conf/twoHopUserPending/" + m_pairId;
    const auto action = QJsonDocument::fromJson(m_settings->value(key).toByteArray()).object();
    if (m_pairId.isEmpty() || action.value("action").toString() != "rotate-shared"
        || action.value("pairId").toString() != m_pairId || !sharedUsers())
        return false;
    const auto expected = QJsonDocument::fromJson(
        m_settings->value(key + "/expectedAdmin").toByteArray()).object();
    return ImportController::canRebaseTwoHopLocalSettings(expected, m_importer->twoHopDeviceSnapshot(m_pairId));
}

bool TwoHopInstallUiController::retrySharedRotationWithCurrentSettings()
{
    if (m_busy || phase() != "complete" || !sharedRotationLocalConflict())
        return false;
    // Explicit UI consent changes only the local compare-before-write base.
    // The remote action ID/revision remains immutable and replays idempotently.
    const auto current = m_importer->twoHopDeviceSnapshot(m_pairId);
    m_settings->setValue("Conf/twoHopUserPending/" + m_pairId + "/expectedAdmin",
                        QJsonDocument(current).toJson(QJsonDocument::Compact));
    if (!m_settings->sync()) return false;
    retryUserAction();
    return true;
}

void TwoHopInstallUiController::retryUserAction()
{
    // A manual retry (page button, test driver) is a fresh user decision and
    // restarts the bounded automatic-retry budget; timer-driven retries keep it.
    if (!m_usersRetryAutomatic)
        m_usersRetryAttempts = 0;
    const auto action = QJsonDocument::fromJson(
        m_settings->value("Conf/twoHopUserPending/" + m_pairId).toByteArray()).object();
    if (!action.isEmpty()) runUserOperation("mutate", action);
    else {
        const auto pending = QJsonDocument::fromJson(
            m_settings->value("Conf/twoHopUserExportPending/" + m_pairId).toByteArray()).object();
        if (!pending.isEmpty()) runUserOperation(
            m_settings->value("Conf/twoHopUserExportPending/" + m_pairId + "/cancel").toBool()
                ? "cancel-export" : "export", pending);
        else if (m_usersRefreshPending) runUserOperation("list");
    }
}

void TwoHopInstallUiController::scheduleUsersRetry()
{
    if (m_usersRetryTimer.isActive() || m_busy || m_stopping->load() || phase() != "complete"
        || !usersPending() || !m_error.isEmpty() || !hasCredentials() || sharedRotationLocalConflict())
        return;
    int delay = 1500;
    for (int grown = 0; grown < m_usersRetryAttempts && delay < 10000; ++grown)
        delay = delay * 3 / 2;
    m_usersRetryTimer.start(delay);
}

void TwoHopInstallUiController::autoRetryUsers()
{
    if (m_busy || m_stopping->load() || phase() != "complete" || !usersPending()
        || !m_error.isEmpty() || !hasCredentials() || sharedRotationLocalConflict())
        return;
    if (++m_usersRetryAttempts > 20) {
        // Measured 2026-12-13: an entry supervisor tick storm held the service
        // lock long enough that every list reply returned busy, the page-local
        // retry timer died with the page, and the users spinner stayed pending
        // forever. The controller owns the retry now, and after bounded
        // attempts it must fail loudly instead of spinning silently.
        m_usersRetryAttempts = 0;
        finish(tr("The intermediate node keeps the user list pending. Check the node "
                  "and retry from the users list."));
        return;
    }
    m_usersRetryAutomatic = true;
    retryUserAction();
    m_usersRetryAutomatic = false;
}

bool TwoHopInstallUiController::exportUser(const QString &id)
{
    if (replacementQueued() || usersPending() || m_users.isEmpty()) return false;
    for (const auto &value : m_users.value("users").toArray()) {
        const auto user = value.toObject();
        if (user.value("id").toString() == id && !user.value("revoked").toBool()) {
            const QJsonObject action {{"version", 1}, {"pairId", m_pairId},
                {"planDigest", m_users.value("planDigest")}, {"userId", id},
                {"usersRevision", m_users.value("revision")}, {"usersConfigDigest", m_users.value("usersConfigDigest")}};
            m_settings->setValue("Conf/twoHopUserExportPending/" + m_pairId,
                                 QJsonDocument(action).toJson(QJsonDocument::Compact));
            if (!m_settings->sync()) {
                finish(tr("Cannot save the pending private profile export."));
                return false;
            }
            runUserOperation("export", action);
            return true;
        }
    }
    return false;
}

void TwoHopInstallUiController::resumeExportAfterIssue(bool membershipObserved)
{
    // The issue-and-export intent must survive a busy membership observation:
    // after a membership change the entry runtime rebuilds the listener while
    // holding the service lock, and the first post-mutation list can answer
    // "busy" (measured 2026-12-10: that busy reply silently skipped the
    // export and the Share page's busy indicator spun forever). The
    // membership retry loop resumes the export once a fresh list arrives;
    // only a completed observation that lacks the target fails loudly.
    if (m_exportAfterIssue.isEmpty()) return;
    if (exportUser(m_exportAfterIssue)) {
        m_exportAfterIssue.clear();
        return;
    }
    if (!membershipObserved) return;
    m_exportAfterIssue.clear();
    finish(tr("The issued profile no longer matches the current membership. "
              "Refresh the users and export the profile again."));
}

bool TwoHopInstallUiController::userExportPending() const
{
    return m_settings->value("Conf/twoHopUserExportPending/" + m_pairId).isValid();
}

bool TwoHopInstallUiController::purgePending() const
{
    if (m_pairId.isEmpty())
        return false;
    const auto journal = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    return journal && journal->operation().step == TwoHopOperation::Step::Removed
        && !m_settings->value("Conf/twoHopPurged/" + m_pairId).toBool();
}

void TwoHopInstallUiController::cancelUserExport()
{
    if (m_busy || phase() != "complete" || !m_entry.isValid() || !m_entryPin.valid()) return;
    const auto action = QJsonDocument::fromJson(
        m_settings->value("Conf/twoHopUserExportPending/" + m_pairId).toByteArray()).object();
    if (action.isEmpty()) return;
    m_settings->setValue("Conf/twoHopUserExportPending/" + m_pairId + "/cancel", true);
    if (!m_settings->sync()) {
        finish(tr("Cannot save the profile export cancellation."));
        return;
    }
    runUserOperation("cancel-export", action);
}

bool TwoHopInstallUiController::sharedRotationMembershipReady(const TwoHopWorkerResult &current, ErrorCode &error)
{
    // A supervisor can own the service lock immediately after mutation. Busy is
    // a successful pending observation, not a transport error or export grant.
    error = current.error;
    return error == ErrorCode::NoError && current.complete;
}

void TwoHopInstallUiController::runUserOperation(const QString &kind, const QJsonObject &action)
{
    if (m_busy || replacementQueued() || phase() != "complete" || !m_entry.isValid() || !m_entryPin.valid()) return;
    m_busy = true;
    m_error.clear();
    emit changed();
    m_pool.start(QRunnable::create([this, pair = m_pairId, entry = m_entry, kind, action] {
        ErrorCode error = ErrorCode::SshInternalError;
        const char *stage = "reviewed-session";
        QJsonObject users, exported;
        bool applied = false;
        const auto journal = TwoHopDeploymentJournal::load(pair, *m_settings);
        const auto plan = TwoHopSshWorker::pendingEntry(pair, *m_settings);
        PinnedSshSession session;
        if (journal && plan && session.connect(entry, journal->reviewedIdentity(false, entry)).isEmpty()
            && !m_stopping->load()) {
            TwoHopPinnedTransport transport(session);
            QJsonObject exportAction = action;
            bool transfer = kind == "export", replaceShared = false;
            if (kind == "mutate") {
                stage = "remote-mutation";
                const auto result = TwoHopSshWorker::manageEntryUserPersisted(*plan, action, *m_settings, transport);
                error = result.error;
                applied = result.complete;
                if (error == ErrorCode::NoError && applied && action.value("action").toString() == "rotate-shared") {
                    stage = "post-rotation-membership";
                    const auto current = TwoHopSshWorker::listEntryUsers(*plan, transport);
                    if (sharedRotationMembershipReady(current, error)) {
                        exportAction = QJsonObject {{"version", 1}, {"pairId", pair}, {"planDigest", plan->requestDigest()},
                            {"userId", action.value("userId")}, {"usersRevision", current.receipt.value("revision")},
                            {"usersConfigDigest", current.receipt.value("usersConfigDigest")}};
                        transfer = true;
                        replaceShared = true;
                    } else {
                        // Keep the same durable mutation ID for retry. In
                        // particular, do not export/cache a profile from a busy
                        // membership observation or acknowledge this rotation.
                        applied = false;
                        if (error == ErrorCode::NoError)
                            qInfo("Two-hop shared rotation waiting for membership");
                    }
                }
            } else if (kind == "list") {
                error = ErrorCode::NoError;
            } else if (kind == "cancel-export") {
                const auto material = QJsonDocument::fromJson(
                    m_settings->value("Conf/twoHopEntryPreparation/" + pair).toByteArray()).object();
                const auto digest = material.value("material").toObject().value("materialDigest").toString();
                error = TwoHopSshWorker::discardEntryUserProfilePersisted(
                    *plan, action, digest, *m_settings, transport);
            }
            if (transfer) {
                stage = "private-profile-transfer";
                error = ErrorCode::SshInternalError;
                const auto material = QJsonDocument::fromJson(
                    m_settings->value("Conf/twoHopEntryPreparation/" + pair).toByteArray()).object();
                const auto receipt = material.value("material").toObject();
                const auto digest = receipt.value("materialDigest").toString();
                const auto health = TwoHopDeploymentCoordinator::preparedExitHealth(*journal, *m_settings);
                QByteArray snapshot;
                bool pending = false;
                if (health && !digest.isEmpty())
                    error = TwoHopSshWorker::fetchEntryUserProfilePersisted(
                        *plan, exportAction, digest, *m_settings, transport, snapshot, &pending);
                if (pending) applied = false;
                if (error == ErrorCode::NoError && !pending) {
                    struct Save {
                        std::mutex mutex;
                        std::condition_variable changed;
                        bool done = false;
                        QJsonObject profile;
                    };
                    const auto save = std::make_shared<Save>();
                    QMetaObject::invokeMethod(this, [this, save, snapshot, topology = journal->operation().topology,
                                                    health = *health, pair, exportAction, replaceShared] {
                        std::lock_guard<std::mutex> lock(save->mutex);
                        if (!m_stopping->load()) {
                            const auto profile = m_importer->composeTwoHopDevice(snapshot, topology, health);
                            bool saved = !profile.isEmpty();
                            if (saved && replaceShared) {
                                const auto expected = QJsonDocument::fromJson(m_settings->value(
                                    "Conf/twoHopUserPending/" + pair + "/expectedAdmin").toByteArray()).object();
                                saved = m_importer->replaceTwoHopSharedDevice(snapshot, topology, health, expected)
                                    == ErrorCode::NoError;
                            }
                            if (saved) {
                                const auto hash = QString::fromLatin1(QCryptographicHash::hash(
                                    QJsonDocument(exportAction).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
                                m_settings->setValue("Conf/twoHopUserProfiles/" + pair + "/" + hash + "/converted",
                                                     QJsonDocument(profile).toJson(QJsonDocument::Compact));
                                if (m_settings->sync()) save->profile = profile;
                            }
                        }
                        save->done = true;
                        save->changed.notify_all();
                    }, Qt::QueuedConnection);
                    std::unique_lock<std::mutex> lock(save->mutex);
                    while (!save->done && !m_stopping->load())
                        save->changed.wait_for(lock, std::chrono::milliseconds(100));
                    exported = save->profile;
                    lock.unlock();
                    stage = exported.isEmpty() ? "private-profile-save" : "private-profile-cleanup";
                    error = exported.isEmpty() ? ErrorCode::SshInternalError
                        : TwoHopSshWorker::cleanEntryUserProfilePersisted(*plan, exportAction, digest, *m_settings, transport);
                }
            }
            if (error == ErrorCode::NoError) {
                stage = "final-membership";
                const auto result = TwoHopSshWorker::listEntryUsers(*plan, transport);
                error = result.error;
                if (error != ErrorCode::NoError)
                    qWarning("Two-hop user operation post-action list failed");
                if (result.complete) users = result.receipt;
                if (!exported.isEmpty()
                    && (!result.complete || !TwoHopSshWorker::entryUserExportMatchesCurrentState(*plan, exportAction, users))) {
                    // No cached profile may escape after a concurrent revoke/
                    // rotation or an indeterminate final membership read.
                    exported = {};
                    applied = false;
                    if (result.complete) error = ErrorCode::SshRequestDeniedError;
                }
            }
        }
        if (error != ErrorCode::NoError)
            qWarning("Two-hop user operation failed at %s (code %d)", stage, static_cast<int>(error));
        if (!m_stopping->load())
            QMetaObject::invokeMethod(this, [this, pair, kind, error, users, exported, applied] {
                if (pair != m_pairId) return;
                m_usersRefreshPending = error == ErrorCode::NoError && users.isEmpty();
                if (!users.isEmpty()) m_users = users;
                if (error == ErrorCode::NoError && kind == "mutate" && applied) {
                    m_settings->remove("Conf/twoHopUserPending/" + pair);
                    if (!m_settings->sync()) {
                        finish(tr("Cannot save the user operation acknowledgement. Retry the saved operation."));
                        return;
                    }
                }
                if (error == ErrorCode::NoError
                    && ((kind == "export" && !exported.isEmpty()) || kind == "cancel-export")) {
                    m_settings->remove("Conf/twoHopUserExportPending/" + pair);
                    if (!m_settings->sync()) {
                        finish(tr("Cannot save the private profile export acknowledgement."));
                        return;
                    }
                }
                if (error != ErrorCode::NoError) { m_exportAfterIssue.clear(); m_issueAfterList.clear(); m_importIssuedProfile = false; m_exportSharedAfterList = false; }
                finish(error == ErrorCode::NoError ? QString()
                    : tr("Two-hop user operation failed. Retry the saved operation; no direct fallback is enabled."));
                if (error == ErrorCode::NoError && !exported.isEmpty()) {
                    if (m_importIssuedProfile) {
                        // Attach flow: the profile belongs to this device.
                        m_importIssuedProfile = false;
                        m_importer->importConfig(exported);
                    } else {
                        emit userProfileReady(exported);
                    }
                }
                if (error == ErrorCode::NoError && kind == "mutate" && applied && !m_exportAfterIssue.isEmpty())
                    resumeExportAfterIssue(!users.isEmpty());
                if (error == ErrorCode::NoError && kind == "list" && !m_exportAfterIssue.isEmpty())
                    resumeExportAfterIssue(!users.isEmpty());
                if (error == ErrorCode::NoError && kind == "list" && m_exportSharedAfterList) {
                    m_exportSharedAfterList = false;
                    for (const auto &entry : m_users.value("users").toArray()) {
                        const auto user = entry.toObject();
                        if (!user.value("revoked").toBool()) {
                            m_importIssuedProfile = true;
                            exportUser(user.value("id").toString());
                            break;
                        }
                    }
                }
                if (error == ErrorCode::NoError && kind == "list" && !m_issueAfterList.isEmpty()) {
                    const auto issueName = m_issueAfterList;
                    m_issueAfterList.clear();
                    issueAndExport(issueName);
                }
                // Re-arm the controller-owned retry whenever an operation
                // settles still parked (busy list/mutation) with no error.
                scheduleUsersRetry();
            }, Qt::QueuedConnection);
    }));
}
