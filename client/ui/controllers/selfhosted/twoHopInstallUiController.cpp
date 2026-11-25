#include "twoHopInstallUiController.h"

#include <QMetaObject>
#include <QRunnable>
#include <QUuid>
#include <QJsonArray>
#include <condition_variable>
#include <chrono>
#include <mutex>
#include "core/controllers/selfhosted/importController.h"
#include "secureQSettings.h"

using namespace amnezia;

TwoHopInstallUiController::TwoHopInstallUiController(SecureQSettings *settings, ImportController *importer, QObject *parent)
    : QObject(parent), m_settings(settings), m_importer(importer)
{
    m_pool.setMaxThreadCount(1);
}

TwoHopInstallUiController::~TwoHopInstallUiController()
{
    m_stopping->store(true);
    m_pool.waitForDone(); // Private-save waiter observes stop; no blocking queued invocation.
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

QString TwoHopInstallUiController::phase() const
{
    const auto journal = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    return journal ? TwoHopOperation::stepName(journal->operation().step) : QString();
}

QString TwoHopInstallUiController::resumePairId() const
{
    return m_settings->value("Conf/twoHopLastPair").toString();
}

bool TwoHopInstallUiController::approveNative(const QString &entryProtocol, const QString &exitProtocol,
    int entryPort, int exitPort, const QString &wan)
{
    const auto id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QJsonObject topology {{"version", 1}, {"id", id}, {"entryServerId", id + "-entry"},
        {"exitServerId", id + "-exit"}, {"entryProtocol", entryProtocol}, {"exitProtocol", exitProtocol},
        {"failClosed", true}, {"dnsPath", "exit"}, {"ipv6Policy", "block"}};
    const auto spec = [](const QString &protocol, const QString &endpoint, int port, const QString &network) {
        if (protocol == "amnezia-ssxray" || protocol == "amnezia-openvpn")
            return QJsonObject {{"protocol", protocol}, {"endpoint", endpoint}, {"port", port},
                {"network", network}, {"mtu", 1280},
                {"transport", protocol == "amnezia-ssxray" ? "tcp+udp" : "udp"}};
        const QJsonObject awg = protocol == "amnezia-awg2"
            ? QJsonObject {{"Jc", "4"}, {"Jmin", "40"}, {"Jmax", "70"}} : QJsonObject {};
        return QJsonObject {{"protocol", protocol}, {"endpoint", endpoint}, {"port", port},
            {"network", network}, {"mtu", 1280}, {"awg", awg}};
    };
    const QJsonObject inputs {
        {"entryProtocolSpec", spec(entryProtocol, m_entryPin.address, entryPort, "10.201.0.0/24")},
        {"exitProtocolSpec", spec(exitProtocol, m_exitPin.address, exitPort, "10.200.0.0/24")},
        {"exitHealth", QJsonObject {{"address", "10.202.0.1"}, {"adminPort", 18080}, {"clientPort", 18081},
            {"resolvers", QJsonArray {"1.1.1.1", "8.8.8.8"}}}},
        {"entryNetwork", QJsonObject {{"wan", wan}, {"bridgeAddress", "172.31.255.1/30"},
            {"healthAddress", "10.202.0.1"}, {"healthPort", 18080}}},
        {"entryRuntime", QJsonObject {{"entryProtocol", entryProtocol}, {"entryPort", entryPort},
            {"entryTransport", entryProtocol == "amnezia-ssxray" ? "tcp+udp" : "udp"}}}
    };
    return approve(topology, inputs);
}

QString TwoHopInstallUiController::review() const
{
    if (!m_entryPin.valid() || !m_exitPin.valid())
        return {};
    return tr("Entry: %1\n%2\n\nExit: %3\n%4")
        .arg(m_entryPin.address, m_entryPin.fingerprint, m_exitPin.address, m_exitPin.fingerprint);
}

void TwoHopInstallUiController::finish(const QString &error)
{
    m_busy = false;
    m_error = error;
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
        const auto first = PinnedSshSession::discover(entry.hostName, entry.port);
        const auto second = PinnedSshSession::discover(exit.hostName, exit.port);
        if (m_stopping->load())
            return;
        QMetaObject::invokeMethod(this, [this, first, second] {
            m_entryPin = first;
            m_exitPin = second;
            finish(first.valid() && second.valid() ? QString() : tr("Cannot discover both SSH identities."));
        }, Qt::QueuedConnection);
    }));
}

bool TwoHopInstallUiController::approve(const QJsonObject &topologyJson, const QJsonObject &inputsJson)
{
    if (m_busy)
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
    if (!m_settings->sync())
        return false;
    m_error.clear();
    emit changed();
    return true;
}

bool TwoHopInstallUiController::recover(const QString &pairId, const QJsonObject &entryCredentials,
    const QJsonObject &exitCredentials)
{
    if (m_busy)
        return false;
    const auto entry = credentials(entryCredentials), exit = credentials(exitCredentials);
    const auto journal = TwoHopDeploymentJournal::load(pairId, *m_settings);
    if (!entry || !exit || !journal || !TwoHopDeploymentCoordinator::loadInputs(*journal, *m_settings))
        return false;
    const auto first = journal->reviewedIdentity(false, *entry), second = journal->reviewedIdentity(true, *exit);
    if (!first.valid() || !second.valid())
        return false;
    m_entry = *entry;
    m_exit = *exit;
    m_entryPin = first;
    m_exitPin = second;
    m_pairId = pairId;
    m_error.clear();
    emit changed();
    return true;
}

void TwoHopInstallUiController::advance()
{
    if (m_busy || m_pairId.isEmpty())
        return;
    const bool retryPrerequisites = !m_error.isEmpty();
    m_busy = true;
    m_error.clear();
    emit changed();
    m_pool.start(QRunnable::create([this, pair = m_pairId, entry = m_entry, exit = m_exit, retryPrerequisites] {
        auto journal = TwoHopDeploymentJournal::load(pair, *m_settings);
        const auto inputs = journal ? TwoHopDeploymentCoordinator::loadInputs(*journal, *m_settings) : std::nullopt;
        auto sessions = journal && inputs ? TwoHopReviewedSessions::open(*journal, entry, exit) : nullptr;
        TwoHopWorkerResult result {ErrorCode::SshInternalError, false, {}};
        if (sessions && !m_stopping->load()) {
            if (journal->operation().step != TwoHopOperation::Step::Activate) {
                result = TwoHopDeploymentCoordinator::advance(*journal, *inputs, *m_settings, *sessions, *m_importer,
                    retryPrerequisites);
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
                                if (!m_stopping->load())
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
            QMetaObject::invokeMethod(this, [this, result] {
                finish(result.error == ErrorCode::NoError ? QString()
                    : tr("Two-hop step failed. The saved operation can be retried."));
            }, Qt::QueuedConnection);
    }));
}

bool TwoHopInstallUiController::requestRemoval()
{
    if (m_busy)
        return false;
    auto journal = TwoHopDeploymentJournal::load(m_pairId, *m_settings);
    const auto changed = journal && journal->requestRemoval(*m_settings);
    if (changed)
        emit this->changed();
    return changed;
}

void TwoHopInstallUiController::clearCredentials()
{
    if (m_busy)
        return;
    m_entry = {};
    m_exit = {};
    m_entryPin = {};
    m_exitPin = {};
    emit changed();
}
