#include "desktoproutingprocess.h"

#include <QCoreApplication>
#include <QDir>
#include <QJsonDocument>
#include <QTimer>
#include <QStringList>
#include <QRegularExpression>
#include <QHostAddress>
#include <QUuid>
#include <QDebug>

#include "killswitch.h"

namespace {
QString executablePath()
{
#ifdef Q_OS_WIN
    return QDir(QCoreApplication::applicationDirPath()).filePath("amnezia-routing.exe");
#else
    return QDir(QCoreApplication::applicationDirPath()).filePath("amnezia-routing");
#endif
}
}

DesktopRoutingProcess *DesktopRoutingProcess::instance()
{
    static auto instance = new DesktopRoutingProcess(qApp);
    return instance;
}

DesktopRoutingProcess::DesktopRoutingProcess(QObject *parent) : QObject(parent)
{
    m_status.insert("connected", false);
    // Native diagnostics are intentionally not forwarded to application logs:
    // the child emits only counters/status and sanitized configuration errors.
    m_process.setStandardErrorFile(QProcess::nullDevice());
    connect(&m_process, &QProcess::readyReadStandardOutput, this, &DesktopRoutingProcess::readOutput);
    connect(&m_process, &QProcess::finished, this, [this](int exitCode, QProcess::ExitStatus exitStatus) {
        for (const auto &id : m_health.keys()) finishHealth(id, {});
        m_status.insert("connected", false);
        if (!m_stopping && (exitCode != 0 || exitStatus != QProcess::NormalExit)) emit failed();
        if (!m_stopping) emit disconnected();
    });
    connect(qApp, &QCoreApplication::aboutToQuit, this, [this] { stop(false); });
}

bool DesktopRoutingProcess::isActive() const { return m_owned || m_process.state() != QProcess::NotRunning; }
QJsonObject DesktopRoutingProcess::status() const {
    auto result = m_status;
    const bool alive = m_process.state() == QProcess::Running;
    result.insert("runtime_id", m_runtimeId);
    result.insert("runtime_alive", alive);
    result.insert("runtime_pid", double(m_process.processId()));
    result.insert("preserves_connections", alive && m_preservesConnections);
    return result;
}
bool DesktopRoutingProcess::matchesRuntime(const QString &id) const {
    return !id.isEmpty() && id == m_runtimeId;
}
bool DesktopRoutingProcess::networkChanged(const QString &id) {
    if (!matchesRuntime(id) || m_process.state() != QProcess::Running || !m_preservesConnections
            || !m_status.value("connected").toBool() || m_stopping) return false;
    const auto bytes = QJsonDocument(QJsonObject{{"type", "network_changed"},
        {"request_id", double(++m_controlId)}}).toJson(QJsonDocument::Compact) + '\n';
    return m_process.write(bytes) == bytes.size(); // Queued, not proof of recovery.
}

bool DesktopRoutingProcess::start(const QJsonObject &profile, bool strictKillSwitch)
{
    Q_UNUSED(strictKillSwitch); // persistent strict state is owned by KillSwitch
    return startOwned(profile, nullptr);
}

bool DesktopRoutingProcess::hasNativeOwner(QProcess *owner) const
{
    return owner && m_nativeOwner == owner;
}

bool DesktopRoutingProcess::stopNative(QProcess *owner)
{
    if (!hasNativeOwner(owner)) return true;
    stop(false);
    return !isActive() && !hasNativeOwner(owner);
}

bool DesktopRoutingProcess::startNative(const QJsonObject &profile, QProcess *owner)
{
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    if (!owner || owner->state() != QProcess::Running || owner->processId() <= 0
        || profile.value("protocol").toString() != "openvpn")
        return false;
    // Never replace another transport owner's capture from an IPC request.
    if (isActive() && !hasNativeOwner(owner)) {
        // A GUI crash leaves its service-owned transport/capture alive. A new
        // native launch may have terminated that child, but the singleton still
        // owns its crash guard. Reclaim only after observed process death, and
        // through the same strict-firewall/explicit recovery path as stop.
        // Never displace a live native owner or an in-process routed session.
        if (!m_nativeOwner || m_nativeOwner->state() != QProcess::NotRunning)
            return false;
        stop(false);
        if (isActive()) return false;
    }
    return startOwned(profile, owner);
#else
    Q_UNUSED(profile);
    Q_UNUSED(owner);
    return false;
#endif
}

bool DesktopRoutingProcess::startProxy(const QJsonObject &profile, qint64 token)
{
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    if (token <= 0 || profile.value("protocol").toString() != "local-socks"
        || (isActive() && m_proxyOwnerToken != token))
        return false;
    return startOwned(profile, nullptr, token);
#else
    Q_UNUSED(profile);
    Q_UNUSED(token);
    return false;
#endif
}

bool DesktopRoutingProcess::stopProxy(qint64 token)
{
    if (token <= 0 || m_proxyOwnerToken != token) return true;
    stop(false);
    return !isActive();
}

bool DesktopRoutingProcess::startOwned(const QJsonObject &profile, QProcess *nativeOwner, qint64 proxyToken)
{
    stop(false);
    if (isActive()) return false;
    m_status = {{"connected", false}, {"deviceIpv4Address", "172.19.0.1"},
                 {"serverIpv4Gateway", "172.19.0.2"}, {"rxBytes", 0}, {"txBytes", 0}};
    m_peerPublicKey.clear();
    m_buffer.clear();
    m_runtimeId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    m_preservesConnections = false;
    m_controlId = 0;
    if (!KillSwitch::instance()->beginRoutedSession(executablePath())) return false;
    m_owned = true; // includes service firewall exceptions before spawn
    m_nativeOwner = nativeOwner;
    m_proxyOwnerToken = proxyToken;
    QStringList arguments;
    if (nativeOwner) arguments << "--native-owner-pid" << QString::number(nativeOwner->processId());
    else if (proxyToken > 0) arguments << "--native-owner-pid" << QString::number(QCoreApplication::applicationPid());
    m_process.start(executablePath(), arguments);
    if (!m_process.waitForStarted(5000)) { stop(false); return false; }
    const auto bytes = QJsonDocument(profile).toJson(QJsonDocument::Compact) + '\n';
    if (m_process.write(bytes) != bytes.size()) { stop(false); return false; }
    return true;
}

void DesktopRoutingProcess::stop(bool notify)
{
    m_stopping = true;
    m_peerPublicKey.clear();
    for (const auto &id : m_health.keys()) finishHealth(id, {});
    // Restore the existing strict firewall before the child releases its
    // capture/crash guard; a disconnect must have no unprotected interval.
    if (!KillSwitch::instance()->endRoutedSession()) {
        m_stopping = false;
        emit failed();
        return;
    }
    if (m_process.state() != QProcess::NotRunning) {
        m_process.write("stop\n");
        m_process.closeWriteChannel();
        // Graceful shutdown reverts the resolver, closes the engine/TUN, then
        // removes only owned policy state. Killing retains the fail-closed
        // blackhole and is reported as a cleanup failure by the next start.
        if (!m_process.waitForFinished(8000)) {
            m_process.kill(); m_process.waitForFinished(2000);
        }
    }
    if (m_owned || m_process.state() == QProcess::NotRunning) {
        QProcess recovery;
        recovery.setStandardErrorFile(QProcess::nullDevice());
        recovery.start(executablePath(), {"--recover"});
        const bool recovered = recovery.waitForStarted(3000) && recovery.waitForFinished(8000)
                && recovery.exitStatus() == QProcess::NormalExit && recovery.exitCode() == 0;
        // A newly restarted service has no in-memory m_owned flag, but may
        // inherit an orphan classifier. Failure must still block replacement.
        m_owned = !recovered;
    }
    m_status.insert("connected", false);
    m_nativeOwner.clear();
    m_proxyOwnerToken = 0;
    m_stopping = false;
    if (!m_owned) { m_runtimeId.clear(); m_preservesConnections = false; }
    if (notify) emit disconnected();
}

void DesktopRoutingProcess::readOutput()
{
    if (m_stopping) { m_process.readAllStandardOutput(); m_buffer.clear(); return; }
    m_buffer += m_process.readAllStandardOutput();
    if (m_buffer.size() > 65536) { stop(false); emit failed(); emit disconnected(); return; }
    int newline;
    while ((newline = m_buffer.indexOf('\n')) >= 0) {
        const auto row = QJsonDocument::fromJson(m_buffer.left(newline)).object();
        m_buffer.remove(0, newline + 1);
        const auto type = row.value("type").toString();
        if (type == "health_response") {
            const QString category = row.value("category").toString();
            const QStringList categories = {
                "invalid VPN health request", "VPN health exchange cancelled",
                "VPN health transport unavailable", "VPN health dial failed",
                "VPN health deadline failed", "VPN health write failed",
                "VPN health response failed"
            };
            if (categories.contains(category))
                qWarning().noquote() << "Tunnel health failure:" << category;
            const auto encoded = row.value("response").toString().toLatin1();
            const auto response = QByteArray::fromBase64(encoded);
            finishHealth(row.value("id").toString(),
                response.size() == 101 && response.toBase64() == encoded ? response : QByteArray{});
        } else if (type == "ready") {
            m_preservesConnections = row.value("preserves_connections").toBool();
            if (!KillSwitch::instance()->routedInterfaceReady(row.value("capture_id").toString())) {
                stop(false); emit failed(); emit disconnected(); return;
            }
        } else if (type == "status") {
            m_status = row;
            m_status.insert("date", QDateTime::currentDateTime().toString());
        } else if (type == "connected") {
            m_status.insert("connected", true);
            m_status.insert("pubkey", row.value("pubkey"));
            m_peerPublicKey = row.value("pubkey").toString();
            m_status.insert("date", QDateTime::currentDateTime().toString());
            emit connected(row.value("pubkey").toString());
        } else if (type == "error") {
            // Forward only fixed categories, never arbitrary native text/profile data.
            const auto message = row.value("message").toString();
            const QStringList categories = {
                "native TUN creation failed", "routing interface already exists",
                "systemd-resolved link configuration failed", "system resolver bus unavailable",
                "system resolver link configuration failed", "system resolver link configuration lost",
                "routing statistics unavailable", "capture policy installation failed",
                "capture reverse-path configuration failed", "native policy routing inventory unavailable",
                "native network DNS inventory unavailable",
                "native extended DNS server inventory unavailable; configure explicit DNS policies",
                "native DNS encryption setting unavailable", "native DNS domain inventory unavailable",
                "native network has an unsupported DNS routing domain",
                "corporate DNS domain has no usable native DNS server", "native DNS link inventory changed",
                "native DNS link settings unavailable", "native DNS default route unavailable",
                "native DNS link encryption setting unavailable",
                "unsupported native DNS encryption mode; configure explicit DNS policies",
                "native network DNS bus unavailable", "DNS network interface is unavailable",
                "unsupported routed desktop transport", "a numeric DNS resolver is required",
                "missing VPN transport profile", "AWG parameters require the AWG adapter",
                "VPN endpoint must be bootstrapped before OS capture", "invalid VPN endpoint port",
                "VPN allowed IPs must be a list", "domain routing requires an IPv4 default route",
                "DNS upstream is not a usable address or points at managed DNS"
            };
            QString category = categories.contains(message) ? message : "native backend failure";
            // Native resolver diagnostics contain only the D-Bus error name,
            // never its body. Preserve that bounded category through IPC.
            static const QRegularExpression resolverCategory(QStringLiteral(
                R"(\Asystem resolver link configuration (?:failed|lost) \((?:org\.[A-Za-z0-9_.]+|deadline exceeded)\)\z)"));
            if (resolverCategory.match(message).hasMatch()) category = message;
            if (message.startsWith("capture route installation failed (family ")) category = "capture route installation failed";
            if (message.startsWith("reserved routing ")) category = "reserved routing state is occupied";
            const QString stage = row.value("stage").toString();
            if (stage == "profile" || stage == "resolver" || stage == "session")
                qWarning().noquote() << "Tunnel health failure: native startup" << stage << category;
            m_status.insert("routingError", category);
            // Do not substitute the legacy backend after a routed failure.
            emit failed();
        }
    }
}

void DesktopRoutingProcess::probeHealth(QObject *owner, const QJsonObject &request,
                                       const std::function<void(QByteArray)> &complete)
{
    probeHealthBound(owner, request, complete, false);
}

void DesktopRoutingProcess::probeProxyHealth(qint64 token, QObject *owner, const QJsonObject &request,
                                            const std::function<void(QByteArray)> &complete)
{
    if (token <= 0 || token != m_proxyOwnerToken) {
        if (complete) complete({});
        return;
    }
    probeHealthBound(owner, request, complete, true);
}

void DesktopRoutingProcess::probeHealthBound(QObject *owner, const QJsonObject &request,
                                            const std::function<void(QByteArray)> &complete, bool ownerBound)
{
    const QString host = request.value("address").toString();
    const QHostAddress address(host);
    const quint32 ip = address.toIPv4Address();
    const bool privateV4 = address.protocol() == QAbstractSocket::IPv4Protocol
        && address.toString() == host
        && ((ip & 0xff000000U) == 0x0a000000U || (ip & 0xfff00000U) == 0xac100000U
            || (ip & 0xffff0000U) == 0xc0a80000U);
    const auto port = request.value("port");
    const auto encoded = request.value("request").toString().toLatin1();
    const auto packet = QByteArray::fromBase64(encoded);
    const bool peerBound = ownerBound || (!request.value("expectedPeer").toString().isEmpty()
        && request.value("expectedPeer").toString() == m_peerPublicKey);
    if (!owner || !complete)
        return;
    if (m_stopping || !m_owned || m_process.state() != QProcess::Running
        || !m_status.value("connected").toBool() || m_health.size() >= 4
        || !peerBound
        || !privateV4 || !port.isDouble() || port.toDouble() != port.toInt()
        || port.toInt() < 1 || port.toInt() > 65535
        || packet.size() != 36 || !packet.startsWith("AMZC") || packet.toBase64() != encoded) {
        qWarning() << "Tunnel health failure: service admission rejected"
                   << "stopping" << m_stopping << "owned" << m_owned
                   << "running" << (m_process.state() == QProcess::Running)
                   << "connected" << m_status.value("connected").toBool()
                   << "capacity" << (m_health.size() < 4)
                    << "peerBound" << peerBound
                   << "privateV4" << privateV4
                   << "portValid" << (port.isDouble() && port.toDouble() == port.toInt()
                       && port.toInt() > 0 && port.toInt() <= 65535)
                   << "packetValid" << (packet.size() == 36 && packet.startsWith("AMZC")
                       && packet.toBase64() == encoded);
        complete({});
        return;
    }
    const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    m_health.insert(id, {owner, complete});
    const auto bytes = QJsonDocument(QJsonObject{
        {"type", "health_probe"}, {"id", id}, {"address", host}, {"port", port},
        {"request", QString::fromLatin1(encoded)}
    }).toJson(QJsonDocument::Compact) + '\n';
    if (m_process.write(bytes) != bytes.size()) {
        finishHealth(id, {});
        return;
    }
    QTimer::singleShot(2000, this, [this, id] { finishHealth(id, {}); });
}

void DesktopRoutingProcess::finishHealth(const QString &id, const QByteArray &response)
{
    const auto found = m_health.find(id);
    if (found == m_health.end())
        return;
    const auto pending = found.value();
    m_health.erase(found);
    if (pending.owner && pending.complete)
        pending.complete(response);
}
