#include "ipcserver.h"

#include <QDateTime>
#include <QDebug>
#include <QFileInfo>
#include <QHostAddress>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QObject>
#include <QRemoteObjectHost>
#include <QRemoteObjectNode>
#include <QString>
#include <QStringList>

#include "logger.h"
#include "router.h"
#include "killswitch.h"
#include "xray.h"
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
#include "desktoproutingprocess.h"
#endif

#ifdef Q_OS_WIN
    #include "tapcontroller_win.h"
#endif


IpcServer::IpcServer(QObject *parent) : IpcInterfaceSource(parent)
{
    connect(&m_pingHelper, &PingHelper::connectionLose, this, &IpcServer::connectionLose);
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    auto routing = DesktopRoutingProcess::instance();
    connect(routing, &DesktopRoutingProcess::connected, this, [this, routing] {
        if (const auto token = routing->proxyOwnerToken(); token > 0)
            emit xrayRoutingReady(token);
    });
    const auto failed = [this, routing] {
        if (const auto token = routing->proxyOwnerToken(); token > 0)
            emit xrayRoutingFailed(token);
    };
    connect(routing, &DesktopRoutingProcess::failed, this, failed);
    connect(routing, &DesktopRoutingProcess::disconnected, this, failed);
#endif
}

int IpcServer::createPrivilegedProcess()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::createPrivilegedProcess";
#endif

    m_localpid++;

    ProcessDescriptor pd(this);
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    auto routing = DesktopRoutingProcess::instance();
    pd.ipcProcess->setNativeRoutingHandlers(
        [routing](QProcess *owner, const QJsonObject &profile) { return routing->startNative(profile, owner); },
        [routing](QProcess *owner) { return routing->stopNative(owner); });
    const QPointer<IpcServerProcess> process = pd.ipcProcess.data();
    connect(routing, &DesktopRoutingProcess::connected, pd.ipcProcess.data(), [routing, process] {
        // Binding is tested against the actual service-created QProcess, not
        // any client-supplied PID or process descriptor.
        if (process && process->ownsNativeRoutingProcess(routing->nativeOwner()))
            emit process->openVpnRoutingReady();
    });
    connect(routing, &DesktopRoutingProcess::failed, pd.ipcProcess.data(), [routing, process] {
        if (process && process->ownsNativeRoutingProcess(routing->nativeOwner()))
            emit process->openVpnRoutingFailed();
    });
    connect(routing, &DesktopRoutingProcess::disconnected, pd.ipcProcess.data(), [routing, process] {
        if (process && process->ownsNativeRoutingProcess(routing->nativeOwner()))
            emit process->openVpnRoutingFailed();
    });
#endif

    pd.localServer->setSocketOptions(QLocalServer::WorldAccessOption);

    if (!pd.localServer->listen(amnezia::getIpcProcessUrl(m_localpid))) {
        qDebug() << QString("Unable to start the server: %1.").arg(pd.localServer->errorString());
        return -1;
    }

    // Make sure any connections are handed to QtRO
    QObject::connect(pd.localServer.data(), &QLocalServer::newConnection, this, [pd]() {
        qDebug() << "IpcServer new connection";
        if (pd.serverNode) {
            pd.serverNode->addHostSideConnection(pd.localServer->nextPendingConnection());
            pd.serverNode->enableRemoting(pd.ipcProcess.data());
        }
    });

    QObject::connect(pd.serverNode.data(), &QRemoteObjectHost::error, this,
                     [pd](QRemoteObjectNode::ErrorCode errorCode) { qDebug() << "QRemoteObjectHost::error" << errorCode; });

    QObject::connect(pd.serverNode.data(), &QRemoteObjectHost::destroyed, this, [pd]() { qDebug() << "QRemoteObjectHost::destroyed"; });

    m_processes.insert(m_localpid, pd);

    return m_localpid;
}

int IpcServer::routeAddList(const QString &gw, const QStringList &ips)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::routeAddList";
#endif

    return Router::routeAddList(gw, ips);
}

bool IpcServer::clearSavedRoutes()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::clearSavedRoutes";
#endif

    return Router::clearSavedRoutes();
}

bool IpcServer::routeDeleteList(const QString &gw, const QStringList &ips)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::routeDeleteList";
#endif

    return Router::routeDeleteList(gw, ips);
}

bool IpcServer::flushDns()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::flushDns";
#endif

    return Router::flushDns();
}

void IpcServer::resetIpStack()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::resetIpStack";
#endif

    Router::resetIpStack();
}

bool IpcServer::checkAndInstallDriver()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::checkAndInstallDriver";
#endif

#ifdef Q_OS_WIN
    return TapController::checkAndSetup();
#else
    return true;
#endif
}

QStringList IpcServer::getTapList()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::getTapList";
#endif

#ifdef Q_OS_WIN
    return TapController::getTapList();
#else
    return QStringList();
#endif
}

void IpcServer::cleanUp()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::cleanUp";
#endif

    Logger::deInit();
    Logger::cleanUp();
}

void IpcServer::clearLogs()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::clearLogs";
#endif

    Logger::clearLogs(true);
}

bool IpcServer::createTun(const QString &dev, const QString &subnet)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::createTun";
#endif

    return Router::createTun(dev, subnet);
}

bool IpcServer::deleteTun(const QString &dev)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::deleteTun";
#endif

    return Router::deleteTun(dev);
}

bool IpcServer::updateResolvers(const QString &ifname, const QList<QHostAddress> &resolvers)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::updateResolvers";
#endif

    return Router::updateResolvers(ifname, resolvers);
}

bool IpcServer::restoreResolvers()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::restoreResolvers";
#endif

    return Router::restoreResolvers();
}

bool IpcServer::StartRoutingIpv6()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::StartRoutingIpv6";
#endif

    return Router::StartRoutingIpv6();
}

bool IpcServer::StopRoutingIpv6()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::StopRoutingIpv6";
#endif

    return Router::StopRoutingIpv6();
}

void IpcServer::setLogsEnabled(bool enabled)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::setLogsEnabled";
#endif

    if (enabled) {
        Logger::init(true);
    } else {
        Logger::deInit();
    }
}

bool IpcServer::startNetworkCheck(const QString& serverIpv4Gateway, const QString& deviceIpv4Address)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::startNetworkCheck";
#endif

    m_pingHelper.start(serverIpv4Gateway, deviceIpv4Address);
    return true;
}

bool IpcServer::stopNetworkCheck()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::stopNetworkCheck";
#endif

    m_pingHelper.stop();
    return true;
}

bool IpcServer::resetKillSwitchAllowedRange(QStringList ranges)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::resetKillSwitchAllowedRange";
#endif

    return KillSwitch::instance()->resetAllowedRange(ranges);
}

bool IpcServer::addKillSwitchAllowedRange(QStringList ranges)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::addKillSwitchAllowedRange";
#endif

    return KillSwitch::instance()->addAllowedRange(ranges);
}

bool IpcServer::disableAllTraffic()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::disableAllTraffic";
#endif

    return KillSwitch::instance()->disableAllTraffic();
}

bool IpcServer::enableKillSwitch(const QJsonObject &configStr, int vpnAdapterIndex)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::enableKillSwitch";
#endif

    return KillSwitch::instance()->enableKillSwitch(configStr, vpnAdapterIndex);
}

bool IpcServer::disableKillSwitch()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::disableKillSwitch";
#endif

    return KillSwitch::instance()->disableKillSwitch();
}

bool IpcServer::enablePeerTraffic(const QJsonObject &configStr)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::enablePeerTraffic";
#endif

    return KillSwitch::instance()->enablePeerTraffic(configStr);
}

bool IpcServer::refreshKillSwitch(bool enabled)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::refreshKillSwitch";
#endif

    return KillSwitch::instance()->refresh(enabled);
}

bool IpcServer::xrayStart(const QString& cfg)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::xrayStart";
#endif

    return Xray::getInstance().start(cfg) != 0;
}

bool IpcServer::xrayStop()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::xrayStop";
#endif

    return Xray::getInstance().stopAny();
}

qint64 IpcServer::xrayStartOwned(const QString& cfg)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::xrayStartOwned";
#endif

    return Xray::getInstance().start(cfg);
}

qint64 IpcServer::xrayStartRouted(const QString &cfg)
{
    return Xray::getInstance().startRouted(cfg);
}

bool IpcServer::xrayStartRouting(qint64 token, const QByteArray &bytes)
{
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    const auto socks = Xray::getInstance().routedSocks(token);
    if (socks.isEmpty() || bytes.isEmpty() || bytes.size() > 4 * 1024 * 1024) return false;
    const auto document = QJsonDocument::fromJson(bytes);
    if (!document.isObject()) return false;
    auto policy = document.object();
    const QStringList allowed = {"dns1", "sing_box_routing", "sing_box_dns_path",
                                 "sing_box_dns", "appSplitTunnelType", "splitTunnelApps"};
    for (auto it = policy.begin(); it != policy.end(); ++it)
        if (!allowed.contains(it.key())) return false;
    if (!policy.value("sing_box_routing").isObject()) return false;
    policy.insert("protocol", "local-socks");
    policy.insert("local_socks", socks);
    return DesktopRoutingProcess::instance()->startProxy(policy, token);
#else
    Q_UNUSED(token);
    Q_UNUSED(bytes);
    return false;
#endif
}

void IpcServer::xrayProbeRoutingHealth(qint64 token, quint64 generation, quint64 requestId,
                                      const QHostAddress &address, quint16 port, const QByteArray &request)
{
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    if (Xray::getInstance().routedSocks(token).isEmpty()) {
        emit xrayRoutingHealthResult(token, generation, requestId, {});
        return;
    }
    DesktopRoutingProcess::instance()->probeProxyHealth(token, this,
        QJsonObject{{"address", address.toString()}, {"port", int(port)},
                    {"request", QString::fromLatin1(request.toBase64())}},
        [this, token, generation, requestId](const QByteArray &response) {
            emit xrayRoutingHealthResult(token, generation, requestId, response);
        });
#else
    Q_UNUSED(address);
    Q_UNUSED(port);
    Q_UNUSED(request);
    emit xrayRoutingHealthResult(token, generation, requestId, {});
#endif
}

bool IpcServer::xrayStopOwned(qint64 token)
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::xrayStopOwned";
#endif

    return Xray::getInstance().stop(token);
}

qint64 IpcServer::xrayCurrentToken()
{
#ifdef MZ_DEBUG
    qDebug() << "IpcServer::xrayCurrentToken";
#endif

    return Xray::getInstance().currentToken();
}
