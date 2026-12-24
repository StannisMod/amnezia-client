#include "vpnConnection.h"

#include <QDebug>
#include <QEventLoop>
#include <QFile>
#include <QHostInfo>
#include <QJsonObject>
#include <QObject>
#include <QSharedPointer>
#include <QString>
#include <QStringList>
#include <QTimer>

#include <core/configurators/openVpnConfigurator.h>
#include <core/configurators/wireguardConfigurator.h>

#ifdef AMNEZIA_DESKTOP
    #include "core/utils/ipcClient.h"
    #include <core/protocols/wireGuardProtocol.h>
    #include <QRemoteObjectPendingCallWatcher>
#endif

#ifdef Q_OS_ANDROID
    #include "platforms/android/android_controller.h"
    #include <QThread>

#endif

#if defined(Q_OS_IOS) || defined(MACOS_NE)
    #include "platforms/ios/ios_controller.h"
#endif

#include "core/utils/networkUtilities.h"
#include "core/utils/domainRoutingConfig.h"
#include "core/utils/serverConfigUtils.h"
#include "vpnConnection.h"
#include "core/utils/splitDnsConfig.h"
#include "core/models/selfhosted/twoHopConfig.h"

using namespace ProtocolUtils;

#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
namespace {
bool usesNativeTwoHopRouting(Proto protocol)
{
    return protocol == Proto::OpenVpn || protocol == Proto::Xray || protocol == Proto::SSXray;
}
}
#endif

VpnConnection::VpnConnection(SecureServersRepository* serversRepository, SecureAppSettingsRepository* appSettingsRepository, QObject *parent)
    : QObject(parent),
      m_serversRepository(serversRepository),
      m_appSettingsRepository(appSettingsRepository),
      m_checkTimer(this),
      m_twoHopTimer(this),
      m_connectionState(Vpn::ConnectionState::Disconnected)
{
    m_twoHopClock.start();
    m_twoHopTimer.setInterval(100);
    connect(&m_twoHopTimer, &QTimer::timeout, this, &VpnConnection::advanceTwoHopCheck);
#if defined(Q_OS_IOS) || defined(MACOS_NE)
    m_checkTimer.setInterval(1000);
    connect(IosController::Instance(), &IosController::connectionStateChanged, this, &VpnConnection::setConnectionState);
    connect(IosController::Instance(), &IosController::bytesChanged, this, &VpnConnection::onBytesChanged);
#endif
}

VpnConnection::~VpnConnection()
{
    m_twoHopStopRequested = true;
    m_twoHopTimer.stop();
    m_twoHopCheck.cancel();
    m_connectionState = Vpn::Disconnecting;
    // Release protocol callbacks while the verification gate still exists,
    // rather than during later member destruction after the gate is gone.
    if (m_vpnProtocol) {
        disconnect(m_vpnProtocol.data(), nullptr, this, nullptr);
        m_vpnProtocol.clear();
    }
}

void VpnConnection::onBytesChanged(quint64 receivedBytes, quint64 sentBytes)
{
    emit bytesChanged(receivedBytes, sentBytes);
}

void VpnConnection::onKillSwitchModeChanged(bool enabled)
{
#ifdef AMNEZIA_DESKTOP
    IpcClient::withInterface([enabled](QSharedPointer<IpcInterfaceReplica> iface){
        QRemoteObjectPendingReply<bool> reply = iface->refreshKillSwitch(enabled);
        if (reply.waitForFinished() && reply.returnValue())
            qDebug() << "VpnConnection::onKillSwitchModeChanged: Killswitch refreshed";
        else
            qWarning() << "VpnConnection::onKillSwitchModeChanged: Failed to execute remote refreshKillSwitch call";
    });
#endif
}

void VpnConnection::onConnectionStateChanged(Vpn::ConnectionState state)
{
#ifdef AMNEZIA_DESKTOP
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    // The routed child owns DNS and every tracked OS entry, including rollback.
    // Legacy GUI cleanup must not reset that state or a replacement owner.
    if (m_vpnConfiguration.contains("sing_box_routing")) return;
#endif
    if (auto *wireguard = qobject_cast<WireguardProtocol *>(m_vpnProtocol.data());
            wireguard && (wireguard->usesRoutedBackend() || wireguard->runtimeWasReplaced())) return;
    if (!m_serversRepository || !m_appSettingsRepository) {
        qCritical() << "VpnConnection::onConnectionStateChanged: repositories not initialized";
        return;
    }
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    // The routed helper is the sole capture/resolver/route owner for two-hop.
    // Legacy DNS host routes can shadow its port/domain/application policy.
    if (m_twoHopRequired && m_vpnConfiguration.contains("sing_box_routing"))
        return;
#endif

    const QString defaultServerId = m_serversRepository->defaultServerId();
    DockerContainer container = DockerContainer::None;
    switch (m_serversRepository->serverKind(defaultServerId)) {
    case serverConfigUtils::ConfigType::SelfHostedAdmin: {
        const auto cfg = m_serversRepository->selfHostedAdminConfig(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::SelfHostedUser: {
        const auto cfg = m_serversRepository->selfHostedUserConfig(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::Native: {
        const auto cfg = m_serversRepository->nativeConfig(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV2:
    case serverConfigUtils::ConfigType::AmneziaFreeV3:
    case serverConfigUtils::ConfigType::ExternalPremium: {
        const auto cfg = m_serversRepository->apiV2Config(defaultServerId);
        if (cfg.has_value()) {
            container = cfg->defaultContainer;
        }
        break;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV1:
    case serverConfigUtils::ConfigType::AmneziaFreeV2:
        break;
    case serverConfigUtils::ConfigType::Invalid:
    default:
        break;
    }

    IpcClient::withInterface([&](QSharedPointer<IpcInterfaceReplica> iface) {
        switch (state) {
            case Vpn::ConnectionState::Connected: {
                iface->resetIpStack();

                auto flushDns = iface->flushDns();
                if (flushDns.waitForFinished() && flushDns.returnValue())
                    qDebug() << "VpnConnection::onConnectionStateChanged: Successfully flushed DNS";
                else
                    qWarning() << "VpnConnection::onConnectionStateChanged: Failed to flush DNS";

                if (!ContainerUtils::isAwgContainer(container) && container != DockerContainer::WireGuard) {
                    QString dns1 = m_vpnConfiguration.value(configKey::dns1).toString();
                    QString dns2 = m_vpnConfiguration.value(configKey::dns2).toString();

#ifdef Q_OS_MACOS
                    if (!m_appSettingsRepository->isSitesSplitTunnelingEnabled() || m_appSettingsRepository->routeMode() != amnezia::RouteMode::VpnAllExceptSites) {
                        iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << dns1 << dns2);
                    }
#else
                    iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << dns1 << dns2);
#endif

                    if (m_appSettingsRepository->isSitesSplitTunnelingEnabled()) {
                        iface->routeDeleteList(m_vpnProtocol->vpnGateway(), QStringList() << "0.0.0.0");
                        RouteMode routeMode = m_appSettingsRepository->routeMode();
                        if (routeMode == amnezia::RouteMode::VpnOnlyForwardSites) {
                            QTimer::singleShot(1000, m_vpnProtocol.data(),
                                               [this, routeMode]() { addSitesRoutes(m_vpnProtocol->vpnGateway(), routeMode); });
                        } else if (routeMode == amnezia::RouteMode::VpnAllExceptSites) {
                            iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << "0.0.0.0/1");
                            iface->routeAddList(m_vpnProtocol->vpnGateway(), QStringList() << "128.0.0.0/1");

                            iface->routeAddList(m_vpnProtocol->routeGateway(), QStringList() << remoteAddress());
#ifdef Q_OS_MACOS
                            iface->routeAddList(m_vpnProtocol->routeGateway(), QStringList() << dns1 << dns2);
#endif
                            addSitesRoutes(m_vpnProtocol->routeGateway(), routeMode);
                        }
                    }
                }
            } break;
            case Vpn::ConnectionState::Disconnected:
            case Vpn::ConnectionState::Error: {
                auto flushDns = iface->flushDns();
                if (flushDns.waitForFinished() && flushDns.returnValue())
                    qDebug() << "VpnConnection::onConnectionStateChanged: Successfully flushed DNS";
                else
                    qWarning() << "VpnConnection::onConnectionStateChanged: Failed to flush DNS";

                auto clearSavedRoutes = iface->clearSavedRoutes();
                if (clearSavedRoutes.waitForFinished() && clearSavedRoutes.returnValue())
                    qDebug() << "VpnConnection::onConnectionStateChanged: Successfully cleared saved routes";
                else
                    qWarning() << "VpnConnection::onConnectionStateChanged: Failed to clear saved routes";
            } break;
            default:
                break;
        }
    });
#endif

#if defined(Q_OS_IOS) || defined(MACOS_NE)
    if (state == Vpn::ConnectionState::Connected ||
        state == Vpn::ConnectionState::Connecting ||
        state == Vpn::ConnectionState::Reconnecting) {
        m_checkTimer.start();
    } else {
        m_checkTimer.stop();
    }
#endif
}

const QString &VpnConnection::remoteAddress() const
{
    return m_remoteAddress;
}

void VpnConnection::setRepositories(SecureServersRepository* serversRepository, SecureAppSettingsRepository* appSettingsRepository)
{
    m_serversRepository = serversRepository;
    m_appSettingsRepository = appSettingsRepository;
}

void VpnConnection::addSitesRoutes(const QString &gw, amnezia::RouteMode mode)
{
#ifdef AMNEZIA_DESKTOP
    if (!m_appSettingsRepository) {
        qCritical() << "VpnConnection::addSitesRoutes: repositories not initialized";
        return;
    }

    QStringList ips;
    QStringList sites;
    const QVariantMap &m = m_appSettingsRepository->vpnSites(mode);
    for (auto i = m.constBegin(); i != m.constEnd(); ++i) {
        if (NetworkUtilities::checkIpSubnetFormat(i.key())) {
            ips.append(i.key());
        } else {
            const QStringList siteIps = SecureAppSettingsRepository::siteIpList(i.value());
            for (const QString &ip : siteIps) {
                if (NetworkUtilities::checkIpSubnetFormat(ip)) {
                    ips.append(ip);
                }
            }
            sites.append(i.key());
        }
    }
    ips.removeDuplicates();

    IpcClient::withInterface([&](QSharedPointer<IpcInterfaceReplica> iface) {
        iface->routeAddList(gw, ips);
    });

    auto remainingLookups = QSharedPointer<int>::create(sites.size());
    auto needFlush = QSharedPointer<bool>::create(false);

    // re-resolve domains
    for (const QString &site : sites) {
        const auto &cbResolv = [this, site, gw, mode, ips, remainingLookups, needFlush](const QHostInfo &hostInfo) {
            QStringList resolvedIps;
            for (const QHostAddress &addr : hostInfo.addresses()) {
                if (addr.protocol() == QAbstractSocket::NetworkLayerProtocol::IPv4Protocol) {
                    resolvedIps.append(addr.toString());
                }
            }
            resolvedIps.removeDuplicates();
            qDebug() << "[SplitTunneling] addSitesRoutes resolved" << site << "->" << resolvedIps;

            QStringList newIps;
            for (const QString &ip : resolvedIps) {
                if (!ips.contains(ip)) {
                    IpcClient::withInterface([gw, ip](QSharedPointer<IpcInterfaceReplica> iface) {
                        iface->routeAddList(gw, QStringList() << ip);
                    });
                    newIps.append(ip);
                }
            }

            if (!newIps.isEmpty()) {
                m_appSettingsRepository->addVpnSite(mode, site, newIps);
                *needFlush = true;
            }

            if (--(*remainingLookups) > 0)
                return;

            if (!*needFlush)
                return;

            // Async flush: never waitForFinished() here — that re-enters the event loop and
            // can re-enter this QHostInfo callback until the stack overflows (0xc00000fd).
            IpcClient::withInterface([this](QSharedPointer<IpcInterfaceReplica> iface) {
                QRemoteObjectPendingReply<bool> reply = iface->flushDns();
                auto *watcher = new QRemoteObjectPendingCallWatcher(reply, this);
                QObject::connect(watcher, &QRemoteObjectPendingCallWatcher::finished, this,
                        [](QRemoteObjectPendingCallWatcher *call) {
                            if (call->error() != QRemoteObjectPendingCall::NoError
                                || !call->returnValue().toBool()) {
                                qWarning() << "VpnConnection::addSitesRoutes: Failed to flush DNS";
                            }
                            call->deleteLater();
                        });
            });
        };
        QHostInfo::lookupHost(site, this, cbResolv);
    }
#endif
}

QSharedPointer<VpnProtocol> VpnConnection::vpnProtocol() const
{
    return m_vpnProtocol;
}

void VpnConnection::disconnectSlots()
{
    if (m_vpnProtocol) {
        m_vpnProtocol->disconnect();
    }
}

ErrorCode VpnConnection::lastError() const
{
    if (m_twoHopError != ErrorCode::NoError)
        return m_twoHopError;
#ifdef Q_OS_ANDROID
    return ErrorCode::AndroidError;
#endif

    if (m_vpnProtocol.isNull()) {
        return ErrorCode::InternalError;
    }

    return m_vpnProtocol.data()->lastError();
}

Vpn::ConnectionState VpnConnection::connectionState() const
{
    return m_connectionState;
}

void VpnConnection::connectToVpn(const QString &serverId, DockerContainer container, const QJsonObject &vpnConfiguration)
{
    if (!m_appSettingsRepository || !m_serversRepository) {
        qCritical() << "VpnConnection::connectToVpn: repositories not initialized";
        setConnectionState(Vpn::ConnectionState::Error);
        return;
    }
    m_serviceErrorDetail.clear();

    qDebug() << QString("Trying to connect to VPN, server id is %1, container is %2, route mode is")
                        .arg(serverId)
                        .arg(ContainerUtils::containerToString(container))
             << m_appSettingsRepository->routeMode();

#if defined(Q_OS_WIN) || (defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID))
    // These desktop app modes require the flow engine. Never silently start a
    // legacy backend that cannot enforce the saved application scope.
    bool nativeTwoHopRouting = false;
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    const auto twoHopProtocol = ProtocolUtils::protoFromString(vpnConfiguration.value(configKey::vpnProto).toString());
    nativeTwoHopRouting = !vpnConfiguration.value(TwoHopHealthEndpoint::metadataKey).isUndefined()
        && usesNativeTwoHopRouting(twoHopProtocol);
#endif
    const bool routedSession = nativeTwoHopRouting || ((m_appSettingsRepository->isSingBoxRoutingEnabled()
        || !vpnConfiguration.value(TwoHopHealthEndpoint::metadataKey).isUndefined())
        && ProtocolUtils::supportsDomainRouting(ProtocolUtils::protoFromString(vpnConfiguration.value(configKey::vpnProto).toString())));
    if (m_appSettingsRepository->isAppsSplitTunnelingEnabled() && !routedSession
        && !m_appSettingsRepository->vpnApps(m_appSettingsRepository->appsRouteMode()).isEmpty()
        && (m_appSettingsRepository->appsRouteMode() == AppsRouteMode::VpnOnlyForwardApps
#ifndef Q_OS_WIN
            || m_appSettingsRepository->appsRouteMode() != AppsRouteMode::VpnAllApps
#endif
            )) {
        setConnectionState(Vpn::ConnectionState::Error);
        emit vpnProtocolError(ErrorCode::NotSupportedOnThisPlatform);
        return;
    }
#endif

    const Proto transport = ProtocolUtils::protoFromString(vpnConfiguration.value(configKey::vpnProto).toString());
    // AWG/WireGuard owns asynchronous endpoint resolution before activation.
    // remoteAddress is used below only by the non-WireGuard legacy route path.
    m_remoteAddress = (transport == Proto::Awg || transport == Proto::WireGuard)
        ? vpnConfiguration.value(configKey::hostName).toString()
        : NetworkUtilities::getIPAddress(vpnConfiguration.value(configKey::hostName).toString());
    setConnectionState(Vpn::ConnectionState::Connecting);

    const bool previousTwoHop = m_twoHopRequired;
    m_vpnConfiguration = vpnConfiguration;

#ifdef AMNEZIA_DESKTOP
    if (m_vpnProtocol) {
        disconnect(m_vpnProtocol.data(), &VpnProtocol::protocolError, this, &VpnConnection::vpnProtocolError);
        m_vpnProtocol->stop();
        m_vpnProtocol.reset();
    }
    appendKillSwitchConfig();
#endif

    if (!beginTwoHopCheck(vpnConfiguration, container))
        return;
    if (previousTwoHop || m_twoHopRequired)
        setConnectionState(Vpn::Connecting);

    appendSplitTunnelingConfig();

#if !defined(Q_OS_ANDROID) && !defined(Q_OS_IOS) && !defined(MACOS_NE)
    m_vpnProtocol.reset(VpnProtocol::factory(container, m_vpnConfiguration));
    if (!m_vpnProtocol) {
        setConnectionState(Vpn::ConnectionState::Error);
        return;
    }
    m_vpnProtocol->prepare();
#elif defined Q_OS_ANDROID
    androidVpnProtocol = createDefaultAndroidVpnProtocol();
    createAndroidConnections();

    m_vpnProtocol.reset(androidVpnProtocol);
#elif defined Q_OS_IOS || defined(MACOS_NE)
    // No raw GUI-socket fallback: the NE provider cannot echo the health
    // probe through its packet-flow transport, so client-side verification
    // is skipped there. The exit gateway still enforces readiness.
    if (m_twoHopRequired)
        m_twoHopProbeSkipped = true;
    Proto proto = ContainerUtils::defaultProtocol(container);
    IosController::Instance()->connectVpn(proto, m_vpnConfiguration);
    connect(&m_checkTimer, &QTimer::timeout, IosController::Instance(), &IosController::checkStatus);
    return;
#endif

    createProtocolConnections();

    evaluateTwoHopProbeSupport();

    if (ErrorCode err = m_vpnProtocol->start(); err != ErrorCode::NoError) {
        setConnectionState(Vpn::ConnectionState::Error);
        emit vpnProtocolError(err);
    }
}

void VpnConnection::createProtocolConnections()
{
    connect(m_vpnProtocol.data(), &VpnProtocol::protocolError, this, &VpnConnection::vpnProtocolError);
    connect(m_vpnProtocol.data(), &VpnProtocol::connectionStateChanged, this, &VpnConnection::setConnectionState);
    connect(m_vpnProtocol.data(), &VpnProtocol::tunnelHealthProbeFinished, this,
            [this](quint64 generation, quint64 requestId, const QByteArray &response) {
        if (m_twoHopRequired && !m_twoHopStopRequested
            && m_twoHopCheck.receive(generation, requestId, response, m_twoHopClock.elapsed()))
            publishTwoHopState();
    });
    connect(m_vpnProtocol.data(), SIGNAL(bytesChanged(quint64, quint64)), this, SLOT(onBytesChanged(quint64, quint64)));

#ifdef AMNEZIA_DESKTOP
    IpcClient::withInterface([this](QSharedPointer<IpcInterfaceReplica> rep) {
        connect(rep.data(), &IpcInterfaceReplica::networkChanged, this, &VpnConnection::reconnectToVpn, Qt::QueuedConnection);
        connect(rep.data(), &IpcInterfaceReplica::wakeup, this, &VpnConnection::reconnectToVpn, Qt::QueuedConnection);
    });
#endif
}

void VpnConnection::appendKillSwitchConfig()
{
    if (!m_appSettingsRepository) {
        qCritical() << "VpnConnection::appendKillSwitchConfig: repositories not initialized";
        return;
    }

    m_vpnConfiguration.insert(configKey::killSwitchOption, QVariant(m_appSettingsRepository->isKillSwitchEnabled()).toString());
    m_vpnConfiguration.insert(configKey::allowedDnsServers, QVariant(m_appSettingsRepository->getAllowedDnsServers()).toJsonValue());
}

void VpnConnection::appendSplitTunnelingConfig()
{
    if (!m_appSettingsRepository) {
        qCritical() << "VpnConnection::appendSplitTunnelingConfig: repositories not initialized";
        return;
    }

    bool allowSiteBasedSplitTunneling = true;

    // this block is for old native configs and for old self-hosted configs
    auto protocolName = m_vpnConfiguration.value(configKey::vpnProto).toString();
    if (protocolName == ProtocolUtils::protoToString(Proto::Awg) || protocolName == ProtocolUtils::protoToString(Proto::WireGuard)) {
        allowSiteBasedSplitTunneling = false;
        auto configData = m_vpnConfiguration.value(protocolName + "_config_data").toObject();
        if (configData.value(configKey::allowedIps).isString()) {
            QJsonArray allowedIpsJsonArray = QJsonArray::fromStringList(configData.value(configKey::allowedIps).toString().split(", "));
            configData.insert(configKey::allowedIps, allowedIpsJsonArray);
            m_vpnConfiguration.insert(protocolName + "_config_data", configData);
        } else if (configData.value(configKey::allowedIps).isUndefined()) {
            auto nativeConfig = configData.value(configKey::config).toString();
            auto nativeConfigLines = nativeConfig.split("\n");
            for (auto &line : nativeConfigLines) {
                auto allowedIpsString = line.split("=", Qt::KeepEmptyParts);
                if (allowedIpsString.size() >= 2 && allowedIpsString.first().trimmed() == QStringLiteral("AllowedIPs")) {
                    QJsonArray allowedIpsJsonArray;
                    const QString allowedIps = allowedIpsString.mid(1).join(QStringLiteral("=")).trimmed();
                    for (const QString &allowedIp : allowedIps.split(",", Qt::SkipEmptyParts)) {
                        allowedIpsJsonArray.append(allowedIp.trimmed());
                    }
                    configData.insert(configKey::allowedIps, allowedIpsJsonArray);
                    m_vpnConfiguration.insert(protocolName + "_config_data", configData);
                    break;
                }
            }
        }

        if (configData.value(configKey::persistentKeepAlive).isUndefined()) {
            auto nativeConfig = configData.value(configKey::config).toString();
            auto nativeConfigLines = nativeConfig.split("\n");
            for (auto &line : nativeConfigLines) {
                auto persistentKeepaliveString = line.split("=", Qt::KeepEmptyParts);
                if (persistentKeepaliveString.size() >= 2
                        && persistentKeepaliveString.first().trimmed() == QStringLiteral("PersistentKeepalive")) {
                    configData.insert(configKey::persistentKeepAlive,
                                      persistentKeepaliveString.mid(1).join(QStringLiteral("=")).trimmed());
                    m_vpnConfiguration.insert(protocolName + "_config_data", configData);
                    break;
                }
            }
        }

        QJsonArray allowedIpsJsonArray = configData.value(configKey::allowedIps).toArray();
        if (allowedIpsJsonArray.contains("0.0.0.0/0") && allowedIpsJsonArray.contains("::/0")) {
            allowSiteBasedSplitTunneling = true;
        }
    }

    amnezia::RouteMode routeMode = amnezia::RouteMode::VpnAllSites;
    QJsonArray sitesJsonArray;
    if (m_appSettingsRepository->isSitesSplitTunnelingEnabled()) {
        routeMode = m_appSettingsRepository->routeMode();

        if (allowSiteBasedSplitTunneling) {
            QStringList sites;
            const QVariantMap &m = m_appSettingsRepository->vpnSites(routeMode);
            for (auto i = m.constBegin(); i != m.constEnd(); ++i) {
                if (NetworkUtilities::checkIpSubnetFormat(i.key())) {
                    sites.append(i.key());
                } else {
                    const QStringList siteIps = SecureAppSettingsRepository::siteIpList(i.value());
                    for (const QString &ip : siteIps) {
                        if (NetworkUtilities::checkIpSubnetFormat(ip)) {
                            sites.append(ip);
                        }
                    }
                }
            }
            sites.removeDuplicates();
            for (const auto &site : sites) {
                sitesJsonArray.append(site);
            }

            if (sitesJsonArray.isEmpty()) {
                routeMode = amnezia::RouteMode::VpnAllSites;
            } else if (routeMode == amnezia::RouteMode::VpnOnlyForwardSites) {
                // Allow traffic to Amnezia DNS
                sitesJsonArray.append(m_vpnConfiguration.value(configKey::dns1).toString());
                sitesJsonArray.append(m_vpnConfiguration.value(configKey::dns2).toString());
            }
        }
    }

    m_vpnConfiguration.insert(configKey::splitTunnelType, routeMode);
    m_vpnConfiguration.insert(configKey::splitTunnelSites, sitesJsonArray);

#if defined(Q_OS_ANDROID) || defined(Q_OS_IOS) || defined(Q_OS_LINUX) || defined(Q_OS_WIN)
    bool requireRoutedHealth = false;
#if defined(Q_OS_WIN) || (defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID))
    requireRoutedHealth = m_twoHopRequired;
#endif
    bool nativeTwoHopRouting = false;
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    const auto twoHopProtocol = ProtocolUtils::protoFromString(protocolName);
    nativeTwoHopRouting = m_twoHopRequired && usesNativeTwoHopRouting(twoHopProtocol);
#endif
    if (nativeTwoHopRouting || ((m_appSettingsRepository->isSingBoxRoutingEnabled() || requireRoutedHealth)
            && ProtocolUtils::supportsDomainRouting(ProtocolUtils::protoFromString(protocolName)))) {
        m_vpnConfiguration.insert("sing_box_routing", m_appSettingsRepository->isSitesSplitTunnelingEnabled()
            ? m_appSettingsRepository->domainRoutingConfig()
            : QJsonObject{{"version", 1}, {"default", "vpn"}, {"rules", QJsonArray()}});
        m_vpnConfiguration.insert("sing_box_dns_path", "vpn");
        // Derive every routed session from the effective Amnezia DNS choice.
        // Saved per-domain DNS overrides must never bypass the site's route.
        m_vpnConfiguration.insert("sing_box_dns", amnezia::dns::forSiteRoutes(
            m_vpnConfiguration.value("sing_box_routing").toObject(),
            m_vpnConfiguration.value(configKey::dns1).toString()));
        // Only the flow engine applies destinations. The OS captures all flows
        // selected by the existing per-application VPN scope.
        m_vpnConfiguration.insert(configKey::splitTunnelType, amnezia::RouteMode::VpnAllSites);
        m_vpnConfiguration.insert(configKey::splitTunnelSites, QJsonArray());
    } else {
        m_vpnConfiguration.remove("sing_box_routing");
        m_vpnConfiguration.remove("sing_box_dns_path");
        m_vpnConfiguration.remove("sing_box_dns");
    }
#endif

    amnezia::AppsRouteMode appsRouteMode = amnezia::AppsRouteMode::VpnAllApps;
    QJsonArray appsJsonArray;
    if (m_appSettingsRepository->isAppsSplitTunnelingEnabled()) {
        appsRouteMode = m_appSettingsRepository->appsRouteMode();

        auto apps = m_appSettingsRepository->vpnApps(appsRouteMode);
        for (const auto &app : apps) {
            appsJsonArray.append(app.appPath.isEmpty() ? app.packageName : app.appPath);
        }

        if (appsJsonArray.isEmpty()) {
            appsRouteMode = amnezia::AppsRouteMode::VpnAllApps;
        }
    }

    m_vpnConfiguration.insert(configKey::appSplitTunnelType, appsRouteMode);
    m_vpnConfiguration.insert(configKey::splitTunnelApps, appsJsonArray);
#ifdef Q_OS_ANDROID
    m_vpnConfiguration.remove("android_app_routing");
    if (appsRouteMode == amnezia::AppsRouteMode::VpnOnlyForwardApps
        && (protocolName == ProtocolUtils::protoToString(Proto::Awg)
            || protocolName == ProtocolUtils::protoToString(Proto::WireGuard))) {
        const auto appPolicy = m_appSettingsRepository->androidAppRoutingPolicy();
        if (!appPolicy.isEmpty()) m_vpnConfiguration.insert("android_app_routing", appPolicy);
    }
#endif

    qDebug() << QString("Site split tunneling is %1, route mode is %2")
                        .arg(m_appSettingsRepository->isSitesSplitTunnelingEnabled() ? "enabled" : "disabled")
                        .arg(routeMode);
    qDebug() << QString("App split tunneling is %1, route mode is %2")
                        .arg(m_appSettingsRepository->isAppsSplitTunnelingEnabled() ? "enabled" : "disabled")
                        .arg(appsRouteMode);
}

#ifdef Q_OS_ANDROID
void VpnConnection::restoreConnection()
{
    createAndroidConnections();

    m_vpnProtocol.reset(androidVpnProtocol);

    createProtocolConnections();
}

void VpnConnection::createAndroidConnections()
{
    androidVpnProtocol = createDefaultAndroidVpnProtocol();

    connect(AndroidController::instance(), &AndroidController::connectionStateChanged, androidVpnProtocol,
            &AndroidVpnProtocol::setConnectionState);
    connect(AndroidController::instance(), &AndroidController::statisticsUpdated, androidVpnProtocol,
            &AndroidVpnProtocol::setBytesChanged);
    // This function runs per connection attempt on a fresh protocol object,
    // while this object persists: keep exactly one detail relay attached.
    disconnect(m_serviceErrorConnection);
    m_serviceErrorConnection = connect(AndroidController::instance(), &AndroidController::serviceError, this,
            [this](const QString &message) { m_serviceErrorDetail = message; }, Qt::QueuedConnection);
}

AndroidVpnProtocol *VpnConnection::createDefaultAndroidVpnProtocol()
{
    return new AndroidVpnProtocol(m_vpnConfiguration);
}
#endif

QString VpnConnection::bytesPerSecToText(quint64 bytes)
{
    double mbps = bytes * 8 / 1e6;
    return QString("%1 %2").arg(QString::number(mbps, 'f', 2)).arg(tr("Mbps")); // Mbit/s
}

void VpnConnection::reconnectToVpn() {
    if (m_vpnProtocol.isNull())
        return;

#ifdef AMNEZIA_DESKTOP
    if (auto *wireguard = qobject_cast<WireguardProtocol *>(m_vpnProtocol.data());
            wireguard && wireguard->preservesConnectionState()) {
        wireguard->reconnect();
        return;
    }
#endif

    if (m_connectionState != Vpn::ConnectionState::Connected) {
        qWarning() << QString("Reconnect triggered on %1 during inappropriate state: %2; ignoring slot")
                              .arg(QMetaEnum::fromType<Vpn::ConnectionState>().valueToKey(m_connectionState));
        return;
    }

    qDebug() << "Reconnect triggered. Reconnecting to the server";

    setConnectionState(Vpn::ConnectionState::Reconnecting);

#ifdef AMNEZIA_DESKTOP
    if (auto *wireguard = qobject_cast<WireguardProtocol *>(m_vpnProtocol.data())) {
        wireguard->reconnect();
        return;
    }
#endif
    m_vpnProtocol->stop();
    if (ErrorCode err = m_vpnProtocol->start(); err != ErrorCode::NoError) {
        setConnectionState(Vpn::ConnectionState::Error);
        emit vpnProtocolError(err);
    }
}

void VpnConnection::disconnectFromVpn()
{
    if (m_twoHopRequired) {
        m_twoHopStopRequested = true;
        m_twoHopTimer.stop();
        m_twoHopCheck.cancel();
        // An explicit stop owns the teardown transition. The stop latch still
        // rejects late Connected, but a prior verification error must not mask
        // the service's real Disconnected acknowledgement forever.
        m_twoHopError = ErrorCode::NoError;
    }
#if defined(Q_OS_IOS) || defined(MACOS_NE)
    // iOS/macOS NE use IosController directly; m_vpnProtocol is not set there.
    IosController::Instance()->disconnectVpn();
    disconnect(&m_checkTimer, &QTimer::timeout, IosController::Instance(), &IosController::checkStatus);
#endif

    if (m_vpnProtocol.isNull()) {
        setConnectionState(Vpn::ConnectionState::Disconnected);
        return;
    }

    setConnectionState(Vpn::ConnectionState::Disconnecting);

#ifdef Q_OS_ANDROID
    auto *const connection = new QMetaObject::Connection;
    *connection = connect(AndroidController::instance(), &AndroidController::vpnStateChanged, this,
                          [this, connection](AndroidController::ConnectionState state) {
                              if (state == AndroidController::ConnectionState::DISCONNECTED) {
                                  setConnectionState(Vpn::ConnectionState::Disconnected);
                                  disconnect(*connection);
                                  delete connection;
                              }
                          });
#endif

#ifdef AMNEZIA_DESKTOP
    // Domain endpoints stop asynchronously: the service must acknowledge real
    // teardown before the protocol/socket owner can be released. Use queued
    // completion so neither a synchronous stop nor an error destroys a signal
    // sender while its own stop/notification stack is still running.
    auto *waiter = new QObject(this);
    const auto expected = m_vpnProtocol.toWeakRef();
    const auto finished = [this, waiter, expected] {
        const auto stopped = expected.toStrongRef();
        if (stopped && m_vpnProtocol == stopped) m_vpnProtocol.clear();
        waiter->deleteLater();
    };
    connect(m_vpnProtocol.data(), &VpnProtocol::connectionStateChanged, waiter,
            [finished](Vpn::ConnectionState state) {
                if (state == Vpn::Disconnected || state == Vpn::Error) finished();
            }, Qt::QueuedConnection);
    connect(m_vpnProtocol.data(), &VpnProtocol::protocolError, waiter,
            [finished](ErrorCode) { finished(); }, Qt::QueuedConnection);
    m_vpnProtocol->stop();
    // Some protocols are already stopped and emit no state transition.
    if (m_vpnProtocol && (m_vpnProtocol->connectionState() == Vpn::Disconnected
                          || m_vpnProtocol->connectionState() == Vpn::Error))
        QTimer::singleShot(0, waiter, finished);
    return;
#else
    m_vpnProtocol->stop();
#endif

#if !defined(Q_OS_ANDROID) && !defined(AMNEZIA_DESKTOP)
    m_vpnProtocol->deleteLater();
#endif

    m_vpnProtocol = nullptr;
}

void VpnConnection::setConnectionState(Vpn::ConnectionState state) {
    if (m_twoHopRequired && m_twoHopStopRequested
        && (state == Vpn::Connecting || state == Vpn::Reconnecting || state == Vpn::Connected))
        return; // Late management/backend recovery cannot override explicit teardown.
    if (m_twoHopRequired && state == Vpn::Connected
        && (m_twoHopStopRequested || m_twoHopError != ErrorCode::NoError))
        return;
    onConnectionStateChanged(state);

    if (m_twoHopRequired) {
        if (state == Vpn::Connected) {
            if (m_twoHopStopRequested || m_twoHopError != ErrorCode::NoError)
                return;
            m_twoHopCheck.transportReady(m_twoHopClock.elapsed());
            if (m_twoHopProbeSkipped) {
                // Probe-unsupported backends (Android's service transport,
                // the iOS packet flow) were promised verification-free
                // connection: the transport session is up and the exit
                // gateway still enforces chain readiness. Publishing that
                // transport state here is the documented skip behavior;
                // swallowing it stalls the UI in Connecting forever while
                // the tunnel passes traffic.
                m_connectionState = state;
                emit connectionStateChanged(state);
                return;
            }
            advanceTwoHopCheck();
            return; // Only a fresh authenticated exit reply publishes Connected.
        }
        if (state == Vpn::Disconnected && m_connectionState == Vpn::Reconnecting
            && !m_twoHopStopRequested && m_twoHopError == ErrorCode::NoError) {
            m_twoHopCheck.transportLost(m_twoHopClock.elapsed());
        } else if (state == Vpn::Disconnected || state == Vpn::Error) {
            m_twoHopTimer.stop();
            m_twoHopCheck.cancel();
        } else if (state == Vpn::Connecting || state == Vpn::Reconnecting) {
            m_twoHopCheck.transportLost(m_twoHopClock.elapsed());
        }
        if (m_twoHopError != ErrorCode::NoError)
            state = Vpn::Error;
    }

    if (state == Vpn::Disconnected && m_connectionState == Vpn::Reconnecting
        && !(m_twoHopRequired && m_twoHopStopRequested))
        return;

    m_connectionState = state;
    emit connectionStateChanged(state);
}

bool VpnConnection::beginTwoHopCheck(const QJsonObject &configuration, DockerContainer container)
{
    m_twoHopTimer.stop();
    m_twoHopCheck.cancel();
    m_twoHopError = ErrorCode::NoError;
    m_twoHopStopRequested = false;
    const QJsonValue metadata = configuration.value(TwoHopHealthEndpoint::metadataKey);
    m_twoHopRequired = !metadata.isUndefined();
    if (!m_twoHopRequired)
        return true;
    const auto endpoint = metadata.isObject()
        ? TwoHopHealthEndpoint::fromJson(metadata.toObject()) : std::nullopt;
    if (!endpoint || !TwoHopConfig::supports(container)
        || !m_twoHopCheck.start(*endpoint, m_twoHopClock.elapsed())) {
        m_twoHopError = ErrorCode::TwoHopHealthConfigInvalid;
        setConnectionState(Vpn::Error);
        emit vpnProtocolError(m_twoHopError);
        return false;
    }
    m_twoHopTimer.start();
    return true;
}

void VpnConnection::evaluateTwoHopProbeSupport()
{
    m_twoHopProbeSkipped = false;
    if (m_twoHopRequired && m_vpnProtocol && !m_vpnProtocol->supportsTunnelHealthProbe()) {
        // This backend (e.g. Android's service transport) cannot echo the
        // health probe through its tunnel: connect without client-side
        // verification instead of failing. The exit gateway still enforces
        // readiness; the app only loses proof of the tunnel path here.
        qInfo() << "Two-hop: tunnel health probe unsupported on this backend; verification skipped";
        m_twoHopProbeSkipped = true;
    }
}

void VpnConnection::advanceTwoHopCheck()
{
    if (!m_twoHopRequired || m_twoHopStopRequested || m_twoHopError != ErrorCode::NoError
        || m_twoHopProbeSkipped)
        return;
    const auto probe = m_twoHopCheck.poll(m_twoHopClock.elapsed());
    if (m_twoHopCheck.state() == TwoHopConnectionCheck::State::Failed) {
        failTwoHopCheck(ErrorCode::TwoHopHealthCheckFailed);
        return;
    }
    publishTwoHopState();
    if (!probe)
        return;
    if (!m_vpnProtocol || !m_vpnProtocol->supportsTunnelHealthProbe()) {
        failTwoHopCheck(ErrorCode::TwoHopHealthProbeUnsupported);
        return;
    }
    m_vpnProtocol->requestTunnelHealthProbe(probe->generation, probe->id,
        QHostAddress(probe->endpoint.address), static_cast<quint16>(probe->endpoint.port), probe->packet);
}

void VpnConnection::publishTwoHopState()
{
    if (!m_twoHopRequired || m_twoHopStopRequested || m_twoHopError != ErrorCode::NoError
        || m_twoHopProbeSkipped)
        return;
    Vpn::ConnectionState state;
    switch (m_twoHopCheck.state()) {
    case TwoHopConnectionCheck::State::Connected:
        if (!m_twoHopCheck.connected(m_twoHopClock.elapsed()))
            return;
        state = Vpn::Connected;
        break;
    case TwoHopConnectionCheck::State::Checking: state = Vpn::Connecting; break;
    case TwoHopConnectionCheck::State::Recovering: state = Vpn::Reconnecting; break;
    default: return;
    }
    if (m_connectionState != state) {
        m_connectionState = state;
        emit connectionStateChanged(state);
    }
}

void VpnConnection::failTwoHopCheck(ErrorCode error)
{
    if (m_twoHopStopRequested || m_twoHopError != ErrorCode::NoError)
        return;
    m_twoHopError = error;
    // A verification timeout is not an explicit user disconnect. Keep the
    // service-owned capture policy alive: tearing it down here returns selected
    // traffic to the machine's default DIRECT route after the failure deadline.
    // The error remains latched; only explicit disconnect/reconnect may release
    // this session, and a late backend Connected cannot override it.
    m_twoHopTimer.stop();
    m_twoHopCheck.cancel();
    m_connectionState = Vpn::Error;
    emit connectionStateChanged(Vpn::Error);
    emit vpnProtocolError(error);
}
