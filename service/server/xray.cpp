#include "xray.h"
#include "core/utils/networkUtilities.h"
#ifdef Q_OS_MAC
#include "router_mac.h"
#endif

#include <QDebug>
#include <QNetworkInterface>
#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonArray>
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
#include "desktoproutingprocess.h"
#endif
#include <amnezia_xray.h>
#include <qdebug.h>

#ifdef Q_OS_DARWIN
    #include <arpa/inet.h>
    #include <cerrno>
    #include <cstddef>
    #include <cstdint>
    #include <cstring>
    #include <ifaddrs.h>
    #include <net/if.h>
    #include <netinet/in.h>
    #include <netinet/ip.h>
    #include <sys/socket.h>
#endif
#ifdef Q_OS_WIN
    #include <winsock2.h>
    #include <ws2tcpip.h>
#endif
#ifdef Q_OS_LINUX
    #include <sys/socket.h>
    #include "xray_defs.h"
#endif

qint64 Xray::start(const QString &cfg)
{
    if (m_currentToken != 0) {
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
        if (!DesktopRoutingProcess::instance()->stopProxy(m_currentToken)) return 0;
#endif
        qDebug() << "Xray::start() engine is busy (token" << m_currentToken << "), stopping it for the new owner";
        stopXray();
        m_currentToken = 0;
    }
    m_routedSocks = {};

    if (!startXray(cfg)) {
        return 0;
    }

    m_currentToken = ++m_lastToken;
    qDebug() << "Xray::start() engine started, owner token" << m_currentToken;
    return m_currentToken;
}

qint64 Xray::startRouted(const QString &cfg)
{
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    auto document = QJsonDocument::fromJson(cfg.toUtf8());
    if (!document.isObject()) return 0;
    auto config = document.object();
    auto inbounds = config.value("inbounds").toArray();
    auto outbounds = config.value("outbounds").toArray();
    if (inbounds.size() != 1 || outbounds.size() != 1) return 0;
    const auto inbound = inbounds.first().toObject();
    const auto settings = inbound.value("settings").toObject();
    const auto accounts = settings.value("accounts").toArray();
    const int port = inbound.value("port").toInt();
    if (inbound.value("listen").toString() != "127.0.0.1"
        || inbound.value("protocol").toString() != "socks"
        || settings.value("auth").toString() != "password" || accounts.size() != 1
        || port < 1 || port > 65535) return 0;
    const auto account = accounts.first().toObject();
    const auto user = account.value("user").toString();
    const auto password = account.value("pass").toString();
    if (user.isEmpty() || user.toUtf8().size() > 255 || password.isEmpty() || password.toUtf8().size() > 255)
        return 0;
    auto outbound = outbounds.first().toObject();
    if (outbound.value("protocol").toString() != "shadowsocks"
        && outbound.value("protocol").toString() != "vless") return 0;
    auto stream = outbound.value("streamSettings").toObject();
    auto socket = stream.value("sockopt").toObject();
    // The service fixes encrypted outer-socket protection, never profile JSON.
    socket.insert("mark", 1073741824);
    stream.insert("sockopt", socket);
    outbound.insert("streamSettings", stream);
    outbounds[0] = outbound;
    config.insert("outbounds", outbounds);
    const auto token = start(QString::fromUtf8(QJsonDocument(config).toJson(QJsonDocument::Compact)));
    if (token > 0)
        m_routedSocks = {{"port", port}, {"username", user}, {"password", password}};
    return token;
#else
    Q_UNUSED(cfg);
    return 0;
#endif
}

QJsonObject Xray::routedSocks(qint64 token) const
{
    return token > 0 && token == m_currentToken ? m_routedSocks : QJsonObject{};
}

bool Xray::stop(qint64 token)
{
    if (m_currentToken == 0) {
        return true;
    }

    if (token == 0 || token != m_currentToken) {
        qDebug() << "Xray::stop() stale owner token" << token << "(current" << m_currentToken << "), ignoring";
        return true;
    }

#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    if (!DesktopRoutingProcess::instance()->stopProxy(token)) return false;
#endif
    m_currentToken = 0;
    m_routedSocks = {};
    return stopXray();
}

bool Xray::stopAny()
{
    if (m_currentToken == 0) {
        return true;
    }

#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    if (!DesktopRoutingProcess::instance()->stopProxy(m_currentToken)) return false;
#endif
    m_currentToken = 0;
    m_routedSocks = {};
    return stopXray();
}

qint64 Xray::currentToken() const
{
    return m_currentToken;
}

bool Xray::startXray(const QString &cfg)
{
    qDebug() << "Xray::startXray()";
    const auto gatewayAndIface = NetworkUtilities::getGatewayAndIface();
    const QString defaultGateway = gatewayAndIface.first;
    const QNetworkInterface defaultIface = gatewayAndIface.second;
#ifdef Q_OS_LINUX
    m_defaultIfaceName = defaultIface.name().toUtf8();
#else
    m_defaultIfaceIdx = defaultIface.index();
#endif
    if (defaultIface.index() > 0) {
        qDebug() << "[xray] using uplink interface:" << defaultIface.name() << "(" << defaultIface.index() << ")";
    }

#ifdef Q_OS_MAC
    m_uplinkIfaceName = defaultIface.name();
    m_uplinkGateway = defaultGateway;
    if (!m_uplinkIfaceName.isEmpty()) {
        const bool installed = RouterMac::Instance().routeAddXray(m_uplinkIfaceName, m_uplinkGateway);
        if (!installed) {
            qWarning() << "[xray] failed to install xray routes on" << m_uplinkIfaceName;
        }
    }
#endif

    if (auto err = amnezia_xray_setsockcallback(ctxSockCallback, this); err != nullptr) {
        qDebug() << "[xray] sockopt failed: " << err;
        amnezia_xray_free(err);
        return false;
    }

    amnezia_xray_setloghandler(ctxLogHandler, this);

    QByteArray bytes = cfg.toUtf8();
    if (auto err = amnezia_xray_configure(bytes.data()); err != nullptr) {
        qDebug() << "[xray] configuration failed: " << err;
        amnezia_xray_free(err);
        return false;
    }

    if (auto err = amnezia_xray_start(); err != nullptr) {
        qDebug() << "[xray] failed to start: " << err;
        amnezia_xray_free(err);
        return false;
    }

    return true;
}

bool Xray::stopXray()
{
    qDebug() << "Xray::stopXray()";
    bool success = true;
    if (auto err = amnezia_xray_stop(); err != nullptr) {
        qDebug() << "[xray] failed to stop: " << err;
        amnezia_xray_free(err);
        success = false;
    }

#ifdef Q_OS_MAC
    if (!m_uplinkIfaceName.isEmpty()) {
        RouterMac::Instance().routeDeleteXray(m_uplinkIfaceName, m_uplinkGateway);
    }
    m_uplinkIfaceName.clear();
    m_uplinkGateway.clear();
#endif

    return success;
}

void Xray::logHandler(char* str)
{
    QMetaObject::invokeMethod(qApp, [str = QString::fromUtf8(str)] {
        qDebug() << "[xray]" << str;
    }, Qt::QueuedConnection);
}

void Xray::sockCallback(uintptr_t fd)
{
#ifdef Q_OS_MAC
    if (m_defaultIfaceIdx > 0) {
        setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &m_defaultIfaceIdx, sizeof(m_defaultIfaceIdx));
        setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &m_defaultIfaceIdx, sizeof(m_defaultIfaceIdx));
    }
#endif
#ifdef Q_OS_WIN
    if (DWORD idx = m_defaultIfaceIdx; idx > 0) {
        setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_IF, reinterpret_cast<char *>(&idx), sizeof(idx));
        idx = htonl(idx); // IP_UNICAST_IF expects index in network byte order
        setsockopt(fd, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<char *>(&idx), sizeof(idx));
    }
#endif
#ifdef Q_OS_LINUX
    if (!m_defaultIfaceName.isEmpty()) {
        setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, m_defaultIfaceName.data(), m_defaultIfaceName.size());
        setsockopt(fd, SOL_SOCKET, SO_MARK, &amnezia::xray::xrayTrafficMark, sizeof(amnezia::xray::xrayTrafficMark));
    }
#endif
}
