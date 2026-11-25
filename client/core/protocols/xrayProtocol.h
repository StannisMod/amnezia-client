#ifndef XRAYPROTOCOL_H
#define XRAYPROTOCOL_H

#include "QProcess"
#include <QtCore/qsharedpointer.h>
#include <QHostAddress>
#include <QList>

#include "core/utils/errorCodes.h"
#include "core/utils/routeModes.h"
#include "core/utils/commonStructs.h"
#include "core/utils/ipcClient.h"
#include "vpnProtocol.h"

class XrayProtocol : public VpnProtocol
{
public:
    XrayProtocol(const QJsonObject &configuration, QObject *parent = nullptr);
    virtual ~XrayProtocol() override;

    ErrorCode start() override;
    void stop() override;
    bool supportsTunnelHealthProbe() const override { return true; }
    void requestTunnelHealthProbe(quint64 generation, quint64 requestId,
                                  const QHostAddress &address, quint16 port,
                                  const QByteArray &request) override;

private:
    ErrorCode setupRouting();
    ErrorCode startTun2Socks();

    QJsonObject m_xrayConfig;
    amnezia::RouteMode m_routeMode;
    QList<QHostAddress> m_dnsServers;
    QString m_remoteAddress;

    QString m_socksUser;
    QString m_socksPassword;
    int m_socksPort = 10808;

    QSharedPointer<IpcProcessInterfaceReplica> m_tun2socksProcess;
    int m_tun2socksRetryCount = 0;
    static constexpr int maxTun2SocksRetries = 5;
    static constexpr int tun2socksRetryDelayMs = 400;

    // Owner token of the shared xray engine; a late stop with a stale token
    // won't kill an engine restarted by another consumer (e.g. the local proxy).
    qint64 m_xrayToken = 0;
    bool m_routed = false;
    QMetaObject::Connection m_routingReady;
    QMetaObject::Connection m_routingFailed;
    QMetaObject::Connection m_routingHealth;
};

#endif // XRAYPROTOCOL_H
