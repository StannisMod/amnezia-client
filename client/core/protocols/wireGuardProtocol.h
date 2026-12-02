#ifndef WIREGUARDPROTOCOL_H
#define WIREGUARDPROTOCOL_H

#include <QObject>
#include <QProcess>
#include <QString>
#include <QTemporaryFile>
#include <QTimer>

#include "vpnProtocol.h"
#include "core/utils/vpnEndpointSession.h"
#include <QElapsedTimer>

#include "mozilla/controllerimpl.h"

class WireguardProtocol : public VpnProtocol
{
    Q_OBJECT

public:
    explicit WireguardProtocol(const QJsonObject& configuration, QObject* parent = nullptr, ControllerImpl *controller = nullptr);
    virtual ~WireguardProtocol() override;

    ErrorCode start() override;
    void stop() override;
    void reconnect();
    bool preservesConnectionState() const;
    bool runtimeWasReplaced() const { return m_runtimeReplaced; }
    bool usesRoutedBackend() const;
    bool supportsTunnelHealthProbe() const override;
    void requestTunnelHealthProbe(quint64 generation, quint64 requestId,
                                  const QHostAddress &address, quint16 port,
                                  const QByteArray &request) override;

    ErrorCode startMzImpl();
    ErrorCode stopMzImpl();

private:
    friend class TestTwoHopVpnConnection;

    QScopedPointer<ControllerImpl> m_impl;
    amnezia::VpnEndpointSession m_endpointSession;
    QTimer m_peerPoll;
    QElapsedTimer m_peerClock;
    bool m_domainEndpoint = false;
    bool m_backendEstablished = false;
    bool m_runtimeReplaced = false;
    QString m_preservedRuntimeId;
    bool usesEndpointSession() const;
    void setupEndpointSession();
};

#endif // WIREGUARDPROTOCOL_H
