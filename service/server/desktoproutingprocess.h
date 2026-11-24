#pragma once

#include <QDateTime>
#include <QJsonObject>
#include <QObject>
#include <QProcess>
#include <QHash>
#include <QPointer>
#include <functional>

// The service owns this child across GUI IPC connections. The child owns the
// sole TUN reader, DNS link and policy routes for an experimental routed AWG.
class DesktopRoutingProcess final : public QObject {
    Q_OBJECT
public:
    static DesktopRoutingProcess *instance();
    bool start(const QJsonObject &profile, bool strictKillSwitch);
    bool startNative(const QJsonObject &profile, QProcess *owner);
    bool stopNative(QProcess *owner);
    bool hasNativeOwner(QProcess *owner) const;
    QProcess *nativeOwner() const { return m_nativeOwner.data(); }
    void stop(bool notify = true);
    bool isActive() const;
    QJsonObject status() const;
    void probeHealth(QObject *owner, const QJsonObject &request,
                     const std::function<void(QByteArray)> &complete);
signals:
    void connected(const QString &publicKey);
    void disconnected();
    void failed();
private:
    explicit DesktopRoutingProcess(QObject *parent);
    bool startOwned(const QJsonObject &profile, QProcess *nativeOwner);
    void readOutput();
    void finishHealth(const QString &id, const QByteArray &response);
    struct PendingHealth {
        QPointer<QObject> owner;
        std::function<void(QByteArray)> complete;
    };
    QHash<QString, PendingHealth> m_health;
    QProcess m_process;
    QByteArray m_buffer;
    QJsonObject m_status;
    QString m_peerPublicKey;
    bool m_stopping = false;
    bool m_owned = false;
    QPointer<QProcess> m_nativeOwner;
};
