#ifndef TWOHOPINSTALLUICONTROLLER_H
#define TWOHOPINSTALLUICONTROLLER_H

#include <QObject>
#include <QThreadPool>
#include <atomic>
#include <memory>
#include "core/controllers/selfhosted/twoHopDeploymentCoordinator.h"

class TwoHopInstallUiController : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString pairId READ pairId NOTIFY changed)
    Q_PROPERTY(QString phase READ phase NOTIFY changed)
    Q_PROPERTY(QString review READ review NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(QString resumePairId READ resumePairId NOTIFY changed)
public:
    TwoHopInstallUiController(SecureQSettings *settings, ImportController *importer, QObject *parent = nullptr);
    ~TwoHopInstallUiController() override;
    bool busy() const { return m_busy; }
    QString pairId() const { return m_pairId; }
    QString phase() const;
    QString review() const;
    QString error() const { return m_error; }
    QString resumePairId() const;
    Q_INVOKABLE void discover(const QJsonObject &entryCredentials, const QJsonObject &exitCredentials);
    Q_INVOKABLE bool approve(const QJsonObject &topology, const QJsonObject &inputs);
    Q_INVOKABLE bool approveNative(const QString &entryProtocol, const QString &exitProtocol,
        int entryPort, int exitPort, const QString &wan);
    Q_INVOKABLE bool recover(const QString &pairId, const QJsonObject &entryCredentials, const QJsonObject &exitCredentials);
    Q_INVOKABLE void advance();
    Q_INVOKABLE bool requestRemoval();
    Q_INVOKABLE void clearCredentials();
signals:
    void changed();
private:
    static std::optional<amnezia::ServerCredentials> credentials(const QJsonObject &value);
    void finish(const QString &error);
    SecureQSettings *m_settings;
    ImportController *m_importer;
    QThreadPool m_pool;
    std::shared_ptr<std::atomic_bool> m_stopping = std::make_shared<std::atomic_bool>(false);
    amnezia::ServerCredentials m_entry, m_exit;
    amnezia::SshIdentity m_entryPin, m_exitPin;
    QString m_pairId, m_error;
    bool m_busy = false;
};
#endif
