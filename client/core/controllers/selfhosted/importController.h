#ifndef IMPORTCONTROLLER_H
#define IMPORTCONTROLLER_H

#include <QObject>
#include <QJsonObject>
#include <QByteArray>
#include <QMap>

#include "core/repositories/secureServersRepository.h"
#include "core/repositories/secureAppSettingsRepository.h"

class SecureQSettings;
#include "core/utils/errorCodes.h"
#include "core/utils/routeModes.h"
#include "core/utils/commonStructs.h"
#include "core/models/selfhosted/twoHopConfig.h"
#include "core/models/selfhosted/twoHopConnectionCheck.h"

namespace
{
    enum class ConfigTypes {
        Amnezia,
        OpenVpn,
        WireGuard,
        Awg,
        Xray,
        ShadowSocks,
        Backup,
        XraySettings,
        Invalid
    };
}

using namespace amnezia;

class ImportController : public QObject
{
    Q_OBJECT

public:
    struct ImportResult
    {
        ErrorCode errorCode = ErrorCode::NoError;
        QJsonObject config;
        QString configFileName;
        QString maliciousWarningText;
        ConfigTypes configType = ConfigTypes::Invalid;
        bool isNativeWireGuardConfig = false;
    };

    explicit ImportController(SecureServersRepository* serversRepository,
                              SecureAppSettingsRepository* appSettingsRepository,
                              QObject *parent = nullptr);

    struct QrParseResult {
        bool success = false;
        ImportResult importResult;
        int chunksReceived = 0;
        int chunksTotal = 0;
    };

    ImportResult extractConfigFromData(const QString &data, const QString &configFileName = "");
    ImportResult extractConfigFromQr(const QByteArray &data);

    void startDecodingQr();
    QrParseResult parseQrCodeChunk(const QString &code);
    bool isQrDecodingActive() const;
    int qrChunksReceived() const;
    int qrChunksTotal() const;

    void importConfig(const QJsonObject &config);
    QJsonObject processNativeWireGuardConfig(const QJsonObject &config);
    // Private output; uses the ordinary native parser but pins two-hop health
    // on the selected container. Does not import/persist or mark Connected.
    QJsonObject composeTwoHopDevice(const QByteArray &snapshot, const TwoHopConfig &topology,
        const TwoHopHealthEndpoint &exitHealth) const;
    // Pair DNS state lives in SecureQSettings; wired by CoreController. When
    // unset (tests), AmneziaDNS in the chain reads as disabled.
    void setSecureQSettings(SecureQSettings *settings) { m_settings = settings; }
    ErrorCode saveTwoHopDevice(const QByteArray &snapshot, const TwoHopConfig &topology,
        const TwoHopHealthEndpoint &exitHealth);
    QJsonObject twoHopDeviceSnapshot(const QString &pairId) const;
    // The chain is destroyed on the servers: this device's connection
    // profile for it is dead weight in the server list. No-op when this
    // machine never saved a profile for the pair.
    bool discardTwoHopDevice(const QString &pairId);
    static bool canRebaseTwoHopLocalSettings(QJsonObject expected, QJsonObject current);
    // After a pair DNS toggle, re-tag the saved local device profile so this
    // device resolves through the chain (or drops the stale resolver when
    // DNS was disabled). Mirrors the address choice of composeTwoHopDevice.
    bool applyTwoHopDnsToSavedDevice(const QString &pairId, bool dnsEnabled);
    ErrorCode replaceTwoHopSharedDevice(const QByteArray &snapshot, const TwoHopConfig &topology,
        const TwoHopHealthEndpoint &exitHealth, const QJsonObject &expected);

signals:
    void importFinished();
    void updatesAttached(const QString &serverId);
    void importErrorOccurred(ErrorCode errorCode, bool goToPageHome);
    void restoreAppConfig(const QByteArray &data);

private:
    ConfigTypes checkConfigFormat(const QString &config) const;
    QJsonObject extractOpenVpnConfig(const QString &data) const;
    QJsonObject extractWireGuardConfig(const QString &data, ConfigTypes &configType) const;
    QJsonObject extractXrayConfig(const QString &data, ConfigTypes configType, const QString &description = "") const;
    void checkForMaliciousStrings(const QJsonObject &serverConfig, QString &warningText) const;
    void processAmneziaConfig(QJsonObject &config) const;

    SecureServersRepository* m_serversRepository;
    SecureQSettings *m_settings = nullptr;
    SecureAppSettingsRepository* m_appSettingsRepository;

    QMap<int, QByteArray> m_qrCodeChunks;
    bool m_isQrCodeProcessed = false;
    int m_totalQrCodeChunksCount = 0;
    int m_receivedQrCodeChunksCount = 0;
};

#endif // IMPORTCONTROLLER_H
