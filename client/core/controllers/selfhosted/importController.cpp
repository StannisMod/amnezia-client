#include "importController.h"
#include "core/controllers/selfhosted/twoHopSshWorker.h"
#include "secureQSettings.h"
#include "core/utils/connectionUpdates.h"

#include <QDataStream>
#include <QDebug>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QHostAddress>
#include <QMap>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QRegularExpressionMatch>
#include <QRegularExpressionMatchIterator>
#include <QUrl>
#include <algorithm>

#include "core/utils/containerEnum.h"
#include "core/utils/containers/containerUtils.h"
#include "core/utils/protocolEnum.h"
#include "core/utils/serverConfigUtils.h"
#include "core/utils/constants/apiKeys.h"
#include "core/utils/constants/apiConstants.h"
#include "core/utils/api/apiUtils.h"
#include "core/utils/serialization/serialization.h"
#include "core/utils/utilities.h"
#include "core/utils/protocolEnum.h"
#include "core/protocols/protocolUtils.h"
#include "core/utils/constants/configKeys.h"
#include "core/utils/constants/protocolConstants.h"
#include "core/utils/qrCodeUtils.h"

using namespace amnezia;
using namespace ProtocolUtils;

namespace
{
    bool rejectUnsupportedFormatVersion(ImportController::ImportResult &result)
    {
        if (serverConfigUtils::isConfigFormatVersionSupported(result.config)) {
            return false;
        }
        qWarning() << "Config format version" << serverConfigUtils::configFormatVersion(result.config)
                   << "is newer than supported" << serverConfigUtils::currentConfigFormatVersion;
        result.errorCode = ErrorCode::ConfigFormatVersionNotSupportedError;
        result.config = {};
        return true;
    }

    ConfigTypes checkConfigFormat(const QString &config)
    {
        const QString openVpnConfigPatternCli = "client";
        const QString openVpnConfigPatternDriver1 = "dev tun";
        const QString openVpnConfigPatternDriver2 = "dev tap";

        const QString wireguardConfigPatternSectionInterface = "[Interface]";
        const QString wireguardConfigPatternSectionPeer = "[Peer]";

        const QString xrayConfigPatternInbound = "inbounds";
        const QString xrayConfigPatternOutbound = "outbounds";

        const QString amneziaConfigPattern = "containers";
        const QString amneziaConfigPatternHostName = "hostName";
        const QString amneziaConfigPatternUserName = "userName";
        const QString amneziaConfigPatternPassword = "password";
        const QString amneziaFreeConfigPattern = "api_key";
        const QString amneziaPremiumConfigPattern = "auth_data";
        const QString backupPattern = "Servers/serversList";
        const QString xraySettingsPattern = "serverConfig";

        if (QJsonDocument::fromJson(config.toUtf8()).object().value("type") == "amnezia-update-invitation") return ConfigTypes::Amnezia;
        if (config.contains(backupPattern)) {
            return ConfigTypes::Backup;
        } else if (config.contains(amneziaConfigPattern) || config.contains(amneziaFreeConfigPattern)
                   || config.contains(amneziaPremiumConfigPattern)
                   || (config.contains(amneziaConfigPatternHostName) && config.contains(amneziaConfigPatternUserName)
                       && config.contains(amneziaConfigPatternPassword))) {
            return ConfigTypes::Amnezia;
        } else if (config.contains(wireguardConfigPatternSectionInterface) && config.contains(wireguardConfigPatternSectionPeer)) {
            return ConfigTypes::WireGuard;
        } else if ((config.contains(xrayConfigPatternInbound)) && (config.contains(xrayConfigPatternOutbound))) {
            return ConfigTypes::Xray;
        } else if (config.contains(openVpnConfigPatternCli)
                   && (config.contains(openVpnConfigPatternDriver1) || config.contains(openVpnConfigPatternDriver2))) {
            return ConfigTypes::OpenVpn;
        } else if (QJsonDocument::fromJson(config.toUtf8()).object().value(xraySettingsPattern).isObject()) {
            return ConfigTypes::XraySettings;
        }
        return ConfigTypes::Invalid;
    }
} // namespace

ImportController::ImportController(SecureServersRepository* serversRepository,
                                   SecureAppSettingsRepository* appSettingsRepository,
                                   QObject *parent)
    : QObject(parent),
      m_serversRepository(serversRepository),
      m_appSettingsRepository(appSettingsRepository)
{
}

ImportController::ImportResult ImportController::extractConfigFromData(const QString &data, const QString &configFileName)
{
    ImportResult result;
    result.configFileName = configFileName;
    result.maliciousWarningText.clear();

    QString config = data;
    QString prefix;
    QString errormsg;
    ConfigTypes configType = ConfigTypes::Invalid;

    if (config.startsWith("vless://")) {
        configType = ConfigTypes::Xray;
        result.config = extractXrayConfig(
                Utils::JsonToString(serialization::vless::Deserialize(config, &prefix, &errormsg), QJsonDocument::JsonFormat::Compact),
                configType, prefix);
        if (!result.config.empty()) {
            result.configType = configType;
            return result;
        }
    }

    if (config.startsWith("vmess://") && config.contains("@")) {
        configType = ConfigTypes::Xray;
        result.config = extractXrayConfig(
                Utils::JsonToString(serialization::vmess_new::Deserialize(config, &prefix, &errormsg), QJsonDocument::JsonFormat::Compact),
                configType, prefix);
        if (!result.config.empty()) {
            result.configType = configType;
            return result;
        }
    }

    if (config.startsWith("vmess://")) {
        configType = ConfigTypes::Xray;
        result.config = extractXrayConfig(
                Utils::JsonToString(serialization::vmess::Deserialize(config, &prefix, &errormsg), QJsonDocument::JsonFormat::Compact),
                configType, prefix);
        if (!result.config.empty()) {
            result.configType = configType;
            return result;
        }
    }

    if (config.startsWith("trojan://")) {
        configType = ConfigTypes::Xray;
        result.config = extractXrayConfig(
                Utils::JsonToString(serialization::trojan::Deserialize(config, &prefix, &errormsg), QJsonDocument::JsonFormat::Compact),
                configType, prefix);
        if (!result.config.empty()) {
            result.configType = configType;
            return result;
        }
    }

    if (config.startsWith("ss://") && !config.contains("plugin=")) {
        configType = ConfigTypes::ShadowSocks;
        result.config = extractXrayConfig(
                Utils::JsonToString(serialization::ss::Deserialize(config, &prefix, &errormsg), QJsonDocument::JsonFormat::Compact),
                configType, prefix);
        if (!result.config.empty()) {
            result.configType = configType;
            return result;
        }
    }

    if (config.startsWith("ssd://")) {
        QStringList tmp;
        QList<std::pair<QString, QJsonObject>> servers = serialization::ssd::Deserialize(config, &prefix, &tmp);
        configType = ConfigTypes::ShadowSocks;
        // Took only first config from list
        if (!servers.isEmpty()) {
            result.config = extractXrayConfig(
                Utils::JsonToString(servers.first().second, QJsonDocument::Compact),
                configType, servers.first().first);
        }
        if (!result.config.empty()) {
            result.configType = configType;
            return result;
        }
    }

    configType = checkConfigFormat(config);
    if (configType == ConfigTypes::Invalid) {
        config.replace("vpn://", "");
        QByteArray ba = QByteArray::fromBase64(config.toUtf8(), QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
        QByteArray baUncompressed = qUncompress(ba);
        if (!baUncompressed.isEmpty()) {
            ba = baUncompressed;
        }

        config = ba;
        configType = checkConfigFormat(config);
        // A two-hop admin share carries no server containers, so the strict
        // Amnezia extraction below would reject it, while the QR path routes
        // the same share to the pair attach flow. Keep pasted text and QR
        // equivalent (measured 2026-01-01: pasting a valid admin share
        // failed with ImportInvalidConfigError while scanning it worked).
        if (configType == ConfigTypes::Invalid) {
            const auto candidate = QJsonDocument::fromJson(config.toUtf8()).object();
            if (candidate.value("type").toString() == QLatin1String("amnezia_two_hop_admin")) {
                result.config = candidate;
                result.configType = ConfigTypes::Amnezia;
                rejectUnsupportedFormatVersion(result);
                return result;
            }
        }
    }

    result.configType = configType;

    switch (configType) {
    case ConfigTypes::OpenVpn: {
        result.config = extractOpenVpnConfig(config);
        if (!result.config.empty()) {
            checkForMaliciousStrings(result.config, result.maliciousWarningText);
            return result;
        }
        result.errorCode = ErrorCode::ImportInvalidConfigError;
        return result;
    }
    case ConfigTypes::Awg:
    case ConfigTypes::WireGuard: {
        result.config = extractWireGuardConfig(config, result.configType);
        result.isNativeWireGuardConfig = (result.configType == ConfigTypes::WireGuard);
        if (!result.config.empty()) {
            return result;
        }
        result.errorCode = ErrorCode::ImportInvalidConfigError;
        return result;
    }
    case ConfigTypes::Xray: {
        result.config = extractXrayConfig(config, configType);
        if (!result.config.empty()) {
            return result;
        }
        result.errorCode = ErrorCode::ImportInvalidConfigError;
        return result;
    }
    case ConfigTypes::Amnezia: {
        result.config = QJsonDocument::fromJson(config.toUtf8()).object();

        if (rejectUnsupportedFormatVersion(result)) {
            return result;
        }

        if (serverConfigUtils::isServerFromApi(result.config)) {
            auto apiConfig = result.config.value(apiDefs::key::apiConfig).toObject();
            apiConfig[apiDefs::key::vpnKey] = data;
            result.config[apiDefs::key::apiConfig] = apiConfig;
        }

        if (serverConfigUtils::isLegacyApiSubscription(serverConfigUtils::configTypeFromJson(result.config))) {
            result.errorCode = ErrorCode::LegacyApiV1NotSupportedError;
            result.config = {};
            return result;
        }

        processAmneziaConfig(result.config);
        if (!result.config.empty()) {
            checkForMaliciousStrings(result.config, result.maliciousWarningText);
            return result;
        }
        result.errorCode = ErrorCode::ImportInvalidConfigError;
        return result;
    }
    case ConfigTypes::Backup: {
        result.errorCode = ErrorCode::ImportBackupFileUseRestoreInstead;
        return result;
    }
    case ConfigTypes::XraySettings: {
        result.errorCode = ErrorCode::ImportXraySettingsFileUseXrayPage;
        return result;
    }
    case ConfigTypes::Invalid: {
        result.errorCode = ErrorCode::ImportInvalidConfigError;
        result.configFileName.clear();
        return result;
    }
    }
    
    result.errorCode = ErrorCode::ImportInvalidConfigError;
    return result;
}

ImportController::ImportResult ImportController::extractConfigFromQr(const QByteArray &data)
{
    ImportResult result;

    QString dataStr = QString::fromUtf8(data);
    ConfigTypes configType = checkConfigFormat(dataStr);
    if (configType != ConfigTypes::Invalid) {
        return extractConfigFromData(dataStr, "");
    }

    QJsonObject dataObj = QJsonDocument::fromJson(data).object();
    if (!dataObj.isEmpty()) {
        result.config = dataObj;
        result.configType = ConfigTypes::Amnezia;
        rejectUnsupportedFormatVersion(result);
        return result;
    }

    QByteArray ba_uncompressed = qUncompress(data);
    if (!ba_uncompressed.isEmpty()) {
        result.config = QJsonDocument::fromJson(ba_uncompressed).object();
        if (result.config.isEmpty()) {
            result.errorCode = ErrorCode::ImportInvalidConfigError;
            return result;
        }
        result.configType = ConfigTypes::Amnezia;
        rejectUnsupportedFormatVersion(result);
        return result;
    }

    QByteArray ba = QByteArray::fromBase64(data, QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    QByteArray baUncompressed = qUncompress(ba);

    if (!baUncompressed.isEmpty()) {
        ba = baUncompressed;
    }

    if (!ba.isEmpty()) {
        result.config = QJsonDocument::fromJson(ba).object();
        if (result.config.isEmpty()) {
            result.errorCode = ErrorCode::ImportInvalidConfigError;
            return result;
        }
        result.configType = ConfigTypes::Amnezia;
        rejectUnsupportedFormatVersion(result);
        return result;
    }

    result.errorCode = ErrorCode::ImportInvalidConfigError;
    return result;
}

void ImportController::startDecodingQr()
{
    m_qrCodeChunks.clear();
    m_totalQrCodeChunksCount = 0;
    m_receivedQrCodeChunksCount = 0;
    m_isQrCodeProcessed = true;
}

ImportController::QrParseResult ImportController::parseQrCodeChunk(const QString &code)
{
    QrParseResult parseResult;
    parseResult.chunksReceived = m_receivedQrCodeChunksCount;
    parseResult.chunksTotal = m_totalQrCodeChunksCount;

    if (!m_isQrCodeProcessed) {
        return parseResult;
    }

    QByteArray ba = QByteArray::fromBase64(code.toUtf8(), QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
    QDataStream s(&ba, QIODevice::ReadOnly);
    qint16 magic;
    s >> magic;

    if (magic == qrCodeUtils::qrMagicCode) {
        quint8 chunksCount;
        s >> chunksCount;
        if (m_totalQrCodeChunksCount != chunksCount) {
            m_qrCodeChunks.clear();
        }

        m_totalQrCodeChunksCount = chunksCount;

        quint8 chunkId;
        s >> chunkId;
        s >> m_qrCodeChunks[chunkId];
        m_receivedQrCodeChunksCount = m_qrCodeChunks.size();
        parseResult.chunksReceived = m_receivedQrCodeChunksCount;
        parseResult.chunksTotal = m_totalQrCodeChunksCount;

        if (m_qrCodeChunks.size() == m_totalQrCodeChunksCount) {
            QByteArray data;
            for (int i = 0; i < m_totalQrCodeChunksCount; ++i) {
                data.append(m_qrCodeChunks.value(i));
            }

            ImportResult result = extractConfigFromQr(data);
            if (result.errorCode == ErrorCode::NoError) {
                parseResult.success = true;
                parseResult.importResult = result;
                m_isQrCodeProcessed = false;
            } else {
                m_qrCodeChunks.clear();
                m_totalQrCodeChunksCount = 0;
                m_receivedQrCodeChunksCount = 0;
            }
        }
    } else {
        ImportResult result = extractConfigFromQr(code.toUtf8());
        if (result.errorCode != ErrorCode::NoError) {
            result = extractConfigFromQr(ba);
        }
        if (result.errorCode == ErrorCode::NoError) {
            parseResult.success = true;
            parseResult.importResult = result;
            m_isQrCodeProcessed = false;
        }
    }

    return parseResult;
}

bool ImportController::isQrDecodingActive() const
{
    return m_isQrCodeProcessed;
}

int ImportController::qrChunksReceived() const
{
    return m_receivedQrCodeChunksCount;
}

int ImportController::qrChunksTotal() const
{
    return m_totalQrCodeChunksCount;
}

void ImportController::importConfig(const QJsonObject &config)
{
    if (!serverConfigUtils::isConfigFormatVersionSupported(config)) {
        emit importErrorOccurred(ErrorCode::ConfigFormatVersionNotSupportedError, false);
        return;
    }

    if (config.value("type") == "amnezia-update-invitation") {
        QString match; QJsonObject attached;
        for (const auto &id : m_serversRepository->orderedServerIds()) {
            if (m_serversRepository->serverKind(id) != serverConfigUtils::SelfHostedUser) continue;
            QJsonObject candidate;
            if (connectionUpdates::attachInvitation(*m_serversRepository->serverJsonById(id), config, candidate)) {
                if (!match.isEmpty()) { emit importErrorOccurred(ErrorCode::ConnectionUpdateAttachmentMismatch, false); return; }
                match = id; attached = candidate;
            }
        }
        if (match.isEmpty()) { emit importErrorOccurred(ErrorCode::ConnectionUpdateAttachmentMismatch, false); return; }
        m_serversRepository->editServer(match, attached, serverConfigUtils::SelfHostedUser);
        emit updatesAttached(match); return;
    }
    if (config.contains(connectionUpdates::metadataKey)
        && serverConfigUtils::configTypeFromJson(config) != serverConfigUtils::SelfHostedAdmin
        && !connectionUpdates::validateProfile(config)) {
        emit importErrorOccurred(ErrorCode::ImportInvalidConfigError, false);
        return;
    }
    ServerCredentials credentials;
    credentials.hostName = config.value(configKey::hostName).toString();
    credentials.port = config.value(configKey::port).toInt();
    credentials.userName = config.value(configKey::userName).toString();
    credentials.secretData = config.value(configKey::password).toString();

    if (credentials.isValid() || config.contains(configKey::containers)) {
        m_serversRepository->addServer(QString(), config, serverConfigUtils::configTypeFromJson(config));
        emit importFinished();
    } else if (config.contains(configKey::configVersion)) {
        quint16 crc = qChecksum(QJsonDocument(config).toJson());
        bool hasServerWithCrc = false;
        const QVector<QString> ids = m_serversRepository->orderedServerIds();
        for (const QString &id : ids) {
            const auto apiV2 = m_serversRepository->apiV2Config(id);
            if (!apiV2.has_value()) {
                continue;
            }
            if (static_cast<quint16>(apiV2->crc) == crc) {
                hasServerWithCrc = true;
                break;
            }
        }

        if (hasServerWithCrc) {
            emit importErrorOccurred(ErrorCode::ApiConfigAlreadyAdded, true);
        } else {
            QJsonObject configWithCrc = config;
            configWithCrc.insert(configKey::crc, crc);
            m_serversRepository->addServer(QString(), configWithCrc, serverConfigUtils::configTypeFromJson(configWithCrc));
            emit importFinished();
        }
    } else {
        qDebug() << "Failed to import profile";
        emit importErrorOccurred(ErrorCode::ImportInvalidConfigError, false);
    }
}

QJsonObject ImportController::processNativeWireGuardConfig(const QJsonObject &config)
{
    QJsonObject result = config;
    auto containers = result.value(configKey::containers).toArray();
    if (!containers.isEmpty()) {
        auto container = containers.at(0).toObject();
        auto serverProtocolConfig = container.value(ContainerUtils::containerTypeToProtocolString(DockerContainer::WireGuard)).toObject();
        auto clientProtocolConfig = QJsonDocument::fromJson(serverProtocolConfig.value(configKey::lastConfig).toString().toUtf8()).object();

        QString junkPacketCount = QString::number(QRandomGenerator::global()->bounded(4, 7));
        QString junkPacketMinSize = QString::number(10);
        QString junkPacketMaxSize = QString::number(50);
        clientProtocolConfig[configKey::junkPacketCount] = junkPacketCount;
        clientProtocolConfig[configKey::junkPacketMinSize] = junkPacketMinSize;
        clientProtocolConfig[configKey::junkPacketMaxSize] = junkPacketMaxSize;
        clientProtocolConfig[configKey::initPacketJunkSize] = "0";
        clientProtocolConfig[configKey::responsePacketJunkSize] = "0";
        clientProtocolConfig[configKey::initPacketMagicHeader] = "1";
        clientProtocolConfig[configKey::responsePacketMagicHeader] = "2";
        clientProtocolConfig[configKey::underloadPacketMagicHeader] = "3";
        clientProtocolConfig[configKey::transportPacketMagicHeader] = "4";

        clientProtocolConfig[configKey::cookieReplyPacketJunkSize] = "0";
        clientProtocolConfig[configKey::transportPacketJunkSize] = "0";

        clientProtocolConfig[configKey::specialJunk1] = protocols::awg::defaultSpecialJunk1;

        clientProtocolConfig[configKey::isObfuscationEnabled] = true;

        serverProtocolConfig[configKey::lastConfig] = QString(QJsonDocument(clientProtocolConfig).toJson());
        container[configKey::wireguard] = serverProtocolConfig;
        containers.replace(0, container);
        result[configKey::containers] = containers;
    }
    return result;
}

ConfigTypes ImportController::checkConfigFormat(const QString &config) const
{
    return ::checkConfigFormat(config);
}

QJsonObject ImportController::extractOpenVpnConfig(const QString &data) const
{
    QJsonObject openVpnConfig;
    openVpnConfig[configKey::config] = data;

    QJsonObject lastConfig;
    lastConfig[configKey::lastConfig] = QString(QJsonDocument(openVpnConfig).toJson());
    lastConfig[configKey::isThirdPartyConfig] = true;

    QJsonObject containers;
    containers.insert(configKey::container, QJsonValue(configKey::amneziaOpenvpn));
    containers.insert(configKey::openvpn, QJsonValue(lastConfig));

    QJsonArray arr;
    arr.push_back(containers);

    QString hostName;
    const static QRegularExpression hostNameRegExp("remote\\s+([^\\s]+)");
    QRegularExpressionMatch hostNameMatch = hostNameRegExp.match(data);
    if (hostNameMatch.hasMatch()) {
        hostName = hostNameMatch.captured(1);
    }

    QJsonObject config;
    config[configKey::containers] = arr;
    config[configKey::defaultContainer] = configKey::amneziaOpenvpn;
    config[configKey::description] = m_serversRepository->nextAvailableServerName();

    const static QRegularExpression dnsRegExp("dhcp-option DNS (\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b)");
    QRegularExpressionMatchIterator dnsMatch = dnsRegExp.globalMatch(data);
    if (dnsMatch.hasNext()) {
        config[configKey::dns1] = dnsMatch.next().captured(1);
    }
    if (dnsMatch.hasNext()) {
        config[configKey::dns2] = dnsMatch.next().captured(1);
    }

    config[configKey::hostName] = hostName;

    return config;
}

ErrorCode ImportController::saveTwoHopDevice(const QByteArray &snapshot, const TwoHopConfig &topology,
    const TwoHopHealthEndpoint &exitHealth)
{
    auto profile = composeTwoHopDevice(snapshot, topology, exitHealth);
    if (profile.isEmpty())
        return ErrorCode::SshInternalError;
    // Stable naming makes crash/retry independent of nextAvailableServerName().
    profile.insert(configKey::description, QStringLiteral("Two-hop ") + topology.id.left(8));
    return m_serversRepository->saveTwoHopNativeDurably(topology.id, profile)
        ? ErrorCode::NoError : ErrorCode::SshInternalError;
}

QJsonObject ImportController::twoHopDeviceSnapshot(const QString &pairId) const
{
    const auto stored = m_serversRepository->serverJsonById(pairId);
    return stored ? *stored : QJsonObject {};
}

bool ImportController::discardTwoHopDevice(const QString &pairId)
{
    if (!m_serversRepository->serverJsonById(pairId))
        return true; // No device profile was saved on this machine.
    m_serversRepository->removeServer(pairId);
    return !m_serversRepository->serverJsonById(pairId).has_value();
}

bool ImportController::applyTwoHopDnsToSavedDevice(const QString &pairId, bool dnsEnabled)
{
    const auto stored = m_serversRepository->serverJsonById(pairId);
    if (!stored) return true; // No device profile saved on this machine.
    auto profile = *stored;
    QString dnsAddress;
    if (dnsEnabled) {
        const auto containers = profile.value(configKey::containers).toArray();
        if (containers.isEmpty()) return false;
        const auto metadata = containers.first().toObject().value(TwoHopHealthEndpoint::metadataKey).toObject();
        const auto health = TwoHopHealthEndpoint::fromJson(metadata);
        if (!health) return false;
        // Mirror of composeTwoHopDevice: proxy first legs resolve at the exit
        // resolver; WG-family/OpenVPN reach the transit forwarder.
        dnsAddress = profile.value(configKey::defaultContainer).toString().contains(QStringLiteral("xray"))
            ? health->address : QStringLiteral("10.201.0.1");
    }
    if (dnsAddress.isEmpty()) {
        profile.remove(configKey::dns1);
        profile.remove(configKey::dns2);
    } else {
        profile.insert(configKey::dns1, dnsAddress);
        profile.insert(configKey::dns2, dnsAddress);
    }
    m_serversRepository->editServer(pairId, profile, serverConfigUtils::ConfigType::SelfHostedAdmin);
    return true;
}

ErrorCode ImportController::replaceTwoHopSharedDevice(const QByteArray &snapshot, const TwoHopConfig &topology,
    const TwoHopHealthEndpoint &exitHealth, const QJsonObject &expected)
{
    if (topology.entryProtocol != DockerContainer::SSXray) return ErrorCode::SshInternalError;
    auto profile = composeTwoHopDevice(snapshot, topology, exitHealth);
    if (profile.isEmpty()) return ErrorCode::SshInternalError;
    if (expected.contains(configKey::description)) profile.insert(configKey::description, expected.value(configKey::description));
    // dns1/dns2 are local settings; a fresh compose (pair DNS enabled)
    // already carries the chain resolver, otherwise keep what the user had.
    for (const auto &key : {configKey::dns1, configKey::dns2})
        if (!profile.contains(key) && expected.contains(key)) profile.insert(key, expected.value(key));
    return !profile.isEmpty() && m_serversRepository->replaceTwoHopSharedProfileDurably(topology.id, expected, profile)
        ? ErrorCode::NoError : ErrorCode::SshInternalError;
}

bool ImportController::canRebaseTwoHopLocalSettings(QJsonObject expected, QJsonObject current)
{
    if (expected.isEmpty() || current.isEmpty() || expected == current)
        return false;
    // Only explicitly retained local settings may be rebased. Endpoint,
    // credentials, protocol and exit pin changes require a separate decision.
    for (const auto &key : {configKey::description, configKey::dns1, configKey::dns2}) {
        expected.remove(key);
        current.remove(key);
    }
    return expected == current;
}

QJsonObject ImportController::composeTwoHopDevice(const QByteArray &snapshot, const TwoHopConfig &topology,
    const TwoHopHealthEndpoint &exitHealth) const
{
    if (snapshot.isEmpty() || snapshot.size() > 131072 || !topology.isValid() || !exitHealth.isValid()
        || exitHealth.pairId != topology.id)
        return {};
    const auto value = QJsonDocument::fromJson(snapshot).object();
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    const auto protocol = topology.toJson().value("entryProtocol").toString();
    if (value.keys() != QStringList({"materialDigest", "nativeProfile", "pairId", "planDigest",
                                     "protocol", "requestDigest", "version"})
        || !value.value("version").isDouble() || value.value("version").toDouble() != 1
        || value.value("pairId").toString() != topology.id || value.value("protocol").toString() != protocol
        || !digest.match(value.value("materialDigest").toString()).hasMatch()
        || !digest.match(value.value("planDigest").toString()).hasMatch()
        || !digest.match(value.value("requestDigest").toString()).hasMatch()
        || !value.value("nativeProfile").isString())
        return {};
    // AmneziaDNS in the chain: resolver lives at the exit health address;
    // first legs with a pair address (WG-family, OpenVPN) reach a caching
    // forwarder on the transit listener address instead. Proxy first legs
    // have no pair address, so they resolve straight through the tunnel.
    const bool dnsEnabled = m_settings && amnezia::TwoHopSshWorker::pairDnsEnabled(topology.id, *m_settings);
    const bool proxyFirstLeg = topology.entryProtocol == DockerContainer::Xray
        || topology.entryProtocol == DockerContainer::SSXray;
    const QString dnsAddress = !dnsEnabled ? QString()
        : proxyFirstLeg ? exitHealth.address : QStringLiteral("10.201.0.1");
    QJsonObject config;
    if (topology.entryProtocol == DockerContainer::OpenVpn) {
        const auto native = value.value("nativeProfile").toString()
            + QStringLiteral("\nroute %1 255.255.255.255 vpn_gateway\n").arg(exitHealth.address)
            + (dnsAddress.isEmpty() ? QString() : QStringLiteral("\ndhcp-option DNS %1\n").arg(dnsAddress));
        config = extractOpenVpnConfig(native);
        if (config.value(configKey::hostName).toString().isEmpty())
            return {};
    } else if (topology.entryProtocol == DockerContainer::Xray) {
        auto native = QJsonDocument::fromJson(value.value("nativeProfile").toString().toUtf8()).object();
        const auto outbounds = native.value("outbounds").toArray();
        if (native.keys() != QStringList({"outbounds"}) || outbounds.size() != 1) return {};
        const auto outbound = outbounds.first().toObject();
        const auto settings = outbound.value("settings").toObject();
        const auto servers = settings.value("vnext").toArray();
        const auto stream = outbound.value("streamSettings").toObject();
        const auto reality = stream.value("realitySettings").toObject();
        if (outbound.keys() != QStringList({"protocol", "settings", "streamSettings"})
            || outbound.value("protocol").toString() != "vless"
            || settings.keys() != QStringList({"vnext"}) || servers.size() != 1
            || stream.keys() != QStringList({"network", "realitySettings", "security"})
            || stream.value("network").toString() != "tcp" || stream.value("security").toString() != "reality"
            || reality.keys() != QStringList({"fingerprint", "publicKey", "serverName", "shortId"})
            || reality.value("fingerprint").toString() != "chrome")
            return {};
        const auto server = servers.first().toObject();
        const auto users = server.value("users").toArray();
        const auto address = server.value("address").toString();
        const QHostAddress endpoint(address);
        const auto port = server.value("port");
        if (server.keys() != QStringList({"address", "port", "users"}) || users.size() != 1
            || endpoint.protocol() != QAbstractSocket::IPv4Protocol || endpoint.toString() != address
            || endpoint.isNull() || endpoint.isLoopback() || endpoint.isMulticast()
            || !port.isDouble() || port.toDouble() != port.toInt() || port.toInt() < 1 || port.toInt() > 65535)
            return {};
        const auto user = users.first().toObject();
        static const QRegularExpression uuid4(QStringLiteral(
            "\\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\\z"));
        static const QRegularExpression shortId(QStringLiteral("\\A[0-9a-f]{16}\\z"));
        static const QRegularExpression publicKey(QStringLiteral("\\A[A-Za-z0-9_-]{43}\\z"));
        static const QRegularExpression nameLabel(QStringLiteral("\\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\z"));
        const auto key = reality.value("publicKey").toString().toLatin1();
        const auto decoded = QByteArray::fromBase64(key, QByteArray::Base64UrlEncoding | QByteArray::AbortOnBase64DecodingErrors);
        const auto name = reality.value("serverName").toString();
        if (user.keys() != QStringList({"encryption", "flow", "id"})
            || user.value("encryption").toString() != "none" || user.value("flow").toString() != "xtls-rprx-vision"
            || !uuid4.match(user.value("id").toString()).hasMatch()
            || !shortId.match(reality.value("shortId").toString()).hasMatch()
            || !publicKey.match(QString::fromLatin1(key)).hasMatch() || decoded.size() != 32
            || decoded.toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals) != key
            || name.size() > 253 || !name.contains('.') || !QHostAddress(name).isNull())
            return {};
        for (const auto &label : name.split('.'))
            if (!nameLabel.match(label).hasMatch()) return {};
        native.insert("inbounds", QJsonArray {QJsonObject {
            {"listen", "127.0.0.1"}, {"port", 1080}, {"protocol", "socks"},
            {"settings", QJsonObject {{"auth", "noauth"}, {"udp", true}}}
        }});
        config = extractXrayConfig(QString::fromUtf8(QJsonDocument(native).toJson()), ConfigTypes::Xray);
    } else if (topology.entryProtocol == DockerContainer::SSXray) {
        // Pair-issued minimal outbound only; no imported routing/listener/mark.
        auto native = QJsonDocument::fromJson(value.value("nativeProfile").toString().toUtf8()).object();
        const auto outbounds = native.value("outbounds").toArray();
        if (native.keys() != QStringList({"outbounds"}) || outbounds.size() != 1)
            return {};
        const auto outbound = outbounds.first().toObject();
        const auto settings = outbound.value("settings").toObject();
        const auto servers = settings.value("servers").toArray();
        if (outbound.keys() != QStringList({"protocol", "settings"})
            || outbound.value("protocol").toString() != "shadowsocks"
            || settings.keys() != QStringList({"servers"}) || servers.size() != 1)
            return {};
        const auto server = servers.first().toObject();
        const auto password = server.value("password").toString().toLatin1();
        const auto decoded = QByteArray::fromBase64(password, QByteArray::AbortOnBase64DecodingErrors);
        const auto address = server.value("address").toString();
        const QHostAddress endpoint(address);
        const auto port = server.value("port");
        if (server.keys() != QStringList({"address", "method", "password", "port"})
            || endpoint.protocol() != QAbstractSocket::IPv4Protocol || endpoint.toString() != address
            || endpoint.isNull() || endpoint.isLoopback() || endpoint.isMulticast()
            || server.value("method").toString() != "aes-256-gcm"
            || decoded.size() != 32 || decoded.toBase64() != password
            || !port.isDouble() || port.toDouble() != port.toInt() || port.toInt() < 1 || port.toInt() > 65535)
            return {};
        native.insert("inbounds", QJsonArray {QJsonObject {
            {"listen", "127.0.0.1"}, {"port", 1080}, {"protocol", "socks"},
            {"settings", QJsonObject {{"auth", "noauth"}, {"udp", true}}}
        }});
        // XrayProtocol assigns a fresh local port and mandatory session auth.
        config = extractXrayConfig(QString::fromUtf8(QJsonDocument(native).toJson()), ConfigTypes::ShadowSocks);
    } else {
        if (topology.entryProtocol != DockerContainer::WireGuard && topology.entryProtocol != DockerContainer::Awg
            && topology.entryProtocol != DockerContainer::Awg2)
            return {}; // Never silently substitute a different native adapter.
        // dns1/dns2 are stamped into the config below; every consumer
        // (desktop interface DNS, daemon, xray, sing_box) reads those keys.
        auto type = ConfigTypes::Invalid;
        config = extractWireGuardConfig(value.value("nativeProfile").toString(), type);
        const auto expectedType = topology.entryProtocol == DockerContainer::WireGuard ? ConfigTypes::WireGuard : ConfigTypes::Awg;
        if (type != expectedType)
            return {};
    }
    auto containers = config.value(configKey::containers).toArray();
    if (config.isEmpty() || containers.size() != 1)
        return {};
    auto container = containers.first().toObject();
    container.insert(configKey::container, protocol);
    container.insert(TwoHopHealthEndpoint::metadataKey, exitHealth.toJson());
    containers.replace(0, container);
    config.insert(configKey::containers, containers);
    config.insert(configKey::defaultContainer, protocol);
    // Issued profiles carry a stable name so importing them on another
    // device does not fall back to "Server N".
    config.insert(configKey::description, QStringLiteral("Two-hop ") + topology.id.left(8));
    if (!dnsAddress.isEmpty()) {
        config.insert(configKey::dns1, dnsAddress);
        config.insert(configKey::dns2, dnsAddress);
    }
    return config;
}

QJsonObject ImportController::extractWireGuardConfig(const QString &data, ConfigTypes &configType) const
{
    QMap<QString, QString> configMap;
    auto configByLines = data.split("\n");
    for (const QString &line : configByLines) {
        QString trimmedLine = line.trimmed();
        if (trimmedLine.startsWith("[") && trimmedLine.endsWith("]")) {
            continue;
        } else {
            const qsizetype separatorIndex = trimmedLine.indexOf('=');
            if (separatorIndex > 0) {
                configMap[trimmedLine.left(separatorIndex).trimmed()] =
                        trimmedLine.mid(separatorIndex + 1).trimmed();
            }
        }
    }

    QJsonObject lastConfig;
    lastConfig[configKey::config] = data;

    auto url { QUrl::fromUserInput(configMap.value(protocols::wireguard::Endpoint)) };
    QString hostName;
    QString port;
    if (!url.host().isEmpty()) {
        hostName = url.host();
    } else {
        qDebug() << "Key parameter" << protocols::wireguard::Endpoint << "is missing or has an invalid format";
        return QJsonObject();
    }

    if (url.port() != -1) {
        port = QString::number(url.port());
    } else {
        port = protocols::wireguard::defaultPort;
    }

    lastConfig[configKey::hostName] = hostName;
    lastConfig[configKey::port] = port.toInt();

    if (!configMap.value(protocols::wireguard::PrivateKey).isEmpty()
            && !configMap.value(protocols::wireguard::Address).isEmpty()
            && !configMap.value(protocols::wireguard::PublicKey).isEmpty()) {
        lastConfig[configKey::clientPrivKey] = configMap.value(protocols::wireguard::PrivateKey);
        lastConfig[configKey::clientIp] = configMap.value(protocols::wireguard::Address);

        if (!configMap.value(protocols::wireguard::PresharedKey).isEmpty()) {
            lastConfig[configKey::pskKey] = configMap.value(protocols::wireguard::PresharedKey);
        } else if (!configMap.value(protocols::wireguard::PreSharedKey).isEmpty()) {
            lastConfig[configKey::pskKey] = configMap.value(protocols::wireguard::PreSharedKey);
        }

        lastConfig[configKey::serverPubKey] = configMap.value(protocols::wireguard::PublicKey);
    } else {
        qDebug() << "One of the key parameters is missing (PrivateKey, Address, PublicKey)";
        return QJsonObject();
    }

    if (!configMap.value(protocols::wireguard::MTU).isEmpty()) {
        lastConfig[configKey::mtu] = configMap.value(protocols::wireguard::MTU);
    }

    if (!configMap.value(protocols::wireguard::PersistentKeepalive).isEmpty()) {
        lastConfig[configKey::persistentKeepAlive] = configMap.value(protocols::wireguard::PersistentKeepalive);
    }

    const QStringList allowedIps = configMap.value(protocols::wireguard::AllowedIPs).split(
            QRegularExpression("\\s*,\\s*"), Qt::SkipEmptyParts);
    QJsonArray allowedIpsJsonArray = QJsonArray::fromStringList(allowedIps);

    lastConfig[configKey::allowedIps] = allowedIpsJsonArray;

    QString protocolName = configKey::wireguard;
    ConfigTypes detectedType = ConfigTypes::WireGuard;

    const QStringList awgProtocolKeys = configKey::awgProtocolKeys();

    bool hasAwgKeys = std::any_of(awgProtocolKeys.begin(), awgProtocolKeys.end(),
                                    [&configMap](const QString &field) { return !configMap.value(field).isEmpty(); });
    if (hasAwgKeys) {
        for (const QString &key : awgProtocolKeys) {
            if (!configMap.value(key).isEmpty()) {
                lastConfig[key] = configMap.value(key);
            }
        }

        protocolName = configKey::awg;
        detectedType = ConfigTypes::Awg;
    }

    if (!configMap.value(protocols::wireguard::MTU).isEmpty()) {
        lastConfig[configKey::mtu] = configMap.value(protocols::wireguard::MTU);
    } else {
        lastConfig[configKey::mtu] = (protocolName == configKey::awg) 
                                       ? protocols::awg::defaultMtu 
                                       : protocols::wireguard::defaultMtu;
    }

    QJsonObject wireguardConfig;
    wireguardConfig[configKey::lastConfig] = QString(QJsonDocument(lastConfig).toJson());
    wireguardConfig[configKey::isThirdPartyConfig] = true;
    wireguardConfig[configKey::port] = port;
    wireguardConfig[configKey::transportProto] = protocols::openvpn::defaultTransportProto;

    QJsonObject containers;
    QString containerName = (protocolName == configKey::awg) ? configKey::amneziaAwg : configKey::amneziaWireguard;
    containers.insert(configKey::container, QJsonValue(containerName));
    containers.insert(protocolName, QJsonValue(wireguardConfig));

    QJsonArray arr;
    arr.push_back(containers);

    QJsonObject config;
    config[configKey::containers] = arr;
    config[configKey::defaultContainer] = containerName;
    config[configKey::description] = m_serversRepository->nextAvailableServerName();

    const static QRegularExpression dnsRegExp(
            "DNS = "
            "(\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b).*(\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b)");
    QRegularExpressionMatch dnsMatch = dnsRegExp.match(data);
    if (dnsMatch.hasMatch()) {
        config[configKey::dns1] = dnsMatch.captured(1);
        config[configKey::dns2] = dnsMatch.captured(2);
    }

    config[configKey::hostName] = hostName;

    configType = detectedType;
    return config;
}

QJsonObject ImportController::extractXrayConfig(const QString &data, ConfigTypes configType, const QString &description) const
{
    QJsonParseError parserErr;
    QJsonDocument jsonConf = QJsonDocument::fromJson(data.toLocal8Bit(), &parserErr);
    if (parserErr.error != QJsonParseError::NoError || !jsonConf.isObject()) {
        qDebug() << "Xray config JSON parse failed:" << parserErr.errorString();
        return QJsonObject();
    }

    const QJsonObject parsedConfig = jsonConf.object();
    if (!parsedConfig.value(protocols::xray::inbounds).isArray()
            || !parsedConfig.value(protocols::xray::outbounds).isArray()) {
        qDebug() << "Xray config is missing inbounds or outbounds";
        return QJsonObject();
    }

    const QString serializedConfig = QString::fromUtf8(jsonConf.toJson());

    QJsonObject xrayVpnConfig;
    xrayVpnConfig[configKey::config] = serializedConfig;
    QJsonObject lastConfig;
    lastConfig[configKey::lastConfig] = serializedConfig;
    lastConfig[configKey::isThirdPartyConfig] = true;

    QJsonObject containers;
    if (configType == ConfigTypes::ShadowSocks) {
        containers.insert(configKey::ssxray, QJsonValue(lastConfig));
        containers.insert(configKey::container, QJsonValue(configKey::amneziaSsxray));
    } else {
        containers.insert(configKey::container, QJsonValue(configKey::amneziaXray));
        containers.insert(configKey::xray, QJsonValue(lastConfig));
    }

    QJsonArray arr;
    arr.push_back(containers);

    QString hostName;

    const static QRegularExpression hostNameRegExp("\"address\":\\s*\"([^\"]+)");
    QRegularExpressionMatch hostNameMatch = hostNameRegExp.match(data);
    if (hostNameMatch.hasMatch()) {
        hostName = hostNameMatch.captured(1);
    }

    QJsonObject config;
    config[configKey::containers] = arr;
    config[configKey::defaultContainer] = (configType == ConfigTypes::ShadowSocks)
            ? configKey::amneziaSsxray
            : configKey::amneziaXray;
    if (description.isEmpty()) {
        config[configKey::description] = m_serversRepository->nextAvailableServerName();
    } else {
        config[configKey::description] = description;
    }
    config[configKey::hostName] = hostName;

    return config;
}

void ImportController::checkForMaliciousStrings(const QJsonObject &serverConfig, QString &warningText) const
{
    const QJsonArray &containers = serverConfig.value(configKey::containers).toArray();
    for (const QJsonValue &container : containers) {
        auto containerConfig = container.toObject();
        auto containerName = containerConfig[configKey::container].toString();
        if (containerName == ContainerUtils::containerToString(DockerContainer::OpenVpn)) {

            QString protocolConfig =
                    containerConfig[ProtocolUtils::protoToString(Proto::OpenVpn)].toObject()[configKey::lastConfig].toString();
            QString protocolConfigJson = QJsonDocument::fromJson(protocolConfig.toUtf8()).object()[configKey::config].toString();

            // https://github.com/OpenVPN/openvpn/blob/master/doc/man-sections/script-options.rst
            QStringList dangerousTags {
                "up", "tls-verify", "ipchange", "client-connect", "route-up", "route-pre-down", "client-disconnect", "down", "learn-address", "auth-user-pass-verify"
            };

            QStringList maliciousStrings;
            QStringList lines = protocolConfigJson.split('\n', Qt::SkipEmptyParts);

            for (const QString &rawLine : lines) {
                QString line = rawLine.trimmed();

                QString command = line.section(' ', 0, 0, QString::SectionSkipEmpty);
                if (dangerousTags.contains(command, Qt::CaseInsensitive)) {
                    maliciousStrings << rawLine;
                }
            }

            warningText = "This configuration contains an OpenVPN setup. OpenVPN configurations can include malicious "
                         "scripts, so only add it if you fully trust the provider of this config. ";

            if (!maliciousStrings.isEmpty()) {
                warningText += "<br>In the imported configuration, potentially dangerous lines were found:";
                for (const auto &string : maliciousStrings) {
                    warningText += QString("<br><i>%1</i>").arg(string);
                }
            }
        }
    }
}

void ImportController::processAmneziaConfig(QJsonObject &config) const
{
    auto containers = config.value(configKey::containers).toArray();
    for (auto i = 0; i < containers.size(); i++) {
        auto container = containers.at(i).toObject();
        auto dockerContainer = ContainerUtils::containerFromString(container.value(configKey::container).toString());
        if (ContainerUtils::isAwgContainer(dockerContainer) || dockerContainer == DockerContainer::WireGuard) {
            auto containerConfig = container.value(ContainerUtils::containerTypeToProtocolString(dockerContainer)).toObject();
            auto protocolConfig = containerConfig.value(configKey::lastConfig).toString();
            if (protocolConfig.isEmpty()) {
                return;
            }

            QJsonObject jsonConfig = QJsonDocument::fromJson(protocolConfig.toUtf8()).object();
            jsonConfig[configKey::mtu] =
                    ContainerUtils::isAwgContainer(dockerContainer) ? protocols::awg::defaultMtu : protocols::wireguard::defaultMtu;

            containerConfig[configKey::lastConfig] = QString(QJsonDocument(jsonConfig).toJson());

            container[ContainerUtils::containerTypeToProtocolString(dockerContainer)] = containerConfig;
            containers.replace(i, container);
            config.insert(configKey::containers, containers);
        }
    }
}
