#include "utils/testUtils.h"

#include <QByteArray>
#include <QDebug>
#include <QJsonDocument>
#include <QJsonArray>

#include "core/repositories/secureServersRepository.h"
#include "core/utils/serverConfigUtils.h"

namespace amnezia::test
{

QString syntheticNativeKey(DockerContainer type)
{
    if (type != DockerContainer::Awg2 && type != DockerContainer::Xray
        && type != DockerContainer::WireGuard) return {};
    NativeServerConfig config;
    config.description = type == DockerContainer::Awg2 ? "AWG Server"
        : type == DockerContainer::WireGuard ? "WireGuard Server" : "Xray Server";
    config.hostName = type == DockerContainer::Awg2 ? "192.0.2.20"
        : type == DockerContainer::WireGuard ? "192.0.2.22" : "192.0.2.21";
    config.defaultContainer = type;
    ContainerConfig container;
    container.container = type;
    if (type == DockerContainer::WireGuard) {
        WireGuardProtocolConfig protocol;
        protocol.serverConfig.isThirdPartyConfig = true;
        protocol.serverConfig.port = "51820";
        protocol.serverConfig.transportProto = "udp";
        WireGuardClientConfig client{};
        client.hostName = config.hostName;
        client.port = 51820;
        client.clientIp = "10.9.0.2";
        client.clientPrivateKey = QString::fromLatin1(QByteArray(32, 'a').toBase64());
        client.serverPublicKey = QString::fromLatin1(QByteArray(32, 'b').toBase64());
        client.nativeConfig = "[Interface]\nPrivateKey = " + client.clientPrivateKey
            + "\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = " + client.serverPublicKey
            + "\nEndpoint = 192.0.2.22:51820\nAllowedIPs = 0.0.0.0/0\n";
        protocol.setClientConfig(client);
        container.protocolConfig = protocol;
    } else if (type == DockerContainer::Awg2) {
        AwgProtocolConfig protocol;
        protocol.serverConfig.isThirdPartyConfig = true;
        protocol.serverConfig.protocolVersion = "2";
        protocol.serverConfig.port = "51820";
        protocol.serverConfig.transportProto = "udp";
        AwgClientConfig client{};
        client.hostName = config.hostName;
        client.port = 51820;
        client.clientIp = "10.8.0.2";
        client.clientPrivateKey = QString::fromLatin1(QByteArray(32, 'a').toBase64());
        client.serverPublicKey = QString::fromLatin1(QByteArray(32, 'b').toBase64());
        client.nativeConfig = "[Interface]\nPrivateKey = " + client.clientPrivateKey
            + "\nAddress = 10.8.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\n"
              "S1 = 0\nS2 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n"
              "[Peer]\nPublicKey = " + client.serverPublicKey
            + "\nEndpoint = 192.0.2.20:51820\nAllowedIPs = 0.0.0.0/0\n";
        protocol.setClientConfig(client);
        container.protocolConfig = protocol;
    } else {
        XrayProtocolConfig protocol;
        protocol.serverConfig.isThirdPartyConfig = true;
        protocol.serverConfig.port = "443";
        protocol.serverConfig.transport = "tcp";
        protocol.serverConfig.security = "none";
        XrayClientConfig client;
        client.id = "b1223344-5566-4788-9900-aabbccddeeff";
        client.nativeConfig = QString::fromUtf8(QJsonDocument(QJsonObject {
            {"outbounds", QJsonArray {QJsonObject {
                {"protocol", "vless"},
                {"settings", QJsonObject {{"vnext", QJsonArray {QJsonObject {
                    {"address", config.hostName}, {"port", 443},
                    {"users", QJsonArray {QJsonObject {{"id", client.id}, {"encryption", "none"}}}}
                }}}}},
                {"streamSettings", QJsonObject {{"network", "tcp"}, {"security", "none"}}}
            }}}
        }).toJson(QJsonDocument::Compact));
        protocol.setClientConfig(client);
        container.protocolConfig = protocol;
    }
    config.containers[type] = container;
    return "vpn://" + QString::fromLatin1(qCompress(QJsonDocument(config.toJson()).toJson(), 8)
        .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

QString getEnvValue(const QString &key)
{
    const QByteArray keyUtf8 = key.toUtf8();
    if (qEnvironmentVariableIsSet(keyUtf8.constData())) {
        return qEnvironmentVariable(keyUtf8.constData());
    }

    return QString();
}

void logEnvValueState(const QString &key)
{
    const QString value = getEnvValue(key);
    qInfo().noquote() << QString("%1: configured=%2 length=%3")
                             .arg(key,
                                  isEnvValueConfigured(value) ? "yes" : "no",
                                  QString::number(value.size()));
}

bool isEnvValueConfigured(const QString &value)
{
    const QString trimmed = value.trimmed();
    if (trimmed.isEmpty()) {
        return false;
    }
    if (trimmed.endsWith(QStringLiteral("_config_string"))) {
        return false;
    }
    return true;
}

std::optional<QString> serverDescription(SecureServersRepository *repo, const QString &serverId)
{
    switch (repo->serverKind(serverId)) {
    case serverConfigUtils::ConfigType::SelfHostedAdmin: {
        const auto cfg = repo->selfHostedAdminConfig(serverId);
        return cfg ? std::optional<QString>(cfg->description) : std::nullopt;
    }
    case serverConfigUtils::ConfigType::SelfHostedUser: {
        const auto cfg = repo->selfHostedUserConfig(serverId);
        return cfg ? std::optional<QString>(cfg->description) : std::nullopt;
    }
    case serverConfigUtils::ConfigType::Native: {
        const auto cfg = repo->nativeConfig(serverId);
        return cfg ? std::optional<QString>(cfg->description) : std::nullopt;
    }
    case serverConfigUtils::ConfigType::AmneziaPremiumV2: {
        const auto cfg = repo->apiV2Config(serverId);
        return cfg ? std::optional<QString>(cfg->description) : std::nullopt;
    }
    default:
        return std::nullopt;
    }
}

std::optional<QString> serverDescriptionAt(SecureServersRepository *repo, int index)
{
    return serverDescription(repo, repo->serverIdAt(index));
}

} // namespace amnezia::test
