#include <QDebug>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcessEnvironment>
#include <QSignalSpy>
#include <QUuid>
#include <QTest>

#include "utils/testCoreController.h"
#include "core/models/serverDescription.h"
#include "core/utils/serialization/serialization.h"
#include "core/utils/utilities.h"
#include "secureQSettings.h"
#include "utils/testUtils.h"
#include "vpnConnection.h"

using namespace amnezia;
using namespace amnezia::test;

class TestXraySerialization : public QObject
{
    Q_OBJECT

private:
    TestCoreController *m_coreController;
    SecureQSettings *m_settings;

    QJsonObject extractXrayConfig(const QString &data, ConfigTypes configType, const QString &description = "") const
    {
        QJsonParseError parserErr;
        QJsonDocument jsonConf = QJsonDocument::fromJson(data.toLocal8Bit(), &parserErr);

        QJsonObject xrayVpnConfig;
        xrayVpnConfig[configKey::config] = jsonConf.toJson().constData();
        QJsonObject lastConfig;
        lastConfig[configKey::lastConfig] = jsonConf.toJson().constData();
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
        config[configKey::defaultContainer] =
                (configType == ConfigTypes::ShadowSocks) ? configKey::amneziaSsxray : configKey::amneziaXray;
        if (description.isEmpty()) {
            config[configKey::description] = m_coreController->m_serversRepository->nextAvailableServerName();
        } else {
            config[configKey::description] = description;
        }
        config[configKey::hostName] = hostName;

        return config;
    }

private slots:
    void initTestCase()
    {
        QString testOrg = "AmneziaVPN-Test-" + QUuid::createUuid().toString();
        m_settings = new SecureQSettings(testOrg, "amnezia-client", nullptr, false);

        auto vpnConnection = QSharedPointer<VpnConnection>::create(nullptr, nullptr);

        m_coreController = new TestCoreController(vpnConnection, m_settings, nullptr, this);
    }

    void cleanupTestCase()
    {
        m_settings->clearSettings();
        delete m_coreController;
        delete m_settings;
    }

    void init()
    {
        m_settings->clearSettings();
        m_coreController->m_serversRepository->invalidateCache();
        if (m_coreController->m_serversModel) {
            m_coreController->m_serversModel->updateModel(QVector<ServerDescription>(), QString{});
        }
    }

    void testVless()
    {
        QString config = getEnvValue("THIRD_PARTY_VLESS_IMPORT_DATA");
        const bool synthetic = !isEnvValueConfigured(config);
        if (synthetic) {
            config = "vless://11111111-2222-4333-8444-555555555555@192.0.2.32:443"
                "?encryption=none&type=ws&security=tls&sni=example.org&host=example.org&path=%2Ffixture#SyntheticVLESS";
        }
        QVERIFY(config.startsWith("vless://"));
        QString prefix;
        QString errormsg;
        const auto decoded = serialization::vless::Deserialize(config, &prefix, &errormsg);
        QVERIFY(errormsg.isEmpty());
        QVERIFY(decoded.value("inbounds").isArray());
        const auto outbounds = decoded.value("outbounds").toArray();
        QCOMPARE(outbounds.size(), 1);
        const auto outbound = outbounds.first().toObject();
        QCOMPARE(outbound.value("protocol").toString(), QString("vless"));
        if (synthetic) {
            const auto server = outbound.value("settings").toObject().value("vnext").toArray().first().toObject();
            QCOMPARE(server.value("address").toString(), QString("192.0.2.32"));
            QCOMPARE(server.value("port").toInt(), 443);
            const auto user = server.value("users").toArray().first().toObject();
            QVERIFY(user.value("id").toString() == "11111111-2222-4333-8444-555555555555");
            QCOMPARE(user.value("encryption").toString(), QString("none"));
            const auto stream = outbound.value("streamSettings").toObject();
            QCOMPARE(stream.value("network").toString(), QString("ws"));
            QCOMPARE(stream.value("security").toString(), QString("tls"));
            QCOMPARE(stream.value("tlsSettings").toObject().value("serverName").toString(), QString("example.org"));
            QCOMPARE(stream.value("wsSettings").toObject().value("path").toString(), QString("/fixture"));
            QCOMPARE(stream.value("wsSettings").toObject().value("headers").toObject().value("Host").toString(),
                     QString("example.org"));
            QCOMPARE(prefix, QString("SyntheticVLESS"));
        }
        const auto result = m_coreController->m_importCoreController->extractConfigFromData(config);
        QCOMPARE(result.errorCode, ErrorCode::NoError);
        QVERIFY(!result.config.isEmpty());
        QCOMPARE(result.config.value(configKey::defaultContainer).toString(), configKey::amneziaXray);
        m_coreController->m_importCoreController->importConfig(result.config);
        QCOMPARE(m_coreController->m_serversRepository->serversCount(), 1);
        const auto id = m_coreController->m_serversRepository->defaultServerId();
        const auto stored = m_coreController->m_serversRepository->serverJsonById(id);
        QVERIFY(stored);
        const auto containers = stored->value(configKey::containers).toArray();
        QCOMPARE(containers.size(), 1);
        const auto cached = containers.first().toObject().value(configKey::xray).toObject()
                                .value(configKey::lastConfig).toString();
        const auto storedPayload = QJsonDocument::fromJson(cached.toUtf8()).object();
        QVERIFY(storedPayload.value("outbounds").toArray() == outbounds);
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.defaultServerId(), id);
        const auto persisted = reopened.serverJsonById(id);
        QVERIFY(persisted);
        QVERIFY(*persisted == *stored);
    }

    void testVmessNew()
    {
        QString config = getEnvValue("THIRD_PARTY_VMESS_NEW_IMPORT_DATA");
        const bool synthetic = !isEnvValueConfigured(config);
        if (synthetic) {
            config = "vmess://ws+tls:11111111-2222-4333-8444-555555555555-0@192.0.2.37:443"
                "?host=example.org&path=%2Ffixture&tlsServerName=example.org&allowInsecure=false#SyntheticVMessNew";
        }
        QVERIFY(config.startsWith("vmess://") && config.contains("@"));
        QString prefix;
        QString errormsg;
        const auto decoded = serialization::vmess_new::Deserialize(config, &prefix, &errormsg);
        QVERIFY(errormsg.isEmpty());
        QVERIFY(decoded.value("inbounds").isArray());
        QVERIFY(!decoded.contains("inbound"));
        const auto outbounds = decoded.value("outbounds").toArray();
        QCOMPARE(outbounds.size(), 1);
        const auto outbound = outbounds.first().toObject();
        QCOMPARE(outbound.value("protocol").toString(), QString("vmess"));
        if (synthetic) {
            const auto server = outbound.value("settings").toObject().value("vnext").toArray().first().toObject();
            QCOMPARE(server.value("address").toString(), QString("192.0.2.37"));
            QCOMPARE(server.value("port").toInt(), 443);
            const auto user = server.value("users").toArray().first().toObject();
            QVERIFY(user.value("id").toString() == "11111111-2222-4333-8444-555555555555");
            QCOMPARE(user.value("alterId").toInt(0), 0);
            QCOMPARE(user.value("security").toString("auto"), QString("auto"));
            const auto stream = outbound.value("streamSettings").toObject();
            QCOMPARE(stream.value("network").toString(), QString("ws"));
            QCOMPARE(stream.value("security").toString(), QString("tls"));
            const auto tls = stream.value("tlsSettings").toObject();
            QCOMPARE(tls.value("serverName").toString(), QString("example.org"));
            QVERIFY(!tls.contains("allowInsecure") || tls.value("allowInsecure").isBool());
            QVERIFY(!tls.value("allowInsecure").toBool());
            QCOMPARE(stream.value("wsSettings").toObject().value("path").toString(), QString("/fixture"));
            QCOMPARE(stream.value("wsSettings").toObject().value("headers").toObject().value("Host").toString(),
                     QString("example.org"));
            QCOMPARE(prefix, QString("SyntheticVMessNew"));
        }
        const auto result = m_coreController->m_importCoreController->extractConfigFromData(config);
        QCOMPARE(result.errorCode, ErrorCode::NoError);
        QVERIFY(!result.config.isEmpty());
        QCOMPARE(result.config.value(configKey::defaultContainer).toString(), configKey::amneziaXray);
        m_coreController->m_importCoreController->importConfig(result.config);
        QCOMPARE(m_coreController->m_serversRepository->serversCount(), 1);
        const auto id = m_coreController->m_serversRepository->defaultServerId();
        const auto stored = m_coreController->m_serversRepository->serverJsonById(id);
        QVERIFY(stored);
        const auto containers = stored->value(configKey::containers).toArray();
        QCOMPARE(containers.size(), 1);
        const auto cached = containers.first().toObject().value(configKey::xray).toObject()
                                .value(configKey::lastConfig).toString();
        const auto payload = QJsonDocument::fromJson(cached.toUtf8()).object();
        QVERIFY(payload.value("inbounds").isArray());
        QVERIFY(payload.value("outbounds").toArray() == outbounds);
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.defaultServerId(), id);
        const auto persisted = reopened.serverJsonById(id);
        QVERIFY(persisted);
        QVERIFY(*persisted == *stored);
    }

    void testVmess()
    {
        QString config = getEnvValue("THIRD_PARTY_VMESS_IMPORT_DATA");
        const bool synthetic = !isEnvValueConfigured(config);
        if (synthetic) {
            const QJsonObject uri {
                {"v", 2}, {"ps", "SyntheticVMess"}, {"add", "192.0.2.34"}, {"port", 443},
                {"id", "11111111-2222-4333-8444-555555555555"}, {"aid", 0},
                {"scy", "aes-128-gcm"}, {"net", "ws"}, {"type", "none"},
                {"tls", "tls"}, {"host", "example.org"}, {"path", "/fixture"}
            };
            config = "vmess://" + QString::fromLatin1(QJsonDocument(uri).toJson(QJsonDocument::Compact).toBase64());
        }
        QVERIFY(config.startsWith("vmess://"));
        QString prefix;
        QString errormsg;
        const auto decoded = serialization::vmess::Deserialize(config, &prefix, &errormsg);
        QVERIFY(errormsg.isEmpty());
        QVERIFY(decoded.value("inbounds").isArray());
        const auto outbounds = decoded.value("outbounds").toArray();
        QCOMPARE(outbounds.size(), 1);
        const auto outbound = outbounds.first().toObject();
        QCOMPARE(outbound.value("protocol").toString(), QString("vmess"));
        if (synthetic) {
            const auto server = outbound.value("settings").toObject().value("vnext").toArray().first().toObject();
            QCOMPARE(server.value("address").toString(), QString("192.0.2.34"));
            QCOMPARE(server.value("port").toInt(), 443);
            const auto user = server.value("users").toArray().first().toObject();
            QVERIFY(user.value("id").toString() == "11111111-2222-4333-8444-555555555555");
            // QJsonStruct F() omits fields equal to their protocol defaults.
            QCOMPARE(user.value("alterId").toInt(0), 0);
            QCOMPARE(user.value("security").toString(), QString("aes-128-gcm"));
            const auto stream = outbound.value("streamSettings").toObject();
            QCOMPARE(stream.value("network").toString(), QString("ws"));
            QCOMPARE(stream.value("security").toString(), QString("tls"));
            const auto tls = stream.value("tlsSettings").toObject();
            QCOMPARE(tls.value("serverName").toString(), QString("example.org"));
            QVERIFY(!tls.contains("allowInsecure") || tls.value("allowInsecure").isBool());
            QVERIFY(!tls.value("allowInsecure").toBool());
            QCOMPARE(stream.value("wsSettings").toObject().value("path").toString(), QString("/fixture"));
            QCOMPARE(prefix, QString("SyntheticVMess"));
        }
        const auto result = m_coreController->m_importCoreController->extractConfigFromData(config);
        QCOMPARE(result.errorCode, ErrorCode::NoError);
        QVERIFY(!result.config.isEmpty());
        QCOMPARE(result.config.value(configKey::defaultContainer).toString(), configKey::amneziaXray);
        m_coreController->m_importCoreController->importConfig(result.config);
        QCOMPARE(m_coreController->m_serversRepository->serversCount(), 1);
        const auto id = m_coreController->m_serversRepository->defaultServerId();
        const auto stored = m_coreController->m_serversRepository->serverJsonById(id);
        QVERIFY(stored);
        const auto containers = stored->value(configKey::containers).toArray();
        QCOMPARE(containers.size(), 1);
        const auto cached = containers.first().toObject().value(configKey::xray).toObject()
                                .value(configKey::lastConfig).toString();
        const auto storedPayload = QJsonDocument::fromJson(cached.toUtf8()).object();
        QVERIFY(storedPayload.value("outbounds").toArray() == outbounds);
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.defaultServerId(), id);
        const auto persisted = reopened.serverJsonById(id);
        QVERIFY(persisted);
        QVERIFY(*persisted == *stored);
    }

    void testTrojan()
    {
        QString config = getEnvValue("THIRD_PARTY_TROJAN_IMPORT_DATA");
        const bool synthetic = !isEnvValueConfigured(config);
        if (synthetic) {
            config = "trojan://synthetic-trojan-password@192.0.2.33:443"
                "?security=tls&sni=example.org#SyntheticTrojan";
        }
        QVERIFY(config.startsWith("trojan://"));
        QString prefix;
        QString errormsg;
        const auto decoded = serialization::trojan::Deserialize(config, &prefix, &errormsg);
        QVERIFY(errormsg.isEmpty());
        QVERIFY(decoded.value("inbounds").isArray());
        const auto outbounds = decoded.value("outbounds").toArray();
        QCOMPARE(outbounds.size(), 1);
        const auto outbound = outbounds.first().toObject();
        QCOMPARE(outbound.value("protocol").toString(), QString("trojan"));
        if (synthetic) {
            const auto servers = outbound.value("settings").toObject().value("servers").toArray();
            QCOMPARE(servers.size(), 1);
            const auto server = servers.first().toObject();
            QCOMPARE(server.value("address").toString(), QString("192.0.2.33"));
            QCOMPARE(server.value("port").toInt(), 443);
            QVERIFY(server.value("password").toString() == "synthetic-trojan-password");
            const auto stream = outbound.value("streamSettings").toObject();
            QCOMPARE(stream.value("security").toString(), QString("tls"));
            QCOMPARE(stream.value("tlsSettings").toObject().value("serverName").toString(), QString("example.org"));
            QCOMPARE(prefix, QString("SyntheticTrojan"));
        }
        const auto result = m_coreController->m_importCoreController->extractConfigFromData(config);
        QCOMPARE(result.errorCode, ErrorCode::NoError);
        QVERIFY(!result.config.isEmpty());
        QCOMPARE(result.config.value(configKey::defaultContainer).toString(), configKey::amneziaXray);
        m_coreController->m_importCoreController->importConfig(result.config);
        QCOMPARE(m_coreController->m_serversRepository->serversCount(), 1);
        const auto id = m_coreController->m_serversRepository->defaultServerId();
        const auto stored = m_coreController->m_serversRepository->serverJsonById(id);
        QVERIFY(stored);
        const auto containers = stored->value(configKey::containers).toArray();
        QCOMPARE(containers.size(), 1);
        const auto cached = containers.first().toObject().value(configKey::xray).toObject()
                                .value(configKey::lastConfig).toString();
        const auto storedPayload = QJsonDocument::fromJson(cached.toUtf8()).object();
        QVERIFY(storedPayload.value("outbounds").toArray() == outbounds);
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.defaultServerId(), id);
        const auto persisted = reopened.serverJsonById(id);
        QVERIFY(persisted);
        QVERIFY(*persisted == *stored);
    }

    void testSS()
    {
        QString config = getEnvValue("THIRD_PARTY_SHADOWSOCKS_IMPORT_DATA");
        const bool synthetic = !isEnvValueConfigured(config);
        if (synthetic) {
            config = "ss://" + QString::fromLatin1(QByteArray("aes-256-gcm:synthetic-password").toBase64())
                + "@192.0.2.31:8388#SyntheticSS";
        }
        QVERIFY(config.startsWith("ss://") && !config.contains("plugin="));
        QString prefix;
        QString errormsg;
        const auto decoded = serialization::ss::Deserialize(config, &prefix, &errormsg);
        QVERIFY(errormsg.isEmpty());
        QVERIFY(!decoded.isEmpty());
        QVERIFY(decoded.value("inbounds").isArray());
        const auto outbound = decoded.value("outbounds").toArray().first().toObject();
        QCOMPARE(outbound.value("protocol").toString(), QString("shadowsocks"));
        if (synthetic) {
            const auto server = outbound.value("settings").toObject().value("servers").toArray().first().toObject();
            QCOMPARE(server.value("address").toString(), QString("192.0.2.31"));
            QCOMPARE(server.value("port").toInt(), 8388);
            QCOMPARE(server.value("method").toString(), QString("aes-256-gcm"));
            QVERIFY(server.value("password").toString() == "synthetic-password");
            QCOMPARE(prefix, QString("SyntheticSS"));
        }
        const auto result = m_coreController->m_importCoreController->extractConfigFromData(config);
        QCOMPARE(result.errorCode, ErrorCode::NoError);
        QVERIFY(!result.config.isEmpty());
        QCOMPARE(result.config.value(configKey::defaultContainer).toString(), configKey::amneziaSsxray);
        m_coreController->m_importCoreController->importConfig(result.config);
        QCOMPARE(m_coreController->m_serversRepository->serversCount(), 1);
        const auto id = m_coreController->m_serversRepository->defaultServerId();
        const auto stored = m_coreController->m_serversRepository->serverJsonById(id);
        QVERIFY(stored);
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.defaultServerId(), id);
        const auto persisted = reopened.serverJsonById(id);
        QVERIFY(persisted);
        QVERIFY(*persisted == *stored);
    }

    void testSSd()
    {
        QString config = getEnvValue("THIRD_PARTY_SHADOWSOCKS_SUBSCRIPTION_IMPORT_DATA");
        const bool synthetic = !isEnvValueConfigured(config);
        if (synthetic) {
            const QJsonObject subscription {
                {"airport", "SyntheticSSD"}, {"port", 8388}, {"encryption", "aes-256-gcm"},
                {"password", "synthetic-ssd-password"},
                {"servers", QJsonArray {
                    QJsonObject {{"server", "192.0.2.35"}, {"remarks", "First"}},
                    QJsonObject {{"server", "192.0.2.36"}, {"port", 8389}, {"remarks", "Second"}}
                }}
            };
            config = "ssd://" + QString::fromLatin1(QJsonDocument(subscription).toJson(QJsonDocument::Compact).toBase64());
        }
        QVERIFY(config.startsWith("ssd://"));
        QString prefix;
        QStringList errors;
        const auto servers = serialization::ssd::Deserialize(config, &prefix, &errors);
        QVERIFY(errors.isEmpty());
        QVERIFY(!servers.isEmpty());
        if (synthetic) {
            QCOMPARE(prefix, QString("SyntheticSSD"));
            QCOMPARE(servers.size(), 2);
            for (int i = 0; i < 2; ++i) {
                const auto outbound = servers.at(i).second.value("outbounds").toArray().first().toObject();
                QCOMPARE(outbound.value("protocol").toString(), QString("shadowsocks"));
                const auto server = outbound.value("settings").toObject().value("servers").toArray().first().toObject();
                QCOMPARE(server.value("address").toString(), QString("192.0.2.%1").arg(35 + i));
                QCOMPARE(server.value("port").toInt(), 8388 + i);
                QCOMPARE(server.value("method").toString(), QString("aes-256-gcm"));
                QVERIFY(server.value("password").toString() == "synthetic-ssd-password");
            }
        }
        const auto result = m_coreController->m_importCoreController->extractConfigFromData(config);
        QCOMPARE(result.errorCode, ErrorCode::NoError);
        QVERIFY(!result.config.isEmpty());
        QCOMPARE(result.config.value(configKey::defaultContainer).toString(), configKey::amneziaSsxray);
        QCOMPARE(result.config.value(configKey::description).toString(), servers.first().first);
        m_coreController->m_importCoreController->importConfig(result.config);
        QCOMPARE(m_coreController->m_serversRepository->serversCount(), 1);
        const auto id = m_coreController->m_serversRepository->defaultServerId();
        const auto stored = m_coreController->m_serversRepository->serverJsonById(id);
        QVERIFY(stored);
        const auto containers = stored->value(configKey::containers).toArray();
        QCOMPARE(containers.size(), 1);
        const auto cached = containers.first().toObject().value(configKey::ssxray).toObject()
                                .value(configKey::lastConfig).toString();
        const auto payload = QJsonDocument::fromJson(cached.toUtf8()).object();
        QVERIFY(payload.value("outbounds") == servers.first().second.value("outbounds"));
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.defaultServerId(), id);
        const auto persisted = reopened.serverJsonById(id);
        QVERIFY(persisted);
        QVERIFY(*persisted == *stored);
    }
};

QTEST_MAIN(TestXraySerialization)
#include "testXraySerialization.moc"
