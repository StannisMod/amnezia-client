#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QDebug>
#include <QFile>
#include <QFileInfo>
#include <QUuid>
#include <QSignalSpy>
#include <QTest>

#include "utils/testCoreController.h"
#include "core/models/serverDescription.h"
#include "ui/models/serversModel.h"
#include "utils/testUtils.h"
#include "vpnConnection.h"
#include "secureQSettings.h"

using namespace amnezia;
using namespace amnezia::test;

class TestMultipleImports : public QObject
{
    Q_OBJECT

private:
    TestCoreController* m_coreController;
    SecureQSettings* m_settings;

    QString syntheticImportKey(DockerContainer type, const QString &description) {
        NativeServerConfig config;
        config.description = description;
        config.hostName = type == DockerContainer::Cloak ? "192.0.2.41" : "192.0.2.40";
        config.defaultContainer = type;
        ContainerConfig container;
        container.container = type;
        if (type == DockerContainer::SSXray) {
            XrayProtocolConfig protocol;
            protocol.serverConfig.isThirdPartyConfig = true;
            XrayClientConfig client;
            client.nativeConfig = "{\"inbounds\":[],\"outbounds\":[{\"protocol\":\"shadowsocks\","
                "\"settings\":{\"servers\":[{\"address\":\"192.0.2.42\",\"port\":8388,"
                "\"method\":\"aes-256-gcm\",\"password\":\"synthetic-password\"}]}}]}";
            protocol.setClientConfig(client);
            container.protocolConfig = protocol;
        } else {
            OpenVpnProtocolConfig protocol;
            protocol.serverConfig.isThirdPartyConfig = true;
            OpenVpnClientConfig client;
            client.nativeConfig = "client\ndev tun\nproto udp\nremote 192.0.2.40 1194\n";
            protocol.setClientConfig(client);
            container.protocolConfig = protocol;
        }
        config.containers[type] = container;
        return "vpn://" + QString::fromLatin1(qCompress(QJsonDocument(config.toJson()).toJson(), 8)
            .toBase64(QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
    }

    void serverImportTest(QSignalSpy &importFinishedSpy, QSignalSpy &defaultServerChangedSpy, const QString &key, const int &expected, const QString &expectedDescription) {
        auto importResult = m_coreController->m_importCoreController->extractConfigFromData(key);
        QVERIFY2(importResult.errorCode == ErrorCode::NoError, qPrintable(QString("Import should succeed, expected times: %1").arg(expected)));

        m_coreController->m_importCoreController->importConfig(importResult.config);

        QVERIFY2(importFinishedSpy.count() == expected, qPrintable(QString("importFinished signal should be emitted times: %1").arg(expected)));
        QVERIFY2(defaultServerChangedSpy.count() == expected-1, qPrintable(QString("defaultServerChanged signal should be emitted times: %1").arg(expected-1)));
        QVERIFY2(m_coreController->m_serversRepository->serversCount() == expected, qPrintable(QString("After import servers count should be: %1").arg(expected)));
        if (m_coreController->m_serversModel) {
            QVERIFY2(m_coreController->m_serversModel->rowCount() == expected, qPrintable(QString("After import model row count should be: %1").arg(expected)));
        }
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == expected-1, qPrintable(QString("Default server index should be: %1").arg(expected-1)));

        const auto description = serverDescriptionAt(m_coreController->m_serversRepository, expected-1);
        QVERIFY2(description.has_value(), "Server config should exist");
        Q_UNUSED(expectedDescription);
        QCOMPARE(*description, importResult.config.value(configKey::description).toString());

        if (m_coreController->m_serversModel) {
            QString modelDesc = m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(expected-1, 0), ServersModel::NameRole).toString();
            const auto name = importResult.config.value(configKey::name).toString();
            QCOMPARE(modelDesc, name.isEmpty() ? *description : name);
        }
    }

private slots:
    void initTestCase() {
        QString testOrg = "AmneziaVPN-Test-" + QUuid::createUuid().toString();
        m_settings = new SecureQSettings(testOrg, "amnezia-client", nullptr, false);
        
        auto vpnConnection = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        
        m_coreController = new TestCoreController(vpnConnection, m_settings, nullptr, this);
    }

    void cleanupTestCase() {
        m_settings->clearSettings();
        delete m_coreController;
        delete m_settings;
    }

    void init() {
        m_settings->clearSettings();
        m_coreController->m_serversRepository->invalidateCache();
        if (m_coreController->m_serversModel) {
            m_coreController->m_serversModel->updateModel(QVector<ServerDescription>(), QString{});
        }
    }

    void testMultipleImports() {
        QString awgKey = getEnvValue("THIRD_PARTY_AWG_VPN_KEY");
        QString xrayKey = getEnvValue("THIRD_PARTY_XRAY_VPN_KEY");
        QString wgKey = getEnvValue("THIRD_PARTY_WIRE_GUARD_VPN_KEY");
        QString ovpnKey = getEnvValue("THIRD_PARTY_OPEN_VPN_KEY");
        QString cloakKey = getEnvValue("THIRD_PARTY_CLOAK_VPN_KEY");
        QString ssKey = getEnvValue("THIRD_PARTY_SS_VPN_KEY");
        QString premKey = getEnvValue("THIRD_PARTY_PREMIUM_VPN_KEY");

        logEnvValueState("THIRD_PARTY_AWG_VPN_KEY");
        logEnvValueState("THIRD_PARTY_XRAY_VPN_KEY");
        logEnvValueState("THIRD_PARTY_WIRE_GUARD_VPN_KEY");
        logEnvValueState("THIRD_PARTY_OPEN_VPN_KEY");
        logEnvValueState("THIRD_PARTY_CLOAK_VPN_KEY");
        logEnvValueState("THIRD_PARTY_SS_VPN_KEY");
        logEnvValueState("THIRD_PARTY_PREMIUM_VPN_KEY");

        if (!isEnvValueConfigured(awgKey)) awgKey = syntheticNativeKey(DockerContainer::Awg2);
        if (!isEnvValueConfigured(xrayKey)) xrayKey = syntheticNativeKey(DockerContainer::Xray);
        if (!isEnvValueConfigured(wgKey)) wgKey = syntheticNativeKey(DockerContainer::WireGuard);
        if (!isEnvValueConfigured(ovpnKey)) ovpnKey = syntheticImportKey(DockerContainer::OpenVpn, "OpenVPN Server");
        if (!isEnvValueConfigured(cloakKey)) cloakKey = syntheticImportKey(DockerContainer::Cloak, "Cloak Server");
        if (!isEnvValueConfigured(ssKey)) ssKey = syntheticImportKey(DockerContainer::SSXray, "ShadowSocks Server");
        if (!isEnvValueConfigured(premKey)) {
            const QJsonObject premium {
                {configKey::configVersion, 2}, {"description", "Amnezia Premium"},
                {"name", "Synthetic Premium"},
                {"api_config", QJsonObject {{"service_type", "amnezia-premium"},
                    {"service_protocol", "awg"}, {"user_country_code", "ZZ"}}},
                {"auth_data", QJsonObject {{"api_key", "synthetic-api-key"}}}
            };
            premKey = QString::fromUtf8(QJsonDocument(premium).toJson(QJsonDocument::Compact));
        }

        QSignalSpy importFinishedSpy(m_coreController->m_importCoreController, &ImportController::importFinished);
        QSignalSpy defaultServerChangedSpy(m_coreController->m_serversRepository, &SecureServersRepository::defaultServerChanged);
        
        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 0, "Initial servers count should be 0");
        if (m_coreController->m_serversModel) {
            QVERIFY2(m_coreController->m_serversModel->rowCount() == 0, "Initial model row count should be 0");
        }

        serverImportTest(importFinishedSpy, defaultServerChangedSpy, awgKey,   1, "AWG Server");
        serverImportTest(importFinishedSpy, defaultServerChangedSpy, xrayKey,  2, "Xray Server");
        serverImportTest(importFinishedSpy, defaultServerChangedSpy, wgKey,    3, "WireGuard Server");
        serverImportTest(importFinishedSpy, defaultServerChangedSpy, ovpnKey,  4, "OpenVPN Server");
        serverImportTest(importFinishedSpy, defaultServerChangedSpy, cloakKey, 5, "Cloak Server");
        serverImportTest(importFinishedSpy, defaultServerChangedSpy, ssKey,    6, "ShadowSocks Server");
        serverImportTest(importFinishedSpy, defaultServerChangedSpy, premKey,  7, "Amnezia Premium");
        QCOMPARE(m_coreController->m_serversRepository->serversCount(), 7);
        QVERIFY(m_coreController->m_serversModel);
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.serversCount(), 7);
        const auto defaultId = m_coreController->m_serversRepository->defaultServerId();
        QCOMPARE(reopened.defaultServerId(), defaultId);
        QStringList ids;
        for (int row = 0; row < 7; ++row) {
            const auto id = m_coreController->m_serversRepository->serverIdAt(row);
            QVERIFY(!ids.contains(id));
            ids.append(id);
            QCOMPARE(reopened.serverIdAt(row), id);
            const auto before = m_coreController->m_serversRepository->serverJsonById(id);
            const auto after = reopened.serverJsonById(id);
            QVERIFY(before && after);
            QVERIFY(*before == *after);
            const auto index = m_coreController->m_serversModel->index(row, 0);
            QCOMPARE(m_coreController->m_serversModel->data(index, ServersModel::ServerIdRole).toString(), id);
            QCOMPARE(m_coreController->m_serversModel->data(index, ServersModel::IsDefaultRole).toBool(), row == 6);
        }
    }

    void testMultipleImportsRemoval() {
        QString awgKey = getEnvValue("THIRD_PARTY_AWG_VPN_KEY");
        QString xrayKey = getEnvValue("THIRD_PARTY_XRAY_VPN_KEY");

        if (!isEnvValueConfigured(awgKey)) awgKey = syntheticNativeKey(DockerContainer::Awg2);
        if (!isEnvValueConfigured(xrayKey)) xrayKey = syntheticNativeKey(DockerContainer::Xray);

        QSignalSpy importFinishedSpy(m_coreController->m_importCoreController, &ImportController::importFinished);
        QSignalSpy defaultServerChangedSpy(m_coreController->m_serversRepository, &SecureServersRepository::defaultServerChanged);
        QSignalSpy serverRemovedSpy(m_coreController->m_serversRepository, &SecureServersRepository::serverRemoved);
        
        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 0, "Initial servers count should be 0");

        auto importResult1 = m_coreController->m_importCoreController->extractConfigFromData(awgKey);
        QVERIFY2(importResult1.errorCode == ErrorCode::NoError, "First import should succeed");
        m_coreController->m_importCoreController->importConfig(importResult1.config);
        const auto firstId = m_coreController->m_serversRepository->defaultServerId();
        
        auto importResult2 = m_coreController->m_importCoreController->extractConfigFromData(xrayKey);
        QVERIFY2(importResult2.errorCode == ErrorCode::NoError, "Second import should succeed");
        m_coreController->m_importCoreController->importConfig(importResult2.config);
        const auto secondId = m_coreController->m_serversRepository->defaultServerId();
        QVERIFY(firstId != secondId);
        
        QVERIFY2(importFinishedSpy.count() == 2, "importFinished signal should be emitted twice");
        QVERIFY2(defaultServerChangedSpy.count() == 1, "defaultServerChanged signal should be emitted once (0->1, first import doesn't emit)");
        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 2, "After two imports servers count should be 2");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 1, "Second server should be default");
        
        const auto description0 = serverDescriptionAt(m_coreController->m_serversRepository, 0);
        const auto description1 = serverDescriptionAt(m_coreController->m_serversRepository, 1);
        QVERIFY2(description0.has_value() && description1.has_value(), "Server configs should exist");
        QCOMPARE(*description0, importResult1.config.value(configKey::description).toString());
        QCOMPARE(*description1, importResult2.config.value(configKey::description).toString());

        defaultServerChangedSpy.clear();
        serverRemovedSpy.clear();

        m_coreController->m_serversController->removeServer(m_coreController->m_serversController->getServerId(0));
        
        QVERIFY2(serverRemovedSpy.count() == 1, "serverRemoved signal should be emitted");
        QVERIFY2(serverRemovedSpy.at(0).at(1).toInt() == 0, "serverRemoved should emit removed index 0");
        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 1, "After removing first server, servers count should be 1");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 0, "After removing first server, default index should be 0");
        QCOMPARE(m_coreController->m_serversRepository->defaultServerId(), secondId);
        QVERIFY(!m_coreController->m_serversRepository->serverJsonById(firstId));
        
        const auto remainingDescription = serverDescriptionAt(m_coreController->m_serversRepository, 0);
        QVERIFY2(remainingDescription.has_value(), "Server config should exist");
        QCOMPARE(*remainingDescription, *description1);
        
        if (m_coreController->m_serversModel) {
            QVERIFY2(m_coreController->m_serversModel->rowCount() == 1, "After removing first server, model row count should be 1");
            QString modelDesc = m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(0, 0), ServersModel::NameRole).toString();
            QCOMPARE(modelDesc, *description1);
        }

        defaultServerChangedSpy.clear();
        serverRemovedSpy.clear();

        m_coreController->m_serversController->removeServer(m_coreController->m_serversController->getServerId(0));
        
        QVERIFY2(serverRemovedSpy.count() == 1, "serverRemoved signal should be emitted");
        QVERIFY2(serverRemovedSpy.at(0).at(1).toInt() == 0, "serverRemoved should emit removed index 0");
        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 0, "After removing last server, servers count should be 0");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 0, "After removing last server, default index should be 0");
        
        if (m_coreController->m_serversModel) {
            QVERIFY2(m_coreController->m_serversModel->rowCount() == 0, "After removing last server, model row count should be 0");
        }
        QVERIFY(!m_coreController->m_serversRepository->serverJsonById(secondId));
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.serversCount(), 0);
    }

    void testListImports() {
        const QString dnsListPath = QFINDTESTDATA("data/dns_list.json");
        const QString ipListPath = QFINDTESTDATA("data/ip_list.json");

        QVERIFY2(!dnsListPath.isEmpty(), "data/dns_list.json not found");
        QVERIFY2(!ipListPath.isEmpty(), "data/ip_list.json not found");

        QSignalSpy dnsErrorOccurredSpy(m_coreController->m_allowedDnsUiController, &AllowedDnsUiController::errorOccurred);
        QSignalSpy dnsFinishedSpy(m_coreController->m_allowedDnsUiController, &AllowedDnsUiController::finished);

        QSignalSpy ipErrorOccurredSpy(m_coreController->m_ipSplitTunnelingUiController, &IpSplitTunnelingUiController::errorOccurred);
        QSignalSpy ipFinishedSpy(m_coreController->m_ipSplitTunnelingUiController, &IpSplitTunnelingUiController::finished);

        m_coreController->m_allowedDnsUiController->importDns(dnsListPath, true);
        if (dnsErrorOccurredSpy.count() > 0) {
            qWarning() << "(dns) errorOccurred:" << dnsErrorOccurredSpy.at(0).at(0).toString();
        }
        QVERIFY2(dnsErrorOccurredSpy.count() == 0, "(dns) errorOccurred signal should NOT be emitted");
        QVERIFY2(dnsFinishedSpy.count() == 1, "(dns) finished signal should be emitted");

        m_coreController->m_ipSplitTunnelingUiController->importSites(ipListPath, true);
        if (ipErrorOccurredSpy.count() > 0) {
            qWarning() << "(ip) errorOccurred:" << ipErrorOccurredSpy.at(0).at(0).toString();
        }
        QVERIFY2(ipErrorOccurredSpy.count() == 0, "(ip) errorOccurred signal should NOT be emitted");
        QVERIFY2(ipFinishedSpy.count() == 1, "(ip) finished signal should be emitted");
    }
};

QTEST_MAIN(TestMultipleImports)
#include "testMultipleImports.moc"
