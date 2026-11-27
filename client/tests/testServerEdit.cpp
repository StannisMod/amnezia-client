#include <QJsonDocument>
#include <QJsonObject>
#include <QUuid>
#include <QSignalSpy>
#include <QTest>
#include <QTcpServer>
#include <QTcpSocket>
#include <QThreadPool>
#include <libssh/libssh.h>

#include "utils/testCoreController.h"
#include "core/models/serverDescription.h"
#include "ui/models/serversModel.h"
#include "utils/testUtils.h"
#include "vpnConnection.h"
#include "secureQSettings.h"
#include "core/controllers/connectionController.h"
#include "core/models/selfhosted/twoHopConnectionCheck.h"

using namespace amnezia;
using namespace amnezia::test;

class TestServerEdit : public QObject
{
    Q_OBJECT

private:
    TestCoreController* m_coreController = nullptr;
    SecureQSettings* m_settings = nullptr;

private slots:
    void initTestCase() {
        // QTEST_MAIN bypasses the application's main(), including libssh's
        // explicit initialization required by the Windows SSH backend.
        QCOMPARE(ssh_init(), SSH_OK);
        QString testOrg = "AmneziaVPN-Test-" + QUuid::createUuid().toString();
        m_settings = new SecureQSettings(testOrg, "amnezia-client", nullptr, false);
        
        auto vpnConnection = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        m_coreController = new TestCoreController(vpnConnection, m_settings, nullptr, this);
    }

    void cleanupTestCase() {
        if (m_settings) {
            m_settings->clearSettings();
        }
        delete m_coreController;
        delete m_settings;
        ssh_finalize();
    }

    void init() {
        m_settings->clearSettings();
        m_coreController->m_serversRepository->invalidateCache();
        if (m_coreController->m_serversModel) {
            m_coreController->m_serversModel->updateModel(QVector<ServerDescription>(), QString{});
        }
    }

    void testVpnDomainPreservesSshAndRoundTrips() {
        SelfHostedAdminServerConfig config = SelfHostedAdminServerConfig::fromJson({
            {configKey::hostName, "192.0.2.10"}, {configKey::userName, "root"},
            {configKey::password, "test-secret"}, {configKey::port, 22}
        });
        config.defaultContainer = DockerContainer::Awg2;
        AwgProtocolConfig awg;
        AwgClientConfig client{};
        client.hostName = config.hostName;
        client.port = 51820;
        client.clientPrivateKey = "PRIVATE";
        client.serverPublicKey = "PUBLIC";
        client.presharedKey = "PSK";
        client.nativeConfig = "[Interface]\nPrivateKey = PRIVATE\n[Peer]\nPublicKey = PUBLIC\nEndpoint = 192.0.2.10:51820\n";
        awg.setClientConfig(client);
        ContainerConfig container;
        container.container = config.defaultContainer;
        container.protocolConfig = awg;
        config.containers[config.defaultContainer] = container;
        auto *repository = m_coreController->m_serversRepository;
        const QString id = repository->addServer("domain-test", config.toJson(), serverConfigUtils::ConfigType::SelfHostedAdmin);
        auto *servers = m_coreController->m_serversController;
        QVERIFY(servers->setVpnHostName(id, " VPN.Example.org "));
        const auto saved = repository->selfHostedAdminConfig(id);
        QVERIFY(saved.has_value());
        QCOMPARE(saved->credentials().hostName, "192.0.2.10");
        QCOMPARE(saved->vpnHostName, "vpn.example.org");
        // Endpoint edits must not replace keys or mutate cached client profiles.
        QCOMPARE(saved->containerConfig(config.defaultContainer).protocolConfig.getClientConfigJson().value(configKey::hostName).toString(), "192.0.2.10");

        VpnConnection vpn(repository, m_coreController->m_appSettingsRepository);
        ConnectionController connections(repository, m_coreController->m_appSettingsRepository, &vpn);
        QJsonObject prepared;
        DockerContainer selected = DockerContainer::None;
        QCOMPARE(connections.prepareConnection(id, prepared, selected), ErrorCode::NoError);
        QCOMPARE(prepared.value(configKey::hostName).toString(), "vpn.example.org");
        const auto data = prepared.value(ProtocolUtils::key_proto_config_data(Proto::Awg)).toObject();
        QCOMPARE(data.value(configKey::hostName).toString(), "vpn.example.org");
        QCOMPARE(data.value(configKey::clientPrivKey).toString(), "PRIVATE");
        QVERIFY(data.value(configKey::config).toString().contains("Endpoint = vpn.example.org:51820"));

        const auto exported = m_coreController->m_exportController->generateFullAccessConfig(id);
        QCOMPARE(exported.errorCode, ErrorCode::NoError);
        const auto imported = m_coreController->m_importCoreController->extractConfigFromData(exported.config);
        QCOMPARE(imported.errorCode, ErrorCode::NoError);
        const auto restored = SelfHostedAdminServerConfig::fromJson(imported.config);
        QCOMPARE(restored.hostName, "192.0.2.10");
        QCOMPARE(restored.vpnHostName, "vpn.example.org");

        QVERIFY(!servers->setVpnHostName(id, "https://wrong.example.org/path"));
        QCOMPARE(servers->vpnHostName(id), "vpn.example.org");
        QVERIFY(servers->setVpnHostName(id, ""));
        QCOMPARE(connections.prepareConnection(id, prepared, selected), ErrorCode::NoError);
        QCOMPARE(prepared.value(configKey::hostName).toString(), "192.0.2.10");
        QObject deployment, other;
        QSignalSpy requests(&connections, &ConnectionController::openConnectionRequested);
        QVERIFY(connections.reserveDeployment(&deployment));
        QVERIFY(!connections.reserveDeployment(&other));
        QCOMPARE(connections.openConnection(id), ErrorCode::InternalError);
        QCOMPARE(requests.count(), 0);
        connections.releaseDeployment(&other); // Cannot release another owner.
        QCOMPARE(connections.openConnection(id), ErrorCode::InternalError);
        connections.releaseDeployment(&deployment);
        {
            QObject temporaryOwner;
            QVERIFY(connections.reserveDeployment(&temporaryOwner));
        }
        QVERIFY(connections.reserveDeployment(&deployment)); // Destroyed owner is released.
        connections.releaseDeployment(&deployment);
        // Observe enqueueing only: do not start a real VPN in this unit fixture.
        QObject::disconnect(&connections, nullptr, &connections, nullptr);
        QCOMPARE(connections.openConnection(id), ErrorCode::NoError);
        QCOMPARE(requests.count(), 1);
        QCOMPARE(vpn.connectionState(), Vpn::Disconnected);
        QVERIFY(!connections.isDisconnected()); // Queued connect closes the reverse race.
        QVERIFY(!connections.reserveDeployment(&deployment));
    }

    void testNativeRestoreWaitsForDeploymentAndReleasesQueuedReservation() {
        auto *repository = m_coreController->m_serversRepository;
        VpnConnection vpn(repository, m_coreController->m_appSettingsRepository);
        ConnectionController connections(repository, m_coreController->m_appSettingsRepository, &vpn);
        QSignalSpy restored(&connections, &ConnectionController::restoreConnectionRequested);
        QObject deployment, other;
        QVERIFY(connections.reserveDeployment(&deployment));
        connections.restoreConnection();
        connections.restoreConnection(); // Coalesce while owner is in flight.
        QCOMPARE(restored.count(), 0);
        QVERIFY(!connections.isDisconnected());
        connections.releaseDeployment(&other);
        QCOMPARE(restored.count(), 0);
        connections.releaseDeployment(&deployment);
        QCOMPARE(restored.count(), 1);
        QVERIFY(!connections.reserveDeployment(&other)); // Restore queued, not delivered.
        QCOMPARE(connections.openConnection("unused"), ErrorCode::InternalError);
        QTRY_VERIFY(connections.isDisconnected());
        QVERIFY(connections.reserveDeployment(&other));
        connections.releaseDeployment(&other);
        {
            QObject temporaryOwner;
            QVERIFY(connections.reserveDeployment(&temporaryOwner));
            connections.restoreConnection();
            QCOMPARE(restored.count(), 1);
        }
        QCOMPARE(restored.count(), 2); // Owner destruction cannot lose restore.
        QVERIFY(!connections.reserveDeployment(&other));
        QTRY_VERIFY(connections.isDisconnected());
        QVERIFY(connections.reserveDeployment(&other));
        connections.releaseDeployment(&other);
    }

    void testTwoHopNativeUpdateAndClientSettingsGuards() {
        NativeServerConfig config;
        config.description = "two-hop settings guard";
        config.hostName = "127.0.0.1";
        config.defaultContainer = DockerContainer::WireGuard;
        ContainerConfig container;
        container.container = config.defaultContainer;
        WireGuardProtocolConfig protocol;
        protocol.serverConfig.isThirdPartyConfig = true;
        WireGuardClientConfig client{};
        client.mtu = "1280";
        protocol.setClientConfig(client);
        container.protocolConfig = protocol;
        const QString pairId = QUuid::createUuid().toString(QUuid::WithoutBraces);
        const TwoHopHealthEndpoint health {pairId, "10.200.0.1", 18081, QByteArray(32, 'k')};
        container.twoHopHealth = health.toJson();
        config.containers[config.defaultContainer] = container;
        auto *repository = m_coreController->m_serversRepository;
        QVERIFY(repository->saveTwoHopNativeDurably(pairId, config.toJson()));
        const auto before = repository->serverJsonById(pairId);
        QVERIFY(before);
        auto *controller = m_coreController->m_installUiController;
        qRegisterMetaType<ErrorCode>();
        QSignalSpy error(controller, &InstallUiController::installationErrorOccurred);
        QSignalSpy busy(controller, &InstallUiController::serverIsBusy);
        QSignalSpy finished(controller, &InstallUiController::updateContainerFinished);
        QSignalSpy edited(repository, &SecureServersRepository::serverEdited);
        controller->updateProtocolSoftware(pairId, static_cast<int>(config.defaultContainer));
        QCOMPARE(error.count(), 1);
        QCOMPARE(error.first().first().toInt(), static_cast<int>(ErrorCode::ProtocolUpdateRejected));
        QCOMPARE(busy.count(), 0); // Rejected synchronously before scheduling SSH.
        QCOMPARE(finished.count(), 0);
        QCOMPARE(edited.count(), 0);
        QCOMPARE(repository->serverJsonById(pairId), before);

        auto changed = container;
        auto editedProtocol = protocol;
        client.mtu = "1360";
        editedProtocol.setClientConfig(client);
        changed.protocolConfig = editedProtocol;
        changed.twoHopHealth = QJsonObject {{"verificationKey", "must-not-replace-pin"}};
        QCOMPARE(m_coreController->m_installController->updateClientConfig(
                     pairId, config.defaultContainer, changed), ErrorCode::NoError);
        QCOMPARE(changed.twoHopHealth, container.twoHopHealth);
        const auto saved = repository->nativeConfig(pairId);
        QVERIFY(saved);
        QCOMPARE(saved->containerConfig(config.defaultContainer).twoHopHealth, container.twoHopHealth);
        SecureServersRepository reopened(m_settings);
        const auto persisted = reopened.nativeConfig(pairId);
        QVERIFY(persisted);
        QCOMPARE(persisted->containerConfig(config.defaultContainer).twoHopHealth, container.twoHopHealth);
        QCOMPARE(persisted->containerConfig(config.defaultContainer).protocolConfig.getClientConfigJson()
                     .value(configKey::mtu).toString(), QStringLiteral("1360"));
    }

    void testSoftwareUpdateWithSingleGlobalWorker_data() {
        QTest::addColumn<int>("containerIndex");
        QTest::addColumn<bool>("headerProtection");
        QTest::newRow("wireguard") << static_cast<int>(DockerContainer::WireGuard) << false;
        QTest::newRow("awg2-compatible") << static_cast<int>(DockerContainer::Awg2) << false;
        QTest::newRow("awg3-protected") << static_cast<int>(DockerContainer::Awg2) << true;
    }

    void testSoftwareUpdateWithSingleGlobalWorker() {
        QFETCH(int, containerIndex);
        QFETCH(bool, headerProtection);
        QTcpServer endpoint;
        QVERIFY(endpoint.listen(QHostAddress::LocalHost));
        bool reachedSsh = false;
        connect(&endpoint, &QTcpServer::newConnection, &endpoint, [&]() {
            reachedSsh = true;
            while (endpoint.hasPendingConnections()) {
                auto *socket = endpoint.nextPendingConnection();
                socket->abort(); // Fail SSH before authentication or commands.
                socket->deleteLater();
            }
        });
        SelfHostedAdminServerConfig config = SelfHostedAdminServerConfig::fromJson({
            {configKey::hostName, "127.0.0.1"}, {configKey::userName, "test"},
            {configKey::password, "test-only"}, {configKey::port, endpoint.serverPort()}
        });
        config.defaultContainer = static_cast<DockerContainer>(containerIndex);
        ContainerConfig container;
        container.container = config.defaultContainer;
        if (config.defaultContainer == DockerContainer::Awg2) {
            AwgProtocolConfig awg;
            awg.serverConfig.cookieReplyPacketJunkSize = "0";
            awg.serverConfig.transportPacketJunkSize = "0";
            if (headerProtection) awg.serverConfig.headerProtectionKey = "test-protection";
            container.protocolConfig = awg;
        } else {
            container.protocolConfig = WireGuardProtocolConfig{};
        }
        config.containers[config.defaultContainer] = container;
        const QString id = m_coreController->m_serversRepository->addServer(
                "software-update-pool-test", config.toJson(), serverConfigUtils::ConfigType::SelfHostedAdmin);
        const auto before = m_coreController->m_serversRepository->selfHostedAdminConfig(id)->toJson();
        auto *controller = m_coreController->m_installUiController;
        qRegisterMetaType<ErrorCode>();
        QSignalSpy error(controller, &InstallUiController::installationErrorOccurred);
        QSignalSpy busy(controller, &InstallUiController::serverIsBusy);
        QVERIFY(error.isValid());
        QVERIFY(busy.isValid());
        auto *globalPool = QThreadPool::globalInstance();
        const int originalLimit = globalPool->maxThreadCount();
        globalPool->setMaxThreadCount(1);
        controller->updateProtocolSoftware(id, static_cast<int>(config.defaultContainer));
        const bool completed = !error.isEmpty() || error.wait(3000);
        // Drain a regressed implementation before asserting, so a blocked
        // global worker cannot hang cleanup or the remaining test cases.
        globalPool->setMaxThreadCount(qMax(2, originalLimit));
        if (!completed) {
            error.wait(3000);
        }
        globalPool->setMaxThreadCount(originalLimit);
        QVERIFY2(completed, "Software update deadlocked Qt's single-worker global pool");
        QVERIFY(reachedSsh);
        QCOMPARE(error.count(), 1);
        QVERIFY(error.at(0).at(0).toInt() != static_cast<int>(ErrorCode::NoError));
        QCOMPARE(busy.count(), 2);
        QCOMPARE(busy.at(0).at(0).toBool(), true);
        QCOMPARE(busy.at(1).at(0).toBool(), false);
        QCOMPARE(m_coreController->m_serversRepository->selfHostedAdminConfig(id)->toJson(), before);
    }

    void testServerEditTriggersHandlers() {
        QString awgKey = getEnvValue("THIRD_PARTY_AWG_VPN_KEY");

        if (!isEnvValueConfigured(awgKey)) awgKey = syntheticNativeKey(DockerContainer::Awg2);

        QSignalSpy importFinishedSpy(m_coreController->m_importCoreController, &ImportController::importFinished);
        auto importResult = m_coreController->m_importCoreController->extractConfigFromData(awgKey);
        QCOMPARE(importResult.errorCode, ErrorCode::NoError);
        m_coreController->m_importCoreController->importConfig(importResult.config);
        QVERIFY2(importFinishedSpy.count() == 1, "Import should succeed");
        const auto id = m_coreController->m_serversRepository->defaultServerId();
        const auto original = m_coreController->m_serversRepository->nativeConfig(id);
        QVERIFY(original);
        auto expected = original->toJson();
        expected.insert(configKey::description, "Edited AWG Server");

        QSignalSpy serverEditedSpy(m_coreController->m_serversRepository, &SecureServersRepository::serverEdited);

        QVERIFY(m_coreController->m_serversController->renameServer(
            m_coreController->m_serversController->getServerId(0), QStringLiteral("Edited AWG Server")));

        QVERIFY2(serverEditedSpy.count() == 1, "serverEdited signal should be emitted");
        QVERIFY2(serverEditedSpy.at(0).at(0).toString() == m_coreController->m_serversRepository->serverIdAt(0),
                 "serverEdited should emit edited server id");

        const auto editedDescription = serverDescription(m_coreController->m_serversRepository,
                                                         m_coreController->m_serversRepository->serverIdAt(0));
        QVERIFY2(editedDescription.has_value(), "Server config should exist");
        QVERIFY2(*editedDescription == "Edited AWG Server", "Server description should be updated");

        QVERIFY(m_coreController->m_serversModel);
        {
            QString modelDesc = m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(0, 0), ServersModel::NameRole).toString();
            QVERIFY2(modelDesc == "Edited AWG Server", "Server description in model should be updated");
        }
        const auto current = m_coreController->m_serversRepository->nativeConfig(id);
        QVERIFY(current);
        QVERIFY(current->toJson() == expected); // No private record dump.
        QCOMPARE(m_coreController->m_serversRepository->defaultServerId(), id);
        const auto raw = m_coreController->m_serversRepository->serverJsonById(id);
        QVERIFY(raw);
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.defaultServerId(), id);
        const auto persisted = reopened.serverJsonById(id);
        QVERIFY(persisted);
        QVERIFY(*persisted == *raw);
    }

    void testServerEditPreservesDefault() {
        QString awgKey = getEnvValue("THIRD_PARTY_AWG_VPN_KEY");
        QString xrayKey = getEnvValue("THIRD_PARTY_XRAY_VPN_KEY");

        if (!isEnvValueConfigured(awgKey)) awgKey = syntheticNativeKey(DockerContainer::Awg2);
        if (!isEnvValueConfigured(xrayKey)) xrayKey = syntheticNativeKey(DockerContainer::Xray);

        auto importResult1 = m_coreController->m_importCoreController->extractConfigFromData(awgKey);
        QCOMPARE(importResult1.errorCode, ErrorCode::NoError);
        m_coreController->m_importCoreController->importConfig(importResult1.config);
        auto importResult2 = m_coreController->m_importCoreController->extractConfigFromData(xrayKey);
        QCOMPARE(importResult2.errorCode, ErrorCode::NoError);
        m_coreController->m_importCoreController->importConfig(importResult2.config);

        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 1, "Default server should be index 1");
        const auto firstId = m_coreController->m_serversRepository->serverIdAt(0);
        const auto defaultId = m_coreController->m_serversRepository->defaultServerId();
        QVERIFY(firstId != defaultId);
        const auto first = m_coreController->m_serversRepository->nativeConfig(firstId);
        const auto second = m_coreController->m_serversRepository->nativeConfig(defaultId);
        QVERIFY(first && second);
        auto expectedFirst = first->toJson();
        auto expectedSecond = second->toJson();
        expectedFirst.insert(configKey::description, "Edited Non-Default Server");
        expectedSecond.insert(configKey::description, "Edited Default Server");

        QSignalSpy defaultServerChangedSpy(m_coreController->m_serversRepository, &SecureServersRepository::defaultServerChanged);

        QVERIFY(m_coreController->m_serversController->renameServer(
            m_coreController->m_serversController->getServerId(1), QStringLiteral("Edited Default Server")));

        QVERIFY2(defaultServerChangedSpy.count() == 0, "defaultServerChanged should NOT be emitted when editing default server");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 1, "Default server index should remain 1");

        QVERIFY(m_coreController->m_serversController->renameServer(
            m_coreController->m_serversController->getServerId(0), QStringLiteral("Edited Non-Default Server")));

        QVERIFY2(defaultServerChangedSpy.count() == 0, "defaultServerChanged should NOT be emitted when editing non-default server");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 1, "Default server index should remain 1");
        QCOMPARE(m_coreController->m_serversRepository->defaultServerId(), defaultId);
        QVERIFY(m_coreController->m_serversModel);
        QCOMPARE(m_coreController->m_serversModel->rowCount(), 2);
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.defaultServerId(), defaultId);
        QCOMPARE(reopened.serversCount(), 2);
        for (int row = 0; row < 2; ++row) {
            const auto id = row == 0 ? firstId : defaultId;
            const auto expected = row == 0 ? expectedFirst : expectedSecond;
            const auto current = m_coreController->m_serversRepository->nativeConfig(id);
            QVERIFY(current);
            QVERIFY(current->toJson() == expected);
            const auto persisted = reopened.nativeConfig(id);
            QVERIFY(persisted);
            QVERIFY(persisted->toJson() == expected);
            const auto index = m_coreController->m_serversModel->index(row, 0);
            QCOMPARE(m_coreController->m_serversModel->data(index, ServersModel::ServerIdRole).toString(), id);
            QCOMPARE(m_coreController->m_serversModel->data(index, ServersModel::NameRole).toString(),
                     expected.value(configKey::description).toString());
            QCOMPARE(m_coreController->m_serversModel->data(index, ServersModel::IsDefaultRole).toBool(), row == 1);
        }
    }
};

QTEST_MAIN(TestServerEdit)
#include "testServerEdit.moc"
