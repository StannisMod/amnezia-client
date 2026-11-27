#include <QJsonDocument>
#include <QJsonObject>
#include <QUuid>
#include <QSignalSpy>
#include <QTest>

#include "utils/testCoreController.h"
#include "core/repositories/secureServersRepository.h"
#include "core/models/serverDescription.h"
#include "core/models/selfhosted/selfHostedAdminServerConfig.h"
#include "utils/testUtils.h"
#include "vpnConnection.h"
#include "secureQSettings.h"
#include "core/utils/serverConfigUtils.h"

using namespace amnezia;
using namespace amnezia::test;

class TestServerEdgeCases : public QObject
{
    Q_OBJECT

private:
    TestCoreController* m_coreController;
    SecureQSettings* m_settings;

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

    void testInvalidIndexOperations_data() {
        QTest::addColumn<int>("container");
        QTest::newRow("native-awg") << static_cast<int>(DockerContainer::Awg2);
        QTest::newRow("native-xray") << static_cast<int>(DockerContainer::Xray);
    }

    void testInvalidIndexOperations() {
        QFETCH(int, container);
        const auto type = static_cast<DockerContainer>(container);
        QString key = getEnvValue(type == DockerContainer::Awg2
                                  ? "THIRD_PARTY_AWG_VPN_KEY" : "THIRD_PARTY_XRAY_VPN_KEY");
        if (!isEnvValueConfigured(key)) key = syntheticNativeKey(type);
        auto importResult = m_coreController->m_importCoreController->extractConfigFromData(key);
        QCOMPARE(importResult.errorCode, ErrorCode::NoError);
        m_coreController->m_importCoreController->importConfig(importResult.config);

        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 1, "Should have 1 server");
        const QString validServerId = m_coreController->m_serversController->getServerId(0);
        const auto original = m_coreController->m_serversRepository->serverJsonById(validServerId);
        QVERIFY(original);
        const auto originalDefault = m_coreController->m_serversRepository->defaultServerId();

        QSignalSpy serverRemovedSpy(m_coreController->m_serversRepository, &SecureServersRepository::serverRemoved);
        QSignalSpy serverEditedSpy(m_coreController->m_serversRepository, &SecureServersRepository::serverEdited);
        QSignalSpy defaultServerChangedSpy(m_coreController->m_serversRepository, &SecureServersRepository::defaultServerChanged);

        m_coreController->m_serversController->removeServer(m_coreController->m_serversController->getServerId(-1));
        QVERIFY2(serverRemovedSpy.count() == 0, "serverRemoved should NOT be emitted for invalid index");

        m_coreController->m_serversController->removeServer(m_coreController->m_serversController->getServerId(10));
        QVERIFY2(serverRemovedSpy.count() == 0, "serverRemoved should NOT be emitted for invalid index");

        m_coreController->m_serversController->removeServer(m_coreController->m_serversController->getServerId(100));
        QVERIFY2(serverRemovedSpy.count() == 0, "serverRemoved should NOT be emitted for invalid index");
        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 1, "Server count should remain 1");

        const serverConfigUtils::ConfigType editKind =
            m_coreController->m_serversRepository->serverKind(validServerId);

        m_coreController->m_serversRepository->editServer(m_coreController->m_serversController->getServerId(-1),
                                                          QJsonObject(), editKind);
        QVERIFY2(serverEditedSpy.count() == 0, "serverEdited should NOT be emitted for invalid index");

        m_coreController->m_serversRepository->editServer(m_coreController->m_serversController->getServerId(10),
                                                        QJsonObject(), editKind);
        QVERIFY2(serverEditedSpy.count() == 0, "serverEdited should NOT be emitted for invalid index");

        m_coreController->m_serversController->setDefaultServer(m_coreController->m_serversController->getServerId(-1));
        QVERIFY2(defaultServerChangedSpy.count() == 0, "defaultServerChanged should NOT be emitted for invalid index");

        m_coreController->m_serversController->setDefaultServer(m_coreController->m_serversController->getServerId(10));
        QVERIFY2(defaultServerChangedSpy.count() == 0, "defaultServerChanged should NOT be emitted for invalid index");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 0, "Default server index should remain 0");
        const QString absentId = QUuid::createUuid().toString(QUuid::WithoutBraces);
        QVERIFY(!m_coreController->m_serversRepository->serverJsonById(absentId));
        m_coreController->m_serversController->removeServer(absentId);
        QVERIFY(!m_coreController->m_serversController->renameServer(absentId, "must-not-appear"));
        m_coreController->m_serversRepository->editServer(absentId, QJsonObject(), editKind);
        m_coreController->m_serversController->setDefaultServer(absentId);
        QCOMPARE(serverRemovedSpy.count(), 0);
        QCOMPARE(serverEditedSpy.count(), 0);
        QCOMPARE(defaultServerChangedSpy.count(), 0);
        QCOMPARE(m_coreController->m_serversRepository->serversCount(), 1);
        QCOMPARE(m_coreController->m_serversRepository->defaultServerId(), originalDefault);
        const auto after = m_coreController->m_serversRepository->serverJsonById(validServerId);
        QVERIFY(after);
        QVERIFY(*after == *original); // No raw private record dump on failure.
        QCOMPARE(m_coreController->m_serversRepository->serverKind(validServerId), editKind);
        QVERIFY(m_coreController->m_serversModel);
        QCOMPARE(m_coreController->m_serversModel->rowCount(), 1);
        QVERIFY(m_settings->sync());
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.serversCount(), 1);
        QCOMPARE(reopened.defaultServerId(), originalDefault);
        const auto persisted = reopened.serverJsonById(validServerId);
        QVERIFY(persisted);
        QVERIFY(*persisted == *original);
        QVERIFY(!reopened.serverJsonById(absentId));
    }

    void testEmptyRepositoryOperations() {
        QSignalSpy serverRemovedSpy(m_coreController->m_serversRepository, &SecureServersRepository::serverRemoved);
        QSignalSpy serverEditedSpy(m_coreController->m_serversRepository, &SecureServersRepository::serverEdited);
        QSignalSpy defaultServerChangedSpy(m_coreController->m_serversRepository, &SecureServersRepository::defaultServerChanged);

        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 0, "Should start with 0 servers");

        m_coreController->m_serversController->removeServer(m_coreController->m_serversController->getServerId(0));
        QVERIFY2(serverRemovedSpy.count() == 0, "serverRemoved should NOT be emitted for empty repository");

        m_coreController->m_serversRepository->editServer(m_coreController->m_serversController->getServerId(0),
                                                            SelfHostedAdminServerConfig {}.toJson(),
                                                            serverConfigUtils::ConfigType::SelfHostedAdmin);
        QVERIFY2(serverEditedSpy.count() == 0, "serverEdited should NOT be emitted for empty repository");

        m_coreController->m_serversController->setDefaultServer(m_coreController->m_serversController->getServerId(0));
        QVERIFY2(defaultServerChangedSpy.count() == 0, "defaultServerChanged should NOT be emitted for empty repository");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 0, "Default server index should be 0 for empty repository");

        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 0, "Server count should remain 0");
    }
};

QTEST_MAIN(TestServerEdgeCases)
#include "testServerEdgeCases.moc"
