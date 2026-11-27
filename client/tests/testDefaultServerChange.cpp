#include <QJsonDocument>
#include <QJsonObject>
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

class TestDefaultServerChange : public QObject
{
    Q_OBJECT

private:
    TestCoreController* m_coreController;
    SecureQSettings* m_settings;

    void importProfiles() {
        const QList<QPair<QString, DockerContainer>> fixtures {
            {"THIRD_PARTY_AWG_VPN_KEY", DockerContainer::Awg2},
            {"THIRD_PARTY_XRAY_VPN_KEY", DockerContainer::Xray},
            {"THIRD_PARTY_WIRE_GUARD_VPN_KEY", DockerContainer::WireGuard}
        };
        for (const auto &fixture : fixtures) {
            QString key = getEnvValue(fixture.first);
            if (!isEnvValueConfigured(key)) key = syntheticNativeKey(fixture.second);
            const auto result = m_coreController->m_importCoreController->extractConfigFromData(key);
            QCOMPARE(result.errorCode, ErrorCode::NoError);
            m_coreController->m_importCoreController->importConfig(result.config);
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

    void testSetDefaultServerIndex() {
        importProfiles();

        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 3, "Should have 3 servers");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 2, "Default should be index 2");
        QStringList ids;
        QList<QJsonObject> records;
        for (int i = 0; i < 3; ++i) {
            ids.append(m_coreController->m_serversRepository->serverIdAt(i));
            const auto record = m_coreController->m_serversRepository->serverJsonById(ids.last());
            QVERIFY(record);
            records.append(*record);
        }

        QSignalSpy defaultServerChangedSpy(m_coreController->m_serversRepository, &SecureServersRepository::defaultServerChanged);

        m_coreController->m_serversController->setDefaultServer(m_coreController->m_serversController->getServerId(0));
        QVERIFY2(defaultServerChangedSpy.count() == 1, "defaultServerChanged signal should be emitted");
        QVERIFY2(defaultServerChangedSpy.at(0).at(0).toString() == m_coreController->m_serversController->getServerId(0),
                 "defaultServerChanged should emit new default server id");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 0, "Default server index should be 0");

        if (m_coreController->m_serversModel) {
            int modelDefaultIndex = m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(0, 0), ServersModel::IsDefaultRole).toBool() ? 0 : -1;
            QVERIFY2(modelDefaultIndex == 0, "Model should reflect default server");
        }

        m_coreController->m_serversController->setDefaultServer(m_coreController->m_serversController->getServerId(2));
        QVERIFY2(defaultServerChangedSpy.count() == 2, "defaultServerChanged signal should be emitted again");
        QVERIFY2(defaultServerChangedSpy.at(1).at(0).toString() == m_coreController->m_serversController->getServerId(2),
                 "defaultServerChanged should emit new default server id");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 2, "Default server index should be 2");
        m_coreController->m_serversController->setDefaultServer(ids.at(2));
        QCOMPARE(defaultServerChangedSpy.count(), 2); // Idempotent selection.
        QVERIFY(m_coreController->m_serversModel);
        for (int i = 0; i < 3; ++i) {
            QCOMPARE(m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(i, 0),
                                                           ServersModel::IsDefaultRole).toBool(), i == 2);
            const auto record = m_coreController->m_serversRepository->serverJsonById(ids.at(i));
            QVERIFY(record);
            QVERIFY(*record == records.at(i)); // Never print private profiles on failure.
        }
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.defaultServerId(), ids.at(2));
        QCOMPARE(reopened.serversCount(), 3);
    }

    void testDefaultServerChangeOnRemoveEdgeCases() {
        importProfiles();

        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 3, "Should have 3 servers");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 2, "Default should be index 2");
        const auto firstId = m_coreController->m_serversRepository->serverIdAt(0);
        const auto middleId = m_coreController->m_serversRepository->serverIdAt(1);
        const auto retainedId = m_coreController->m_serversRepository->defaultServerId();
        const auto expectedMiddle = serverDescription(m_coreController->m_serversRepository, middleId);
        const auto expectedLast = serverDescription(m_coreController->m_serversRepository, retainedId);
        QVERIFY(expectedMiddle && expectedLast);

        QSignalSpy defaultServerChangedSpy(m_coreController->m_serversRepository, &SecureServersRepository::defaultServerChanged);
        QSignalSpy serverRemovedSpy(m_coreController->m_serversRepository, &SecureServersRepository::serverRemoved);

        m_coreController->m_serversController->removeServer(m_coreController->m_serversController->getServerId(0));
        QVERIFY2(serverRemovedSpy.count() == 1, "serverRemoved signal should be emitted");
        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 2, "Should have 2 servers");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 1, "Default should be index 1 (was 2, removed 0)");
        QCOMPARE(m_coreController->m_serversRepository->defaultServerId(), retainedId);
        QCOMPARE(defaultServerChangedSpy.count(), 1);
        QCOMPARE(defaultServerChangedSpy.first().first().toString(), retainedId);
        QCOMPARE(serverRemovedSpy.first().first().toString(), firstId);

        const auto description1 = serverDescriptionAt(m_coreController->m_serversRepository, 0);
        const auto description2 = serverDescriptionAt(m_coreController->m_serversRepository, 1);
        QVERIFY2(description1.has_value() && description2.has_value(), "Server configs should exist");
        QCOMPARE(*description1, *expectedMiddle);
        QCOMPARE(*description2, *expectedLast);

        defaultServerChangedSpy.clear();
        serverRemovedSpy.clear();

        m_coreController->m_serversController->removeServer(m_coreController->m_serversController->getServerId(0));
        QVERIFY2(serverRemovedSpy.count() == 1, "serverRemoved signal should be emitted");
        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 1, "Should have 1 server");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 0, "Default should be index 0 (was 1, removed 0)");
        QCOMPARE(m_coreController->m_serversRepository->defaultServerId(), retainedId);
        QCOMPARE(defaultServerChangedSpy.count(), 1);
        QCOMPARE(defaultServerChangedSpy.first().first().toString(), retainedId);
        QCOMPARE(serverRemovedSpy.first().first().toString(), middleId);

        const auto lastDescription = serverDescriptionAt(m_coreController->m_serversRepository, 0);
        QVERIFY2(lastDescription.has_value(), "Server config should exist");
        QCOMPARE(*lastDescription, *expectedLast);
        QVERIFY(m_coreController->m_serversModel);
        QCOMPARE(m_coreController->m_serversModel->rowCount(), 1);
        QVERIFY(m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(0, 0),
                                                      ServersModel::IsDefaultRole).toBool());
        m_coreController->m_serversController->removeServer(retainedId);
        QCOMPARE(serverRemovedSpy.count(), 2);
        QCOMPARE(defaultServerChangedSpy.count(), 2);
        QVERIFY(defaultServerChangedSpy.last().first().toString().isEmpty());
        QCOMPARE(m_coreController->m_serversModel->rowCount(), 0);
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.serversCount(), 0);
        QVERIFY(reopened.defaultServerId().isEmpty());
    }
};

QTEST_MAIN(TestDefaultServerChange)
#include "testDefaultServerChange.moc"
