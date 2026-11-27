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
#include "core/utils/constants/configKeys.h"

using namespace amnezia;
using namespace amnezia::test;

class TestServersModelSync : public QObject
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

    void testServersModelSyncOnOperations_data() {
        QTest::addColumn<int>("container");
        QTest::newRow("native-awg") << static_cast<int>(DockerContainer::Awg2);
        QTest::newRow("native-xray") << static_cast<int>(DockerContainer::Xray);
        QTest::newRow("native-wireguard") << static_cast<int>(DockerContainer::WireGuard);
    }
    void testServersModelSyncOnOperations() {
        QFETCH(int, container);
        const auto type = static_cast<DockerContainer>(container);
        const auto variable = type == DockerContainer::Awg2 ? "THIRD_PARTY_AWG_VPN_KEY"
            : type == DockerContainer::WireGuard ? "THIRD_PARTY_WIRE_GUARD_VPN_KEY" : "THIRD_PARTY_XRAY_VPN_KEY";
        QString key = getEnvValue(variable);
        if (!isEnvValueConfigured(key)) key = syntheticNativeKey(type);
        QVERIFY(m_coreController->m_serversModel);

        QVERIFY2(m_coreController->m_serversModel->rowCount() == 0, "Initial model row count should be 0");

        auto importResult = m_coreController->m_importCoreController->extractConfigFromData(key);
        QCOMPARE(importResult.errorCode, ErrorCode::NoError);
        m_coreController->m_importCoreController->importConfig(importResult.config);

        QVERIFY2(m_coreController->m_serversModel->rowCount() == 1, "Model should have 1 row after import");
        QString modelDesc1 = m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(0, 0), ServersModel::NameRole).toString();
        QCOMPARE(modelDesc1, importResult.config.value(configKey::description).toString());
        const auto id = m_coreController->m_serversRepository->defaultServerId();
        QCOMPARE(m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(0, 0),
                                                       ServersModel::ServerIdRole).toString(), id);

        QVERIFY(m_coreController->m_serversController->renameServer(
            m_coreController->m_serversController->getServerId(0), QStringLiteral("Edited AWG Server")));

        QString modelDesc2 = m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(0, 0), ServersModel::NameRole).toString();
        QVERIFY2(modelDesc2 == "Edited AWG Server", "Model should be updated after edit");

        m_coreController->m_serversController->removeServer(m_coreController->m_serversController->getServerId(0));
        QVERIFY2(m_coreController->m_serversModel->rowCount() == 0, "Model should have 0 rows after removal");
        QCOMPARE(m_coreController->m_serversRepository->serversCount(), 0);
        QVERIFY(!m_coreController->m_serversRepository->serverJsonById(id));
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.serversCount(), 0);
    }

    void testServersModelDefaultIndexSync() {
        QString awgKey = getEnvValue("THIRD_PARTY_AWG_VPN_KEY");
        QString xrayKey = getEnvValue("THIRD_PARTY_XRAY_VPN_KEY");
        QString wgKey = getEnvValue("THIRD_PARTY_WIRE_GUARD_VPN_KEY");

        QVERIFY(m_coreController->m_serversModel);
        if (!isEnvValueConfigured(awgKey)) awgKey = syntheticNativeKey(DockerContainer::Awg2);
        if (!isEnvValueConfigured(xrayKey)) xrayKey = syntheticNativeKey(DockerContainer::Xray);
        if (!isEnvValueConfigured(wgKey)) wgKey = syntheticNativeKey(DockerContainer::WireGuard);

        auto importResult1 = m_coreController->m_importCoreController->extractConfigFromData(awgKey);
        QCOMPARE(importResult1.errorCode, ErrorCode::NoError);
        m_coreController->m_importCoreController->importConfig(importResult1.config);
        const auto firstId = m_coreController->m_serversRepository->defaultServerId();
        auto importResult2 = m_coreController->m_importCoreController->extractConfigFromData(xrayKey);
        QCOMPARE(importResult2.errorCode, ErrorCode::NoError);
        m_coreController->m_importCoreController->importConfig(importResult2.config);
        const auto middleId = m_coreController->m_serversRepository->defaultServerId();
        auto importResult3 = m_coreController->m_importCoreController->extractConfigFromData(wgKey);
        QCOMPARE(importResult3.errorCode, ErrorCode::NoError);
        m_coreController->m_importCoreController->importConfig(importResult3.config);
        const auto lastId = m_coreController->m_serversRepository->defaultServerId();
        QVERIFY(firstId != middleId && middleId != lastId && firstId != lastId);

        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 2, "Default should be index 2");
        QVERIFY2(m_coreController->m_serversModel->rowCount() == 3, "Model should have 3 rows");

        bool isDefault0 = m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(0, 0), ServersModel::IsDefaultRole).toBool();
        bool isDefault1 = m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(1, 0), ServersModel::IsDefaultRole).toBool();
        bool isDefault2 = m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(2, 0), ServersModel::IsDefaultRole).toBool();

        QVERIFY2(!isDefault0, "Server 0 should not be default");
        QVERIFY2(!isDefault1, "Server 1 should not be default");
        QVERIFY2(isDefault2, "Server 2 should be default");

        m_coreController->m_serversController->setDefaultServer(m_coreController->m_serversController->getServerId(0));

        isDefault0 = m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(0, 0), ServersModel::IsDefaultRole).toBool();
        isDefault2 = m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(2, 0), ServersModel::IsDefaultRole).toBool();

        QVERIFY2(isDefault0, "Server 0 should be default after change");
        QVERIFY2(!isDefault2, "Server 2 should not be default after change");
        const auto modelId = [&](int row) {
            return m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(row, 0),
                                                        ServersModel::ServerIdRole).toString();
        };
        QCOMPARE(modelId(0), firstId);
        QCOMPARE(modelId(1), middleId);
        QCOMPARE(modelId(2), lastId);
        m_coreController->m_serversController->removeServer(middleId);
        QCOMPARE(m_coreController->m_serversModel->rowCount(), 2);
        QCOMPARE(modelId(0), firstId);
        QCOMPARE(modelId(1), lastId);
        QCOMPARE(m_coreController->m_serversRepository->defaultServerId(), firstId);
        QVERIFY(m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(0, 0),
                                                      ServersModel::IsDefaultRole).toBool());
        QVERIFY(!m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(1, 0),
                                                       ServersModel::IsDefaultRole).toBool());
        m_coreController->m_serversController->removeServer(firstId);
        QCOMPARE(m_coreController->m_serversModel->rowCount(), 1);
        QCOMPARE(modelId(0), lastId);
        QVERIFY(m_coreController->m_serversModel->data(m_coreController->m_serversModel->index(0, 0),
                                                      ServersModel::IsDefaultRole).toBool());
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.serversCount(), 1);
        QCOMPARE(reopened.defaultServerId(), lastId);
        QVERIFY(!reopened.serverJsonById(firstId));
        QVERIFY(!reopened.serverJsonById(middleId));
        m_coreController->m_serversController->removeServer(lastId);
        QCOMPARE(m_coreController->m_serversModel->rowCount(), 0);
        QCOMPARE(m_coreController->m_serversRepository->serversCount(), 0);
        QVERIFY(m_coreController->m_serversRepository->defaultServerId().isEmpty());
    }
};

QTEST_MAIN(TestServersModelSync)
#include "testServersModelSync.moc"
