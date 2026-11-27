#include <QJsonDocument>
#include <QJsonObject>
#include <QUuid>
#include <QSignalSpy>
#include <QTest>

#include "utils/testCoreController.h"
#include "core/models/serverDescription.h"
#include "utils/testUtils.h"
#include "vpnConnection.h"
#include "secureQSettings.h"

using namespace amnezia;
using namespace amnezia::test;

class TestSignalOrder : public QObject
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

    void testSignalOrderOnImport_data() {
        QTest::addColumn<int>("container");
        QTest::newRow("native-awg") << static_cast<int>(DockerContainer::Awg2);
        QTest::newRow("native-xray") << static_cast<int>(DockerContainer::Xray);
    }
    void testSignalOrderOnImport() {
        QFETCH(int, container);
        const auto type = static_cast<DockerContainer>(container);
        QString key = getEnvValue(type == DockerContainer::Awg2
                                  ? "THIRD_PARTY_AWG_VPN_KEY" : "THIRD_PARTY_XRAY_VPN_KEY");
        if (!isEnvValueConfigured(key)) key = syntheticNativeKey(type);

        QSignalSpy importFinishedSpy(m_coreController->m_importCoreController, &ImportController::importFinished);
        QSignalSpy serverAddedSpy(m_coreController->m_serversRepository, &SecureServersRepository::serverAdded);
        QSignalSpy defaultServerChangedSpy(m_coreController->m_serversRepository, &SecureServersRepository::defaultServerChanged);
        QStringList order;
        QObject observer;
        bool addedRecordVisible = false;
        connect(m_coreController->m_serversRepository, &SecureServersRepository::serverAdded, &observer,
                [&](const QString &id) {
                    order.append("added");
                    addedRecordVisible = m_coreController->m_serversRepository->serverJsonById(id).has_value();
                });
        connect(m_coreController->m_importCoreController, &ImportController::importFinished, &observer,
                [&] { order.append("finished"); });
        connect(m_coreController->m_serversRepository, &SecureServersRepository::defaultServerChanged, &observer,
                [&] { order.append("default"); });

        auto importResult = m_coreController->m_importCoreController->extractConfigFromData(key);
        QCOMPARE(importResult.errorCode, ErrorCode::NoError);
        m_coreController->m_importCoreController->importConfig(importResult.config);

        QVERIFY2(importFinishedSpy.count() == 1, "importFinished signal should be emitted");
        QVERIFY2(serverAddedSpy.count() == 1, "serverAdded signal should be emitted");
        QVERIFY2(defaultServerChangedSpy.count() == 0, "defaultServerChanged signal should NOT be emitted (default is already 0)");

        QVERIFY2(serverAddedSpy.at(0).count() > 0, "serverAdded should have arguments");
        QCOMPARE(order, QStringList({"added", "finished"}));
        QVERIFY(addedRecordVisible);
        QCOMPARE(serverAddedSpy.first().first().toString(), m_coreController->m_serversRepository->defaultServerId());
        QCOMPARE(m_coreController->m_serversRepository->serversCount(), 1);
    }

    void testSignalOrderOnRemoveDefault() {
        QString awgKey = getEnvValue("THIRD_PARTY_AWG_VPN_KEY");
        QString xrayKey = getEnvValue("THIRD_PARTY_XRAY_VPN_KEY");

        if (!isEnvValueConfigured(awgKey)) awgKey = syntheticNativeKey(DockerContainer::Awg2);
        if (!isEnvValueConfigured(xrayKey)) xrayKey = syntheticNativeKey(DockerContainer::Xray);

        auto importResult1 = m_coreController->m_importCoreController->extractConfigFromData(awgKey);
        QCOMPARE(importResult1.errorCode, ErrorCode::NoError);
        m_coreController->m_importCoreController->importConfig(importResult1.config);
        const auto retainedId = m_coreController->m_serversRepository->defaultServerId();
        auto importResult2 = m_coreController->m_importCoreController->extractConfigFromData(xrayKey);
        QCOMPARE(importResult2.errorCode, ErrorCode::NoError);
        m_coreController->m_importCoreController->importConfig(importResult2.config);
        const auto removedId = m_coreController->m_serversRepository->defaultServerId();
        QVERIFY(retainedId != removedId);

        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 1, "Default should be index 1");

        QSignalSpy serverRemovedSpy(m_coreController->m_serversRepository, &SecureServersRepository::serverRemoved);
        QSignalSpy defaultServerChangedSpy(m_coreController->m_serversRepository, &SecureServersRepository::defaultServerChanged);
        QStringList order;
        QObject observer;
        bool defaultVisible = false, removalVisible = false;
        connect(m_coreController->m_serversRepository, &SecureServersRepository::defaultServerChanged, &observer,
                [&](const QString &id) {
                    order.append("default");
                    defaultVisible = id == retainedId
                        && m_coreController->m_serversRepository->defaultServerId() == id
                        && m_coreController->m_serversRepository->serverJsonById(id).has_value()
                        && !m_coreController->m_serversRepository->serverJsonById(removedId);
                });
        connect(m_coreController->m_serversRepository, &SecureServersRepository::serverRemoved, &observer,
                [&](const QString &id, int index) {
                    order.append("removed");
                    removalVisible = id == removedId && index == 1
                        && !m_coreController->m_serversRepository->serverJsonById(id)
                        && m_coreController->m_serversRepository->serversCount() == 1;
                });

        m_coreController->m_serversController->removeServer(m_coreController->m_serversController->getServerId(1));

        QVERIFY2(serverRemovedSpy.count() == 1, "serverRemoved signal should be emitted");
        QVERIFY2(defaultServerChangedSpy.count() == 1, "defaultServerChanged signal should be emitted when removing default server");
        QVERIFY2(defaultServerChangedSpy.at(0).at(0).toString() == m_coreController->m_serversRepository->defaultServerId(),
                 "defaultServerChanged should emit new default server id");
        QVERIFY2(m_coreController->m_serversRepository->defaultServerIndex() == 0, "Default server index should be 0");
        QCOMPARE(order, QStringList({"default", "removed"}));
        QVERIFY(defaultVisible);
        QVERIFY(removalVisible);
        SecureServersRepository reopened(m_settings);
        QCOMPARE(reopened.defaultServerId(), retainedId);
        QCOMPARE(reopened.serversCount(), 1);
        QVERIFY(!reopened.serverJsonById(removedId));
    }
};

QTEST_MAIN(TestSignalOrder)
#include "testSignalOrder.moc"
