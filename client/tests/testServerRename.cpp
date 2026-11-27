#include <QUuid>
#include <QSignalSpy>
#include <QTest>
#include <QJsonArray>
#include <QJsonDocument>

#include "utils/testCoreController.h"
#include "core/models/serverDescription.h"
#include "ui/models/serversModel.h"
#include "utils/testUtils.h"
#include "vpnConnection.h"
#include "secureQSettings.h"
#include "core/models/selfhosted/twoHopConnectionCheck.h"
#include "core/utils/constants/configKeys.h"

using namespace amnezia;
using namespace amnezia::test;

class TestServerRename : public QObject
{
    Q_OBJECT

private:
    TestCoreController *m_coreController;
    SecureQSettings *m_settings;

    void importSingleServer(bool pinned)
    {
        QString awgKey = getEnvValue("THIRD_PARTY_AWG_VPN_KEY");
        if (pinned || !isEnvValueConfigured(awgKey))
            awgKey = syntheticNativeKey(DockerContainer::Awg2);
        auto importResult = m_coreController->m_importCoreController->extractConfigFromData(awgKey);
        QVERIFY2(importResult.errorCode == ErrorCode::NoError, "Import setup should succeed");
        if (pinned) {
            auto config = NativeServerConfig::fromJson(importResult.config);
            config.containers[DockerContainer::Awg2].twoHopHealth = TwoHopHealthEndpoint {
                "b1223344-5566-4788-9900-aabbccddeeff", "10.200.0.1", 18081, QByteArray(32, 'k')}.toJson();
            importResult.config = config.toJson();
        }
        m_coreController->m_importCoreController->importConfig(importResult.config);
        QVERIFY2(m_coreController->m_serversRepository->serversCount() == 1, "Should have one server");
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

    void testRenameServerUpdatesRepositoryAndModel_data()
    {
        QTest::addColumn<bool>("pinned");
        QTest::newRow("ordinary-awg") << false;
        QTest::newRow("pinned-two-hop-awg") << true;
    }
    void testRenameServerUpdatesRepositoryAndModel()
    {
        QFETCH(bool, pinned);

        importSingleServer(pinned);

        const QString serverId = m_coreController->m_serversController->getServerId(0);
        const auto original = m_coreController->m_serversRepository->serverJsonById(serverId);
        QVERIFY(original);
        if (pinned) {
            const auto native = m_coreController->m_serversRepository->nativeConfig(serverId);
            QVERIFY(native);
            const auto health = TwoHopHealthEndpoint::fromJson(
                native->containerConfig(DockerContainer::Awg2).twoHopHealth.toObject());
            QVERIFY(health);
            QCOMPARE(health->publicKey, QByteArray(32, 'k'));
        }
        const auto snapshot = [](QJsonObject value) {
            value.remove(configKey::description);
            auto containers = value.value(configKey::containers).toArray();
            for (int i = 0; i < containers.size(); ++i) {
                auto container = containers.at(i).toObject();
                for (const auto &name : container.keys()) {
                    auto protocol = container.value(name).toObject();
                    const auto cached = protocol.value(configKey::lastConfig);
                    if (!cached.isString()) continue;
                    const auto document = QJsonDocument::fromJson(cached.toString().toUtf8());
                    if (!document.isObject()) continue;
                    protocol.insert(configKey::lastConfig, QString::fromUtf8(document.toJson(QJsonDocument::Compact)));
                    container.insert(name, protocol);
                }
                containers[i] = container;
            }
            value.insert(configKey::containers, containers);
            return value;
        };
        const auto originalWithoutDescription = snapshot(*original);
        const auto defaultId = m_coreController->m_serversRepository->defaultServerId();
        QSignalSpy serverEditedSpy(m_coreController->m_serversRepository, &SecureServersRepository::serverEdited);

        QVERIFY(m_coreController->m_serversController->renameServer(serverId, QStringLiteral("Renamed Server")));

        QVERIFY2(serverEditedSpy.count() == 1, "serverEdited should be emitted");
        const auto renamedDescription = serverDescription(m_coreController->m_serversRepository, serverId);
        QVERIFY2(renamedDescription.has_value(), "Server config should exist");
        QVERIFY2(*renamedDescription == "Renamed Server", "Repository should store renamed description");

        if (m_coreController->m_serversModel) {
            const QString modelName = m_coreController->m_serversModel
                                          ->data(m_coreController->m_serversModel->index(0, 0), ServersModel::NameRole)
                                          .toString();
            QVERIFY2(modelName == "Renamed Server", "Model should reflect renamed server");
        }

        QVERIFY(m_coreController->m_serversController->renameServer(serverId, QStringLiteral("Renamed Again")));

        QVERIFY2(serverEditedSpy.count() == 2, "serverEdited should be emitted again");
        const auto renamedAgainDescription = serverDescription(m_coreController->m_serversRepository, serverId);
        QVERIFY2(renamedAgainDescription.has_value(), "Server config should exist");
        QVERIFY2(*renamedAgainDescription == "Renamed Again", "Repository should store second rename");

        if (m_coreController->m_serversModel) {
            const QString modelName = m_coreController->m_serversModel
                                          ->data(m_coreController->m_serversModel->index(0, 0), ServersModel::NameRole)
                                          .toString();
            QVERIFY2(modelName == "Renamed Again", "Model should reflect second rename");
        }
        QCOMPARE(m_coreController->m_serversRepository->defaultServerId(), defaultId);
        const auto current = m_coreController->m_serversRepository->serverJsonById(serverId);
        QVERIFY(current);
        const auto currentWithoutDescription = snapshot(*current);
        // Boolean assertion avoids dumping private profiles on an external-key failure.
        QVERIFY(currentWithoutDescription == originalWithoutDescription);
        SecureServersRepository reopened(m_settings);
        const auto persisted = reopened.serverJsonById(serverId);
        QVERIFY(persisted);
        QVERIFY(*persisted == *current);
        QCOMPARE(reopened.defaultServerId(), defaultId);
    }
};

QTEST_MAIN(TestServerRename)
#include "testServerRename.moc"
