#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QFile>
#include <QFileInfo>
#include <QDebug>
#include <QUuid>
#include <QSignalSpy>
#include <QTest>
#include <QTemporaryDir>

#include "utils/testCoreController.h"
#include "utils/testUtils.h"
#include "vpnConnection.h"
#include "secureQSettings.h"
#include "core/models/selfhosted/twoHopConnectionCheck.h"

using namespace amnezia::test;
using namespace amnezia;

class TestBackupExportImport : public QObject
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
    }

    void testMigrationCredentialsExcludedFromBackup() {
        const QByteArray journal("{\"secret\":\"synthetic-target-password\"}");
        m_settings->setValue("Conf/serverMigration", journal);
        QCOMPARE(m_settings->value("Conf/serverMigration").toByteArray(), journal);
        const auto backup = m_settings->backupAppConfig();
        QVERIFY(!backup.contains("serverMigration"));
        QVERIFY(!backup.contains("synthetic-target-password"));
        QVERIFY(!QJsonDocument::fromJson(backup).object().contains("Conf/serverMigration"));
    }

    void testBackupExportImport() {
        QString backup = getEnvValue("BACKUP_PATH");
        QTemporaryDir temporary;
        QString syntheticId;
        QJsonObject syntheticServer;
        if (!isEnvValueConfigured(backup)) {
            QVERIFY(temporary.isValid());
            auto *repository = m_coreController->m_serversRepository;
            repository->invalidateCache();
            syntheticId = "b1223344-5566-4788-9900-aabbccddeeff";
            NativeServerConfig config;
            config.description = QString::fromUtf8("Synthetic two-hop — резервная копия");
            config.hostName = "192.0.2.10";
            config.defaultContainer = DockerContainer::WireGuard;
            config.dns1 = "1.1.1.1";
            config.dns2 = "8.8.8.8";
            WireGuardProtocolConfig protocol;
            protocol.serverConfig.isThirdPartyConfig = true;
            WireGuardClientConfig client{};
            client.hostName = config.hostName;
            client.port = 51820;
            client.clientIp = "10.201.0.2";
            client.clientPrivateKey = QString::fromLatin1(QByteArray(32, 'a').toBase64());
            client.serverPublicKey = QString::fromLatin1(QByteArray(32, 'b').toBase64());
            client.nativeConfig = "[Interface]\nPrivateKey = " + client.clientPrivateKey
                + "\nAddress = 10.201.0.2/32\n[Peer]\nPublicKey = " + client.serverPublicKey
                + "\nEndpoint = 192.0.2.10:51820\nAllowedIPs = 0.0.0.0/0\n";
            protocol.setClientConfig(client);
            ContainerConfig container;
            container.container = config.defaultContainer;
            container.protocolConfig = protocol;
            container.twoHopHealth = TwoHopHealthEndpoint {
                syntheticId, "10.200.0.1", 18081, QByteArray(32, 'k')}.toJson();
            config.containers[config.defaultContainer] = container;
            QVERIFY(repository->saveTwoHopNativeDurably(syntheticId, config.toJson()));
            repository->setDefaultServer(syntheticId);
            syntheticServer = *repository->serverJsonById(syntheticId);
            auto *app = m_coreController->m_appSettingsRepository;
            app->setPrimaryDns("9.9.9.9");
            // Seed the stable fields that restore normalizes; do not weaken the
            // round-trip assertion by treating routing/default identity as volatile.
            app->setRouteMode(app->routeMode());
            app->setAppsRouteMode(app->appsRouteMode());
            // The completed deployment chain is public history and must survive
            // backup/restore; in-flight private mutation caches must not.
            m_settings->setValue("Conf/twoHopDeployment/" + syntheticId,
                                 QByteArray("SYNTHETIC-PUBLIC-JOURNAL-RESTORED"));
            m_settings->setValue("Conf/twoHopUserPending/" + syntheticId,
                                 QByteArray("SYNTHETIC-PRIVATE-MUTATION-MUST-NOT-EXPORT"));
            const auto generated = m_coreController->m_settingsController->backupAppConfig();
            QVERIFY(!generated.contains("SYNTHETIC-PRIVATE-MUTATION-MUST-NOT-EXPORT"));
            QVERIFY(!QJsonDocument::fromJson(generated).object().contains("Conf/twoHopUserPending/" + syntheticId));
            QCOMPARE(QJsonDocument::fromJson(generated).object().value("Conf/twoHopDeployment/" + syntheticId).toString(),
                     QStringLiteral("SYNTHETIC-PUBLIC-JOURNAL-RESTORED"));
            backup = temporary.filePath("synthetic-backup.json");
            QFile output(backup);
            QVERIFY(output.open(QIODevice::WriteOnly | QIODevice::NewOnly));
            QVERIFY(output.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner));
            QCOMPARE(output.write(generated), qint64(generated.size()));
            output.close();
            m_settings->clearSettings();
            repository->invalidateCache();
            QVERIFY(!repository->serverJsonById(syntheticId));
        }

        logEnvValueState("BACKUP_PATH");
        qInfo() << "BACKUP_PATH file exists:" << QFile::exists(backup)
                << "size:" << QFileInfo(backup).size();

        QVERIFY2(QFileInfo(backup).size() > 0,
                 "BACKUP_PATH file is empty - is the BACKUP_FILE_BASE64 secret configured?");

        QSignalSpy errorOccurredSpy(m_coreController->m_settingsUiController, &SettingsUiController::errorOccurred);

        m_coreController->m_settingsUiController->restoreAppConfig(backup);
        QVERIFY2(errorOccurredSpy.count() == 0, "errorOccurred signal should NOT be emitted (default is already 0)");
        if (!syntheticId.isEmpty()) {
            const auto restored = m_coreController->m_serversRepository->serverJsonById(syntheticId);
            QVERIFY(restored);
            QCOMPARE(*restored, syntheticServer);
            QCOMPARE(m_settings->value("Conf/twoHopDeployment/" + syntheticId).toByteArray(),
                     QByteArray("SYNTHETIC-PUBLIC-JOURNAL-RESTORED"));
            QVERIFY(!m_settings->value("Conf/twoHopUserPending/" + syntheticId).isValid());
            QCOMPARE(m_settings->value("Conf/primaryDns").toString(), QStringLiteral("9.9.9.9"));
            SecureServersRepository reopened(m_settings);
            QCOMPARE(reopened.serverJsonById(syntheticId), restored);
            QCOMPARE(reopened.defaultServerId(), syntheticId);
        }

        QByteArray backupData = m_coreController->m_settingsController->backupAppConfig();

        QFile file(backup);
        QVERIFY2(file.open(QIODevice::ReadOnly), "Backup file should open for reading");
        const QByteArray fileData = file.readAll();

        QJsonObject importedObj = QJsonDocument::fromJson(fileData).object();
        QJsonObject exportedObj = QJsonDocument::fromJson(backupData).object();
        QVERIFY2(!importedObj.isEmpty(), "Backup file should contain valid JSON");
        QVERIFY2(!exportedObj.isEmpty(), "Exported backup should contain valid JSON");

        // backupAppConfig() injects live platform state on every export
        // (AppPlatform, autoStart, killSwitch...), and restoreAppConfigFromData()
        // normalizes split tunneling / startMinimized / ExceptApps to the current
        // platform, so these keys legitimately differ from a backup made on
        // another platform/machine. restoreAppConfig() also normalizes the
        // Android routing policy: a backup predating it is restored with an
        // empty policy, so a re-export legitimately carries the key.
        const QStringList volatileKeys = { "AppPlatform", "Conf/autoStart", "Conf/killSwitchEnabled",
                                           "Conf/strictKillSwitchEnabled", "Conf/useAmneziaDns",
                                           "Conf/appsSplitTunnelingEnabled", "Conf/sitesSplitTunnelingEnabled",
                                           "Conf/startMinimized", "Conf/ExceptApps",
                                           "Conf/androidAppRoutingV1" };
        for (const QString &key : volatileKeys) {
            importedObj.remove(key);
            exportedObj.remove(key);
        }

        if (exportedObj != importedObj) {
            for (auto it = importedObj.constBegin(); it != importedObj.constEnd(); ++it) {
                if (!exportedObj.contains(it.key())) {
                    qWarning() << "Key missing in exported backup:" << it.key();
                } else if (exportedObj.value(it.key()) != it.value()) {
                    qWarning() << "Key differs:" << it.key();
                }
            }
            for (auto it = exportedObj.constBegin(); it != exportedObj.constEnd(); ++it) {
                if (!importedObj.contains(it.key())) {
                    qWarning() << "Extra key in exported backup:" << it.key();
                }
            }
        }
        QVERIFY2(exportedObj == importedObj,
                 "Imported and exported backup config should be equal (ignoring platform-specific keys)");
    }
};

QTEST_MAIN(TestBackupExportImport)
#include "testBackupExportImport.moc"
