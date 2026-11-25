#include <QTest>
#include <QQmlApplicationEngine>
#include <QQmlComponent>
#include <QScopedPointer>
#include <QUuid>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QFile>
#include <QJsonDocument>
#include <QStandardPaths>
#include <QProcess>
#include "amneziaApplication.h"
#include <memory>
#include "utils/testCoreController.h"
#include "ui/utils/pageEnum.h"
#include "ui/controllers/selfhosted/twoHopInstallUiController.h"
#include "core/controllers/connectionController.h"
#include "ui/controllers/connectionUiController.h"

class TwoHopInstallerUiTest : public QObject
{
    Q_OBJECT
private slots:
    void initTestCase() { PageLoader::declareQmlPageEnum(); }
    void reloadsPairInFreshProcess()
    {
        const auto store = qEnvironmentVariable("AMNEZIA_TWO_HOP_RELOAD_STORE");
        if (store.isEmpty())
            QSKIP("Explicit fresh-process fixture required");
        SecureQSettings settings(store, "test", nullptr, false);
        QQmlApplicationEngine engine;
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        ConnectionController connection(core.m_serversRepository, core.m_appSettingsRepository, vpn.data());
        const auto pair = qEnvironmentVariable("AMNEZIA_TWO_HOP_RELOAD_PAIR");
        QVERIFY(core.m_serversRepository->serverJsonById(pair).has_value());
        QCOMPARE(connection.openConnection(pair), ErrorCode::NoError);
        QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Connected, 90000);
        const auto markerName = qEnvironmentVariable("AMNEZIA_TWO_HOP_RELOAD_MARKER", "reloaded-connected");
        QFile marker("/run/two-hop-fixture/" + markerName);
        QVERIFY(marker.open(QIODevice::WriteOnly | QIODevice::NewOnly));
        marker.close();
        QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/traffic-passed"), 120000);
        connection.closeConnection();
        QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Disconnected, 45000);
    }
    void connectedUiUsesTheRealApplicationNetworkManager()
    {
        QVERIFY(amnApp->networkManager());
        SecureQSettings settings("TwoHopApp-" + QUuid::createUuid().toString(), "test", nullptr, false);
        QQmlApplicationEngine engine;
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        core.m_connectionUiController->onConnectionStateChanged(Vpn::Connected);
        core.m_connectionUiController->onConnectionStateChanged(Vpn::Disconnected);
        settings.clearSettings();
    }
    void installsPairThroughReviewedSsh()
    {
        const auto entry = qEnvironmentVariable("AMNEZIA_TWO_HOP_INSTALL_ENTRY");
        if (entry.isEmpty())
            QSKIP("Explicit disposable paired SSH fixture required");
        const auto exit = qEnvironmentVariable("AMNEZIA_TWO_HOP_INSTALL_EXIT");
        const auto password = qEnvironmentVariable("AMNEZIA_TWO_HOP_INSTALL_PASSWORD");
        QVERIFY(!exit.isEmpty() && !password.isEmpty());
        const auto store = "TwoHopInstaller-" + QUuid::createUuid().toString();
        SecureQSettings settings(store, "test", nullptr, false);
        QQmlApplicationEngine engine;
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        auto controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController);
        const bool lifecycle = qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_LIFECYCLE") == 1;
        bool recovered = false;
        const auto credentials = [&](const QString &host) {
            return QJsonObject {{"hostName", host}, {"userName", "root"}, {"secretData", password}, {"port", 22}};
        };
        controller->discover(credentials(entry), credentials(exit));
        QTRY_VERIFY_WITH_TIMEOUT(!controller->busy(), 45000);
        QVERIFY2(controller->error().isEmpty(), qPrintable(controller->error()));
        QVERIFY(!controller->review().isEmpty());
        const auto resolver = qEnvironmentVariable("AMNEZIA_TWO_HOP_INSTALL_RESOLVER");
        const auto entryProtocol = qEnvironmentVariable("AMNEZIA_TWO_HOP_INSTALL_ENTRY_PROTOCOL", "amnezia-wireguard");
        const auto exitProtocol = qEnvironmentVariable("AMNEZIA_TWO_HOP_INSTALL_EXIT_PROTOCOL", "amnezia-wireguard");
        QVERIFY(entryProtocol == "amnezia-wireguard" || entryProtocol == "amnezia-awg2"
                || entryProtocol == "amnezia-openvpn" || entryProtocol == "amnezia-ssxray");
        QVERIFY(exitProtocol == "amnezia-wireguard" || exitProtocol == "amnezia-awg2"
                || exitProtocol == "amnezia-openvpn" || exitProtocol == "amnezia-ssxray");
        if (resolver.isEmpty()) {
            QVERIFY(controller->approveNative(entryProtocol, exitProtocol, 51820, 51821, "eth0"));
        } else {
            // Explicit controlled-egress fixture; never claim public Internet
            // acceptance from this test. Use the normal immutable approval API.
            const auto pair = QUuid::createUuid().toString(QUuid::WithoutBraces);
            const QJsonObject topology {{"version", 1}, {"id", pair}, {"entryServerId", pair + "-entry"},
                {"exitServerId", pair + "-exit"}, {"entryProtocol", entryProtocol},
                {"exitProtocol", exitProtocol}, {"failClosed", true}, {"dnsPath", "exit"}, {"ipv6Policy", "block"}};
            const auto exitTransport = qEnvironmentVariable("AMNEZIA_TWO_HOP_INSTALL_EXIT_TRANSPORT", "udp");
            const auto entryTransport = qEnvironmentVariable("AMNEZIA_TWO_HOP_INSTALL_ENTRY_TRANSPORT", "udp");
            QVERIFY(exitTransport == "udp" || exitTransport == "tcp" || exitTransport == "tcp+udp");
            QVERIFY(entryTransport == "udp" || entryTransport == "tcp" || entryTransport == "tcp+udp");
            const auto spec = [](const QString &protocol, const QString &endpoint, int port,
                                 const QString &network, const QString &transport) {
                if (protocol == "amnezia-openvpn" || protocol == "amnezia-ssxray")
                    return QJsonObject {{"protocol", protocol}, {"endpoint", endpoint}, {"port", port},
                        {"network", network}, {"mtu", 1280}, {"transport", transport}};
                const QJsonObject awg = protocol == "amnezia-awg2"
                    ? QJsonObject {{"Jc", "4"}, {"Jmin", "40"}, {"Jmax", "70"}} : QJsonObject {};
                return QJsonObject {{"protocol", protocol}, {"endpoint", endpoint}, {"port", port},
                    {"network", network}, {"mtu", 1280}, {"awg", awg}};
            };
            const QJsonObject inputs {
                {"entryProtocolSpec", spec(entryProtocol, entry, 51820, "10.201.0.0/24", entryTransport)},
                {"exitProtocolSpec", spec(exitProtocol, exit, 51821, "10.200.0.0/24", exitTransport)},
                {"exitHealth", QJsonObject {{"address", "10.202.0.1"}, {"adminPort", 18080},
                    {"clientPort", 18081}, {"resolvers", QJsonArray {resolver}}}},
                {"entryNetwork", QJsonObject {{"wan", "eth0"}, {"bridgeAddress", "172.31.255.1/30"},
                    {"healthAddress", "10.202.0.1"}, {"healthPort", 18080}}},
                {"entryRuntime", QJsonObject {{"entryProtocol", entryProtocol},
                    {"entryPort", 51820}, {"entryTransport", entryTransport}}}
            };
            QVERIFY(controller->approve(topology, inputs));
        }
        QElapsedTimer deadline;
        deadline.start();
        while (controller->phase() != "complete" && deadline.elapsed() < 1800000) {
            if (lifecycle && !recovered && controller->phase() == "verify") {
                const auto pair = controller->pairId();
                QVERIFY(settings.sync());
                controller.reset();
                controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController);
                QVERIFY(controller->recover(pair, credentials(entry), credentials(exit)));
                QCOMPARE(controller->phase(), QString("verify"));
                recovered = true;
            }
            controller->advance();
            QTRY_VERIFY_WITH_TIMEOUT(!controller->busy(), 90000);
            QVERIFY2(controller->error().isEmpty(),
                     qPrintable(controller->phase() + ": " + controller->error()));
            QTest::qWait(1000);
        }
        QCOMPARE(controller->phase(), QString("complete"));
        QVERIFY(core.m_serversModel->rowCount() > 0);
        QVERIFY(settings.sync());
        if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_TRAFFIC") == 1) {
            const bool appDevice = qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_APP") == 1;
            if (appDevice) {
                core.m_appSettingsRepository->setUseAmneziaDns(false);
                core.m_appSettingsRepository->setPrimaryDns(resolver);
                core.m_appSettingsRepository->setSecondaryDns(resolver);
                const auto scope = qEnvironmentVariable("AMNEZIA_TWO_HOP_INSTALL_SCOPE", "none");
                if (scope != "none") {
                    QVERIFY(scope == "include" || scope == "exclude");
                    const auto mode = scope == "include"
                        ? amnezia::AppsRouteMode::VpnOnlyForwardApps : amnezia::AppsRouteMode::VpnAllExceptApps;
                    const auto path = scope == "include" ? QString("/usr/bin/python3.12")
                        : QString("/opt/two-hop-fixture/direct-python");
                    core.m_appSettingsRepository->setVpnApps(mode, {{QString("fixture-probe"), QString(), path}});
                    core.m_appSettingsRepository->setAppsRouteMode(mode);
                    core.m_appSettingsRepository->setAppsSplitTunnelingEnabled(true);
                }
                if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_SPLIT") == 1) {
                    core.m_appSettingsRepository->setSitesSplitTunnelingEnabled(true);
                    core.m_appSettingsRepository->setDomainRoutingConfig(
                        QJsonObject{{"version", 2}, {"default", "direct"},
                            {"rules", QJsonArray{QJsonObject{{"kind", "cidr"},
                                {"value", resolver + "/32"}, {"action", "vpn"},
                                {"ports", "23000"}}}}});
                    if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_DOMAIN") == 1) {
                        auto routing = core.m_appSettingsRepository->domainRoutingConfig();
                        auto rules = routing.value("rules").toArray();
                        rules.append(QJsonObject{{"kind", "domain"}, {"value", "vpn.fixture.test"}, {"action", "vpn"}});
                        routing.insert("rules", rules);
                        core.m_appSettingsRepository->setDomainRoutingConfig(routing);
                    }
                }
            }
            // Opt-in disposable fixture only. Never send private profiles to logs.
            const auto profile = core.m_serversRepository->serverJsonById(controller->pairId());
            QVERIFY(profile.has_value());
            QFile output("/run/two-hop-fixture/profile.json");
            QVERIFY(output.open(QIODevice::WriteOnly | QIODevice::NewOnly));
            QVERIFY(output.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner));
            auto fixture = *profile;
            ConnectionController connection(core.m_serversRepository, core.m_appSettingsRepository, vpn.data());
            QJsonObject prepared;
            DockerContainer selected;
            QCOMPARE(connection.prepareConnection(controller->pairId(), prepared, selected), ErrorCode::NoError);
            QVERIFY(prepared.value("twoHopHealth").isObject());
            fixture.insert("__fixtureConnection", prepared);
            const auto bytes = QJsonDocument(fixture).toJson(QJsonDocument::Compact);
            QCOMPARE(output.write(bytes), qint64(bytes.size()));
            output.close();
            if (appDevice) {
                const auto mark = [](const QString &name) {
                    QFile file("/run/two-hop-fixture/" + name);
                    return file.open(QIODevice::WriteOnly | QIODevice::NewOnly);
                };
                QCOMPARE(connection.openConnection(controller->pairId()), ErrorCode::NoError);
                QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Connected, 90000);
                QVERIFY(mark("app-connected"));
                QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/exit-stopped"), 90000);
                QTRY_VERIFY_WITH_TIMEOUT(vpn->connectionState() != Vpn::Connected, 30000);
                QVERIFY(mark("app-lost"));
                QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/exit-restored"), 90000);
                connection.closeConnection();
                QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Disconnected, 45000);
                QCOMPARE(connection.openConnection(controller->pairId()), ErrorCode::NoError);
                QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Connected, 90000);
                QVERIFY(mark("app-recovered"));
                if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_PROCESS_RELOAD") == 1) {
                    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/reload-requested"), 90000);
                    connection.closeConnection();
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Disconnected, 45000);
                    QVERIFY(settings.sync());
                    QProcess child;
                    auto environment = QProcessEnvironment::systemEnvironment();
                    environment.insert("AMNEZIA_TWO_HOP_RELOAD_STORE", store);
                    environment.insert("AMNEZIA_TWO_HOP_RELOAD_PAIR", controller->pairId());
                    child.setProcessEnvironment(environment);
                    child.setProcessChannelMode(QProcess::ForwardedChannels);
                    child.start(QCoreApplication::applicationFilePath(), {"reloadsPairInFreshProcess"});
                    QVERIFY(child.waitForStarted());
                    if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_PROCESS_CRASH") == 1) {
                        QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/reload-checked"), 150000);
                        QVERIFY(child.state() != QProcess::NotRunning);
                        child.kill();
                        QVERIFY(child.waitForFinished(15000));
                        QCOMPARE(child.exitStatus(), QProcess::CrashExit);
                        environment.insert("AMNEZIA_TWO_HOP_RELOAD_MARKER", "restarted-connected");
                        child.setProcessEnvironment(environment);
                        child.start(QCoreApplication::applicationFilePath(), {"reloadsPairInFreshProcess"});
                        QVERIFY(child.waitForStarted());
                    }
                    QTRY_VERIFY_WITH_TIMEOUT(child.state() == QProcess::NotRunning, 270000);
                    QCOMPARE(child.exitStatus(), QProcess::NormalExit);
                    QCOMPARE(child.exitCode(), 0);
                }
            }
            QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/traffic-passed"), 600000);
            if (appDevice) {
                connection.closeConnection();
                QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Disconnected, 45000);
            }
            QVERIFY(output.remove());
        }
        if (lifecycle) {
            QVERIFY(recovered);
            const auto pair = controller->pairId();
            const auto rows = core.m_serversModel->rowCount();
            const auto savedIds = core.m_serversRepository->orderedServerIds();
            QVERIFY(savedIds.contains(pair));
            const auto savedProfile = core.m_serversRepository->serverJsonById(pair);
            QVERIFY(savedProfile.has_value());
            {
                SecureServersRepository reloaded(&settings);
                QCOMPARE(reloaded.orderedServerIds(), savedIds);
                QVERIFY(reloaded.serverJsonById(pair) == savedProfile);
            }
            controller.reset();
            controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController);
            QVERIFY(controller->recover(pair, credentials(entry), credentials(exit)));
            QCOMPARE(controller->phase(), QString("complete"));
            controller->advance();
            QTRY_VERIFY_WITH_TIMEOUT(!controller->busy(), 90000);
            QVERIFY2(controller->error().isEmpty(), qPrintable(controller->error()));
            QCOMPARE(core.m_serversModel->rowCount(), rows);
            QVERIFY(core.m_serversRepository->serverJsonById(pair) == savedProfile);
            QVERIFY(controller->requestRemoval());
            QCOMPARE(controller->phase(), QString("remove-entry"));
            QElapsedTimer removal;
            removal.start();
            bool recoveredRemoval = false;
            while (controller->phase() != "removed" && removal.elapsed() < 300000) {
                if (!recoveredRemoval && controller->phase() == "remove-exit") {
                    QVERIFY(settings.sync());
                    controller.reset();
                    controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController);
                    QVERIFY(controller->recover(pair, credentials(entry), credentials(exit)));
                    QCOMPARE(controller->phase(), QString("remove-exit"));
                    recoveredRemoval = true;
                }
                controller->advance();
                QTRY_VERIFY_WITH_TIMEOUT(!controller->busy(), 90000);
                QVERIFY2(controller->error().isEmpty(),
                         qPrintable(controller->phase() + ": " + controller->error()));
                QTest::qWait(1000);
            }
            QCOMPARE(controller->phase(), QString("removed"));
            QVERIFY(recoveredRemoval);
            QVERIFY(settings.sync());
        }
        settings.clearSettings();
    }
    void loadsManualTopologyAndTwoHopPages_data()
    {
        QTest::addColumn<QString>("page");
        QTest::newRow("topology") << QString("PageSetupWizardTopology");
        QTest::newRow("two-hop") << QString("PageSetupWizardTwoHop");
    }
    void loadsManualTopologyAndTwoHopPages()
    {
        QFETCH(QString, page);
        SecureQSettings settings("TwoHopUi-" + QUuid::createUuid().toString(), "test", nullptr, false);
        QQmlApplicationEngine engine;
        engine.addImportPath("qrc:/ui/qml/Modules");
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        auto *controller = core.findChild<TwoHopInstallUiController *>();
        QVERIFY(controller);
        QQmlComponent component(&engine, QUrl("qrc:/ui/qml/Pages2/" + page + ".qml"));
        QVERIFY2(component.isReady(), qPrintable(component.errorString()));
        QScopedPointer<QObject> item(component.create());
        QVERIFY2(item, qPrintable(component.errorString()));
        QVERIFY(!controller->busy());
        QVERIFY(controller->pairId().isEmpty());
        QVERIFY(controller->review().isEmpty());
        settings.clearSettings();
    }
};
// ConnectionUiController's Connected handler uses amnApp->networkManager().
// A plain QTEST_MAIN QApplication is not an AmneziaApplication.
int main(int argc, char **argv)
{
    QStandardPaths::setTestModeEnabled(true);
    AmneziaApplication app(argc, argv);
    TwoHopInstallerUiTest test;
    return QTest::qExec(&test, argc, argv);
}
#include "testTwoHopInstallerUi.moc"
