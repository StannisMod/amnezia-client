#include <QTest>
#include <QSignalSpy>
#include <QQmlApplicationEngine>
#include <QQmlComponent>
#include <QQmlContext>
#include <QScopedPointer>
#include <QUuid>
#include <QElapsedTimer>
#include <QJsonArray>
#include <QFile>
#include <QJsonDocument>
#include <QStandardPaths>
#include <QProcess>
#include <QTranslator>
#include "amneziaApplication.h"
#include <memory>
#include "utils/testCoreController.h"
#include "3rd/SortFilterProxyModel/qqmlsortfilterproxymodel.h"
#include "ui/models/containerProps.h"
#include "ui/utils/pageEnum.h"
#include "ui/controllers/selfhosted/twoHopInstallUiController.h"
#include "core/controllers/connectionController.h"
#include "core/controllers/selfhosted/twoHopSshWorker.h"
#include "ui/controllers/connectionUiController.h"
#include "ui/controllers/qml/pageController.h"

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
        auto *deploymentConnections = core.findChild<ConnectionController *>();
        QVERIFY(deploymentConnections);
        auto controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController,
                                                                     nullptr, deploymentConnections);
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
        const bool entryProtection = qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_ENTRY_HEADER_PROTECTION") == 1;
        const bool exitProtection = qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_EXIT_HEADER_PROTECTION") == 1;
        QVERIFY(!entryProtection || entryProtocol == "amnezia-awg2");
        QVERIFY(!exitProtection || exitProtocol == "amnezia-awg2");
        QVERIFY(entryProtocol == "amnezia-wireguard" || entryProtocol == "amnezia-awg2"
                || entryProtocol == "amnezia-openvpn" || entryProtocol == "amnezia-ssxray" || entryProtocol == "amnezia-xray");
        QVERIFY(exitProtocol == "amnezia-wireguard" || exitProtocol == "amnezia-awg2"
                || exitProtocol == "amnezia-openvpn" || exitProtocol == "amnezia-ssxray" || exitProtocol == "amnezia-xray");
        if (resolver.isEmpty()) {
            QVERIFY(controller->approveNative(entryProtocol, exitProtocol, 51820, 51821, "eth0",
                                              "udp", "udp", entryProtection, exitProtection));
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
            const auto spec = [&resolver](const QString &protocol, const QString &endpoint, int port,
                                 const QString &network, const QString &transport, bool headerProtection) {
                if (protocol == "amnezia-xray")
                    return QJsonObject {{"protocol", protocol}, {"endpoint", endpoint}, {"port", port},
                        {"network", network}, {"mtu", 1280}, {"transport", transport},
                        {"serverName", "reality.fixture.test"}, {"realityTarget", resolver}};
                if (protocol == "amnezia-openvpn" || protocol == "amnezia-ssxray")
                    return QJsonObject {{"protocol", protocol}, {"endpoint", endpoint}, {"port", port},
                        {"network", network}, {"mtu", 1280}, {"transport", transport}};
                const QJsonObject awg = protocol == "amnezia-awg2"
                    ? QJsonObject {{"Jc", "4"}, {"Jmin", "40"}, {"Jmax", "70"}} : QJsonObject {};
                QJsonObject result {{"protocol", protocol}, {"endpoint", endpoint}, {"port", port},
                    {"network", network}, {"mtu", 1280}, {"awg", awg}};
                if (headerProtection) result.insert("headerProtection", true);
                return result;
            };
            const QJsonObject inputs {
                {"entryProtocolSpec", spec(entryProtocol, entry, 51820, "10.201.0.0/24", entryTransport, entryProtection)},
                {"exitProtocolSpec", spec(exitProtocol, exit, 51821, "10.200.0.0/24", exitTransport, exitProtection)},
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
            if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_CANCEL_AFTER_PREFLIGHT") == 1
                && controller->phase() == "prepare-exit") {
                // No service/material plan exists yet. Both reviewed sessions
                // must return real absence proofs; no synthetic stop receipt.
                const auto pair = controller->pairId();
                QVERIFY(controller->requestRemoval().isEmpty());
                QElapsedTimer stopping;
                stopping.start();
                while (controller->phase() != "removed" && stopping.elapsed() < 90000) {
                    controller->advance();
                    QTRY_VERIFY_WITH_TIMEOUT(!controller->busy(), 45000);
                    QVERIFY2(controller->error().isEmpty(), qPrintable(controller->error()));
                }
                QCOMPARE(controller->phase(), QString("removed"));
                const auto removed = TwoHopDeploymentJournal::load(pair, settings);
                QVERIFY(removed);
                QCOMPARE(removed->toJson().value("history").toArray().size(), 3);
                QVERIFY(core.m_serversRepository->orderedServerIds().isEmpty());
                QVERIFY(settings.sync());
                qInfo("PASS: installed reviewed-host removal before service preparation; both actual absence proofs acknowledged");
                settings.clearSettings();
                return;
            }
            if (lifecycle && !recovered && controller->phase() == "verify") {
                const auto pair = controller->pairId();
                QVERIFY(settings.sync());
                controller.reset();
                controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController, nullptr, deploymentConnections);
                QVERIFY(controller->recover(pair, credentials(entry), credentials(exit)).isEmpty());
                QCOMPARE(controller->phase(), QString("verify"));
                recovered = true;
            }
            controller->advance();
            QTRY_VERIFY_WITH_TIMEOUT(!controller->busy(), 90000);
            if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_FOREIGN_REPLACE") == 1
                && controller->phase() == "preflight" && !controller->error().isEmpty()) {
                // The planted stale chain is exactly what the entry host
                // holds: the refusal must name it, arm the replace action
                // with the enumerated list, and accept it (measured
                // 2026-12-22: the old flow offered only a pair-scoped
                // cancel and looped on this refusal forever).
                QVERIFY2(controller->error().contains("already deployed"),
                         qPrintable(controller->phase() + ": " + controller->error()));
                QVERIFY(controller->error().contains("two_hop_preflight_failed:foreign_pair"));
                QCOMPARE(controller->foreignPairCount(), 1);
                const auto refusal = controller->replaceForeignChain();
                QVERIFY2(refusal.isEmpty(), qPrintable(refusal));
                qInfo("PASS: foreign-pair refusal named the chain and accepted the replace action");
                QTRY_VERIFY_WITH_TIMEOUT(!controller->busy(), 90000);
                continue;
            }
            QVERIFY2(controller->error().isEmpty(),
                     qPrintable(controller->phase() + ": " + controller->error()));
            QTest::qWait(1000);
        }
        QCOMPARE(controller->phase(), QString("complete"));
        const auto checkDiagnostic = [&] {
            for (int attempt = 0; attempt < 4; ++attempt) {
                controller->refreshDiagnostic();
                QElapsedTimer wait;
                wait.start();
                // The diagnostic is a read-only observation and runs under
                // its own diagnosticPending flag, never busy: waiting on
                // busy() burned all four attempts in under a second while
                // the observation was still in flight (measured 2026-12-21:
                // the assert printed "ready" after the loop had given up).
                while (controller->diagnosticPending() && wait.elapsed() < 45000)
                    QTest::qWait(50);
                if (!controller->diagnosticPending() && controller->diagnostic() == "ready") return true;
                QTest::qWait(250);
            }
            return false;
        };
        QVERIFY2(checkDiagnostic(), qPrintable(controller->diagnostic()));
        qInfo("PASS: reviewed SSH diagnostic is fresh, pair/instance-bound and ready");
        if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_DIAGNOSTIC_FAULTS") == 1) {
            engine.addImportPath("qrc:/ui/qml/Modules");
            engine.rootContext()->setContextProperty("TwoHopInstallController", controller.get());
            QQmlComponent component(&engine, QUrl("qrc:/ui/qml/Pages2/PageChainManagement.qml"));
            QScopedPointer<QObject> page(component.create());
            QVERIFY2(page, qPrintable(component.errorString()));
            const auto mark = [](const QString &name) {
                QFile file("/run/two-hop-fixture/" + name);
                return file.open(QIODevice::WriteOnly | QIODevice::NewOnly);
            };
            const auto shown = [&](const QString &code) {
                QVariant text;
                if (!QMetaObject::invokeMethod(page.data(), "diagnosticText", Q_RETURN_ARG(QVariant, text),
                                              Q_ARG(QVariant, QVariant(code)))) return false;
                for (auto *child : page->findChildren<QObject *>())
                    if (child->property("text").toString() == text.toString() && !text.toString().isEmpty())
                        return true;
                return false;
            };
            QVERIFY(mark("diagnostic-fixture-ready"));
            const QStringList stages {"entry", "transit", "exit"};
            const QStringList expected {"entry-unreachable", "transit-unconfirmed", "exit-readiness-failed"};
            for (int index = 0; index < stages.size(); ++index) {
                const auto stage = stages.at(index);
                QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/diagnostic-" + stage + "-injected"), 60000);
                bool matched = false;
                for (int attempt = 0; attempt < 4 && !matched; ++attempt) {
                    controller->refreshDiagnostic();
                    QTRY_VERIFY_WITH_TIMEOUT(!controller->busy(), 45000);
                    matched = controller->diagnostic() == expected.at(index);
                    if (!matched) QTest::qWait(1000);
                }
                QVERIFY2(matched, qPrintable(controller->diagnostic()));
                QTRY_VERIFY_WITH_TIMEOUT(shown(expected.at(index)), 2000);
                QTRY_COMPARE_WITH_TIMEOUT(controller->diagnostic(), QStringLiteral("stale"), 20000);
                QTRY_VERIFY_WITH_TIMEOUT(shown("stale"), 2000);
                QVERIFY(mark("diagnostic-" + stage + "-observed"));
                QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/diagnostic-" + stage + "-restored"), 60000);
                QVERIFY2(checkDiagnostic(), qPrintable(controller->diagnostic()));
                QTRY_VERIFY_WITH_TIMEOUT(shown("ready"), 2000);
                QVERIFY(mark("diagnostic-" + stage + "-recovered"));
            }
            page.reset(); // Production page clears SSH secrets on destruction.
            QVERIFY(controller->recover(controller->pairId(), credentials(entry), credentials(exit)).isEmpty());
            qInfo("PASS: installed diagnostic faults entry/transit/authenticated exit negative, QML text, stale expiry and recovery");
        }
        QVERIFY(core.m_serversModel->rowCount() > 0);
        QVERIFY(settings.sync());
        if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_USERS") > 0) {
            const bool userTraffic = qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_USERS") == 2;
            const bool sharedTraffic = qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_USERS") == 3;
            QVERIFY(!userTraffic || !controller->sharedUsers());
            QVERIFY(!sharedTraffic || controller->sharedUsers());
            const auto markUser = [](const QString &name) {
                QFile file("/run/two-hop-fixture/" + name);
                return file.open(QIODevice::WriteOnly | QIODevice::NewOnly);
            };
            const auto configureUserRouting = [&] {
                core.m_appSettingsRepository->setUseAmneziaDns(false);
                core.m_appSettingsRepository->setPrimaryDns(resolver);
                core.m_appSettingsRepository->setSecondaryDns(resolver);
                core.m_appSettingsRepository->setSitesSplitTunnelingEnabled(true);
                QJsonArray rules {QJsonObject{{"kind", "cidr"}, {"value", resolver + "/32"},
                                              {"action", "vpn"}, {"ports", "23000"}}};
                if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_LARGE_FLOW") == 1)
                    rules.append(QJsonObject{{"kind", "cidr"}, {"value", resolver + "/32"},
                                             {"action", "vpn"}, {"ports", "23002"}});
                core.m_appSettingsRepository->setDomainRoutingConfig(
                    QJsonObject{{"version", 2}, {"default", "direct"}, {"rules", rules}});
            };
            const auto importUserCopy = [&](const QJsonObject &profile) {
                const auto previous = core.m_serversRepository->orderedServerIds();
                core.m_importCoreController->importConfig(profile);
                for (const auto &candidate : core.m_serversRepository->orderedServerIds())
                    if (!previous.contains(candidate)) return candidate;
                return QString();
            };
            const auto waitUsers = [&] {
                QElapsedTimer timer;
                timer.start();
                while (controller->busy() && timer.elapsed() < 90000)
                    QTest::qWait(50);
                return !controller->busy() && controller->error().isEmpty();
            };
            controller->refreshUsers();
            QVERIFY2(waitUsers(), qPrintable(controller->error()));
            for (int attempt = 0; controller->usersPending() && attempt < 30; ++attempt) {
                QTest::qWait(1000);
                controller->retryUserAction();
                QVERIFY2(waitUsers(), qPrintable(controller->error()));
            }
            QVERIFY(!controller->usersPending());
            QVERIFY(controller->error().isEmpty());
            QSignalSpy exported(controller.get(), &TwoHopInstallUiController::userProfileReady);
            // Simulate a restart with an export intent saved before any private
            // reply arrived. Cancellation must use reviewed SSH and must never
            // emit a stale/user profile, even if no remote snapshot exists.
            const auto userPlan = TwoHopSshWorker::pendingEntry(controller->pairId(), settings);
            QVERIFY(userPlan);
            const QJsonObject abandoned {{"version", 1}, {"pairId", controller->pairId()},
                {"planDigest", userPlan->requestDigest()},
                {"userId", QUuid::createUuid().toString(QUuid::WithoutBraces)},
                {"usersRevision", "0"}, {"usersConfigDigest", QString(64, 'a')}};
            settings.setValue("Conf/twoHopUserExportPending/" + controller->pairId(),
                              QJsonDocument(abandoned).toJson(QJsonDocument::Compact));
            QVERIFY(settings.sync());
            controller->cancelUserExport();
            QVERIFY2(waitUsers(), qPrintable(controller->error()));
            for (int attempt = 0; controller->usersPending() && attempt < 30; ++attempt) {
                QTest::qWait(1000);
                controller->retryUserAction();
                QVERIFY2(waitUsers(), qPrintable(controller->error()));
            }
            QVERIFY(!controller->usersPending());
            QCOMPARE(exported.count(), 0);
            if (controller->sharedUsers()) {
                QStringList oldCopies;
                std::unique_ptr<ConnectionController> sharedConnection;
                QJsonObject previousAdmin;
                if (sharedTraffic) {
                    QVERIFY(qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_APP") == 1);
                    configureUserRouting();
                    previousAdmin = core.m_importCoreController->twoHopDeviceSnapshot(controller->pairId());
                    QVERIFY(!previousAdmin.isEmpty());
                    for (int copy = 0; copy < 2; ++copy) {
                        const auto id = importUserCopy(previousAdmin);
                        QVERIFY(!id.isEmpty());
                        oldCopies.append(id);
                    }
                    sharedConnection = std::make_unique<ConnectionController>(
                        core.m_serversRepository, core.m_appSettingsRepository, vpn.data());
                    QCOMPARE(sharedConnection->openConnection(oldCopies.first()), ErrorCode::NoError);
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Connected, 90000);
                    QVERIFY(markUser("users-connected"));
                    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/users-baseline"), 120000);
                }
                QVERIFY(controller->rotateSharedIdentity());
                QVERIFY2(waitUsers(), qPrintable(controller->error()));
                for (int attempt = 0; controller->usersPending() && attempt < 30; ++attempt) {
                    QTest::qWait(1000);
                    controller->retryUserAction();
                    QVERIFY2(waitUsers(), qPrintable(controller->error()));
                }
                QVERIFY(!controller->usersPending());
                QCOMPARE(exported.count(), 1);
                if (sharedTraffic) {
                    const auto updated = core.m_importCoreController->twoHopDeviceSnapshot(controller->pairId());
                    QVERIFY(updated != previousAdmin);
                    QTRY_VERIFY_WITH_TIMEOUT(vpn->connectionState() != Vpn::Connected, 30000);
                    QVERIFY(markUser("users-revoked"));
                    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/users-loss-passed"), 120000);
                    sharedConnection->closeConnection();
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Disconnected, 45000);
                    QSignalSpy oldState(vpn.data(), &VpnConnection::connectionStateChanged);
                    QCOMPARE(sharedConnection->openConnection(oldCopies.last()), ErrorCode::NoError);
                    QVERIFY(markUser("shared-old-copy-attempted"));
                    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/shared-old-copy-blocked"), 120000);
                    for (const auto &event : oldState)
                        QVERIFY(event.first().value<Vpn::ConnectionState>() != Vpn::Connected);
                    QVERIFY(vpn->connectionState() != Vpn::Connected);
                    sharedConnection->closeConnection();
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Disconnected, 45000);
                    QCOMPARE(sharedConnection->openConnection(controller->pairId()), ErrorCode::NoError);
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Connected, 90000);
                    QVERIFY(markUser("users-admin-connected"));
                    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/users-traffic-passed"), 120000);
                    sharedConnection->closeConnection();
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Disconnected, 45000);
                    sharedConnection.reset();
                    for (const auto &id : oldCopies) core.m_serversRepository->removeServer(id);
                }
            } else {
                const auto before = controller->users().size();
                QVERIFY(controller->createUser(QString::fromUtf8("Installed пользователь")));
                QVERIFY2(waitUsers(), qPrintable(controller->error()));
                for (int attempt = 0; controller->usersPending() && attempt < 30; ++attempt) {
                    QTest::qWait(1000);
                    controller->retryUserAction();
                    QVERIFY2(waitUsers(), qPrintable(controller->error()));
                }
                QVERIFY(!controller->usersPending());
                QCOMPARE(controller->users().size(), before + 1);
                QString id;
                for (const auto &value : controller->users()) {
                    const auto user = value.toMap();
                    if (user.value("name").toString() == QString::fromUtf8("Installed пользователь"))
                        id = user.value("id").toString();
                }
                QVERIFY(!id.isEmpty());
                controller->exportUser(id);
                QVERIFY2(waitUsers(), qPrintable(controller->error()));
                for (int attempt = 0; controller->usersPending() && attempt < 30; ++attempt) {
                    QTest::qWait(1000);
                    controller->retryUserAction();
                    QVERIFY2(waitUsers(), qPrintable(controller->error()));
                }
                QVERIFY(!controller->usersPending());
                QCOMPARE(exported.count(), 1);
                QVERIFY(!exported.first().first().toJsonObject().isEmpty());
                QString issuedServer;
                std::unique_ptr<ConnectionController> issuedConnection;
                if (userTraffic) {
                    QVERIFY(qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_APP") == 1);
                    configureUserRouting();
                    issuedServer = importUserCopy(exported.first().first().toJsonObject());
                    QVERIFY(!issuedServer.isEmpty());
                    issuedConnection = std::make_unique<ConnectionController>(
                        core.m_serversRepository, core.m_appSettingsRepository, vpn.data());
                    QCOMPARE(issuedConnection->openConnection(issuedServer), ErrorCode::NoError);
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Connected, 90000);
                    QVERIFY(markUser("users-connected"));
                    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/users-baseline"), 120000);
                }
                QVERIFY(controller->revokeUser(id));
                QVERIFY2(waitUsers(), qPrintable(controller->error()));
                for (int attempt = 0; controller->usersPending() && attempt < 30; ++attempt) {
                    QTest::qWait(1000);
                    controller->retryUserAction();
                    QVERIFY2(waitUsers(), qPrintable(controller->error()));
                }
                QVERIFY(!controller->usersPending());
                bool revoked = false;
                for (const auto &value : controller->users())
                    if (value.toMap().value("id").toString() == id)
                        revoked = value.toMap().value("revoked").toBool();
                QVERIFY(revoked);
                controller->exportUser(id);
                QVERIFY(!controller->busy());
                QCOMPARE(exported.count(), 1);
                if (userTraffic) {
                    QTRY_VERIFY_WITH_TIMEOUT(vpn->connectionState() != Vpn::Connected, 30000);
                    QVERIFY(markUser("users-revoked"));
                    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/users-loss-passed"), 120000);
                    issuedConnection->closeConnection();
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Disconnected, 45000);
                    QCOMPARE(issuedConnection->openConnection(controller->pairId()), ErrorCode::NoError);
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Connected, 90000);
                    QVERIFY(markUser("users-admin-connected"));
                    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/users-traffic-passed"), 120000);
                    issuedConnection->closeConnection();
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Disconnected, 45000);
                    issuedConnection.reset();
                    core.m_serversRepository->removeServer(issuedServer);
                }
            }
            qInfo("PASS: reviewed SSH user management and private export/rotation; not issued-user traffic acceptance");
        }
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
                    if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_LARGE_FLOW") == 1) {
                        auto routing = core.m_appSettingsRepository->domainRoutingConfig();
                        auto rules = routing.value("rules").toArray();
                        rules.append(QJsonObject{{"kind", "cidr"}, {"value", resolver + "/32"},
                                                 {"action", "vpn"}, {"ports", "23002"}});
                        routing.insert("rules", rules);
                        core.m_appSettingsRepository->setDomainRoutingConfig(routing);
                    }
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
            auto &connection = *deploymentConnections;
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
                if (entryProtocol == "amnezia-ssxray" || entryProtocol == "amnezia-xray") {
                    // Exercise the installed service boundary, not a fake IPC
                    // implementation. Stale tokens/private route overrides
                    // must not replace or stop the current capture owner.
                    const auto checked = IpcClient::withInterface(
                        [](QSharedPointer<IpcInterfaceReplica> iface) {
                            auto current = iface->xrayCurrentToken();
                            if (!current.waitForFinished() || current.returnValue() <= 0) return false;
                            const auto token = current.returnValue();
                            auto stale = iface->xrayStartRouting(token + 1, QByteArray("{}"));
                            if (!stale.waitForFinished() || stale.returnValue()) return false;
                            auto injected = iface->xrayStartRouting(token,
                                QByteArray(R"({"sing_box_routing":{},"local_socks":{"port":1,"server":"192.0.2.1"}})"));
                            if (!injected.waitForFinished() || injected.returnValue()) return false;
                            auto stopped = iface->xrayStopOwned(token + 1);
                            if (!stopped.waitForFinished() || !stopped.returnValue()) return false;
                            auto remaining = iface->xrayCurrentToken();
                            return remaining.waitForFinished() && remaining.returnValue() == token;
                        }, [] { return false; });
                    QVERIFY(checked);
                    QCOMPARE(vpn->connectionState(), Vpn::Connected);
                }
                QVERIFY(mark("app-connected"));
                if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_SERVICE_CRASH") == 1) {
                    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/service-crashed"), 90000);
                    QTRY_VERIFY_WITH_TIMEOUT(vpn->connectionState() != Vpn::Connected, 30000);
                    QVERIFY(mark("app-service-lost"));
                    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/service-restarted"), 90000);
                    connection.closeConnection();
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Disconnected, 45000);
                    QCOMPARE(connection.openConnection(controller->pairId()), ErrorCode::NoError);
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Connected, 90000);
                    QVERIFY(mark("app-service-recovered"));
                }
                if (qEnvironmentVariableIntValue("AMNEZIA_TWO_HOP_INSTALL_HELPER_HANG") == 1) {
                    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/helper-stopped"), 90000);
                    QTRY_VERIFY_WITH_TIMEOUT(vpn->connectionState() != Vpn::Connected, 30000);
                    QVERIFY(mark("helper-lost"));
                    QTRY_VERIFY_WITH_TIMEOUT(QFile::exists("/run/two-hop-fixture/helper-restored"), 90000);
                    QTRY_COMPARE_WITH_TIMEOUT(vpn->connectionState(), Vpn::Connected, 90000);
                    QVERIFY(mark("helper-recovered"));
                }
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
            controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController, nullptr, deploymentConnections);
            QVERIFY(controller->recover(pair, credentials(entry), credentials(exit)).isEmpty());
            QCOMPARE(controller->phase(), QString("complete"));
            controller->advance();
            QTRY_VERIFY_WITH_TIMEOUT(!controller->busy(), 90000);
            QVERIFY2(controller->error().isEmpty(), qPrintable(controller->error()));
            QCOMPARE(core.m_serversModel->rowCount(), rows);
            QVERIFY(core.m_serversRepository->serverJsonById(pair) == savedProfile);
            QVERIFY(controller->requestRemoval().isEmpty());
            QCOMPARE(controller->phase(), QString("remove-entry"));
            QElapsedTimer removal;
            removal.start();
            bool recoveredRemoval = false;
            while (controller->phase() != "removed" && removal.elapsed() < 300000) {
                if (!recoveredRemoval && controller->phase() == "remove-exit") {
                    QVERIFY(settings.sync());
                    controller.reset();
                    controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController, nullptr, deploymentConnections);
                    QVERIFY(controller->recover(pair, credentials(entry), credentials(exit)).isEmpty());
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
    void hostFieldsKeepOpenVpnTransportsIndependent()
    {
        SecureQSettings settings("TwoHopProtocolUi-" + QUuid::createUuid().toString(), "test", nullptr, false);
        QQmlApplicationEngine engine;
        engine.addImportPath("qrc:/ui/qml/Modules");
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        QQmlComponent component(&engine, QUrl("qrc:/ui/qml/Components/TwoHopHostFields.qml"));
        QVERIFY2(component.isReady(), qPrintable(component.errorString()));
        QScopedPointer<QObject> entry(component.create()), exit(component.create());
        QVERIFY2(entry && exit, qPrintable(component.errorString()));
        auto *entrySelector = entry->findChild<QObject *>("twoHopProtocolSelector");
        auto *exitSelector = exit->findChild<QObject *>("twoHopProtocolSelector");
        QVERIFY(entrySelector && exitSelector);
        QCOMPARE(entrySelector->property("count").toInt(), 6);
        QVERIFY(entrySelector->setProperty("currentIndex", 3));
        QVERIFY(exitSelector->setProperty("currentIndex", 2));
        QCOMPARE(entry->property("protocol").toString(), QString("amnezia-openvpn"));
        QCOMPARE(exit->property("protocol").toString(), QString("amnezia-openvpn"));
        QCOMPARE(entry->property("openVpnTransport").toString(), QString("tcp"));
        QCOMPARE(exit->property("openVpnTransport").toString(), QString("udp"));
        QVERIFY(entrySelector->setProperty("currentIndex", 4));
        QCOMPARE(entry->property("protocol").toString(), QString("amnezia-ssxray"));
        QVERIFY(entrySelector->setProperty("currentIndex", 5));
        QCOMPARE(entry->property("protocol").toString(), QString("amnezia-xray"));
        QCOMPARE(exit->property("openVpnTransport").toString(), QString("udp"));
        auto *protection = entry->findChild<QObject *>("twoHopHeaderProtection");
        QVERIFY(protection);
        QVERIFY(protection->setProperty("checked", true));
        QCOMPARE(entry->property("headerProtection").toBool(), false);
        QVERIFY(entrySelector->setProperty("currentIndex", 1));
        QCOMPARE(entry->property("headerProtection").toBool(), true);
        QCOMPARE(exit->property("headerProtection").toBool(), false);
        QVERIFY(entrySelector->setProperty("currentIndex", 0));
        QCOMPARE(entry->property("headerProtection").toBool(), false);
        settings.clearSettings();
    }
    // A full-access share must surface its exact refusal reason instead of
    // a generic "operation is running" dead end (measured 2026-01-01 on the
    // phone), and its attach must not run its own SSH through an active
    // VPN: on Android the app's sockets are routed into its own tunnel and
    // the entry server sees no traffic at all while the user watches a
    // network failure. The gate mirrors the deployment advance: pre-gate
    // refusals never leak the reservation, failures release via finish(),
    // a settled attach releases in its completion.
    void importAdminShareSurfacesRefusalsAndGatesOnConnectedVpn()
    {
        SecureQSettings settings("TwoHopRefusal-" + QUuid::createUuid().toString(), "test", nullptr, false);
        QQmlApplicationEngine engine;
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        auto *deploymentConnections = core.findChild<ConnectionController *>();
        QVERIFY(deploymentConnections);
        auto controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController,
                                                                     nullptr, deploymentConnections);
        const auto credential = [](const QString &host) {
            return QJsonObject {{"hostName", host}, {"userName", "root"},
                                {"secretData", "test-secret"}, {"port", 22}};
        };
        const auto share = [&](const QJsonObject &entry, const QJsonObject &exit) {
            return QJsonObject {{"type", "amnezia_two_hop_admin"}, {"version", 1},
                                {"entry", entry}, {"exit", exit}};
        };

        // A malformed share is rejected with its own reason, not a boolean.
        const auto malformed = controller->importAdminShare(
            QJsonObject {{"type", "amnezia"}, {"version", 1}});
        QVERIFY(!malformed.isEmpty());
        QVERIFY2(malformed.contains("two-hop administration share"), qPrintable(malformed));
        QVERIFY(!controller->busy());

        // A pre-gate refusal (incomplete credentials) must not leak the
        // deployment reservation: another owner can still reserve.
        const QJsonObject incomplete {{"hostName", "203.0.113.1"}, {"userName", "root"}, {"secretData", "x"}};
        const auto incompleteRefusal = controller->importAdminShare(share(incomplete, credential("203.0.113.2")));
        QVERIFY(!incompleteRefusal.isEmpty());
        QVERIFY2(incompleteRefusal.contains("intermediate node form is incomplete"), qPrintable(incompleteRefusal));
        QVERIFY(!controller->busy());
        QObject preGateHolder;
        QVERIFY(deploymentConnections->reserveDeployment(&preGateHolder));
        deploymentConnections->releaseDeployment(&preGateHolder);

        // While another owner holds the deployment reservation (as a
        // connected VPN does), the attach gate must refuse instead of
        // silently blackholing its own SSH inside the device's tunnel.
        QObject holder;
        QVERIFY(deploymentConnections->reserveDeployment(&holder));
        const auto gated = controller->importAdminShare(share(credential("203.0.113.1"), credential("203.0.113.2")));
        QVERIFY(!gated.isEmpty());
        QVERIFY2(gated.contains("Disconnect the VPN"), qPrintable(gated));
        QVERIFY(!controller->busy());
        deploymentConnections->releaseDeployment(&holder);
        settings.clearSettings();
    }
    // Pasting a full-access share as text must behave like scanning its QR:
    // both arrive as the same vpn:// URL. Previously the paste path
    // rejected a valid admin share with ImportInvalidConfigError (900)
    // while the QR encoding of the same share imported fine
    // (measured 2026-01-01 on the phone).
    void pastedAdminShareTextImportsLikeQr()
    {
        SecureQSettings settings("TwoHopPaste-" + QUuid::createUuid().toString(), "test", nullptr, false);
        QQmlApplicationEngine engine;
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        const auto credential = [](const QString &host) {
            return QJsonObject {{"hostName", host}, {"userName", "root"},
                                {"secretData", "test-secret"}, {"port", 22}};
        };
        // The exact wire format the desktop share page produces.
        const QJsonObject wireShare {{"type", "amnezia_two_hop_admin"}, {"version", 1},
            {"pairId", "05dad8e3-65a4-45fd-8db1-cf36911888ff"},
            {"entry", credential("203.0.113.1")}, {"exit", credential("203.0.113.2")}};
        const auto compressed = qCompress(QJsonDocument(wireShare).toJson(QJsonDocument::Compact), 8);
        QString url = "vpn://";
        url += QString::fromLatin1(compressed.toBase64(
            QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));

        const auto result = core.m_importCoreController->extractConfigFromData(url);
        QCOMPARE(result.errorCode, ErrorCode::NoError);
        QCOMPARE(result.config.value("type").toString(), QString("amnezia_two_hop_admin"));
        QCOMPARE(result.config.value("entry").toObject().value("port").toInt(), 22);
        settings.clearSettings();
    }
    // A completed pair is read-only in management: no pseudo-editable
    // fields, no protocol selectors, no replacement flow (rebuilding means
    // Remove + fresh Install). The page shows the journal summary,
    // diagnostics and removal only.
    void managementPageIsReadOnlyForCompletePair()
    {
        SecureQSettings settings("TwoHopReadOnly-" + QUuid::createUuid().toString(), "test", nullptr, false);
        QQmlApplicationEngine engine;
        engine.addImportPath("qrc:/ui/qml/Modules");
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        auto controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController, nullptr);
        engine.rootContext()->setContextProperty("TwoHopInstallController", controller.get());
        QQmlComponent connectionComponent(&engine);
        connectionComponent.setData("import QtQml\nQtObject { property bool isConnected: false;"
                                    " property bool isConnectionInProgress: false }", QUrl());
        QScopedPointer<QObject> connection(connectionComponent.create());
        QVERIFY2(connection, qPrintable(connectionComponent.errorString()));
        engine.rootContext()->setContextProperty("ConnectionController", connection.data());

        const QString pair = QUuid::createUuid().toString(QUuid::WithoutBraces);
        const auto review = [](const QString &host, const QString &fingerprint) {
            return QJsonObject {{"address", host}, {"algorithm", "ssh-ed25519"},
                {"fingerprint", fingerprint}, {"hostName", host}, {"port", 22}, {"userName", "root"}};
        };
        const QJsonObject topology {{"dnsPath", "exit"}, {"entryProtocol", "amnezia-awg2"},
            {"entryServerId", pair + "-entry"}, {"exitProtocol", "amnezia-awg2"},
            {"exitServerId", pair + "-exit"}, {"failClosed", true}, {"id", pair},
            {"ipv6Policy", "block"}, {"version", 1}};
        // A journal the loader accepts must replay its history into the final
        // operation: five acknowledgements (preflight→activate) leave the pair
        // complete at revision 5. Shape mirrors a real deployment record;
        // hosts and fingerprints are anonymized loopback values.
        const auto ack = [](const char *step, int revision) {
            return QJsonObject {{"receiptDigest", QString(64, QChar('1'))},
                {"requestDigest", QString(64, QChar('2'))},
                {"revision", QString::number(revision)}, {"step", step}};
        };
        const QJsonArray history {ack("preflight", 1), ack("prepare-exit", 2),
            ack("prepare-entry", 3), ack("verify", 4), ack("activate", 5)};
        const QJsonObject journal {
            {"entryReview", review("127.0.0.11", "SHA256:" + QString(43, QChar('A')))},
            {"exitReview", review("127.0.0.12", "SHA256:" + QString(43, QChar('B')))},
            {"history", history},
            {"operation", QJsonObject {{"id", QUuid::createUuid().toString(QUuid::WithoutBraces)},
                {"pending", false}, {"revision", QString::number(5)}, {"step", "complete"},
                {"topology", topology}, {"version", 1}}},
            {"version", 1}};
        const auto credential = [](const QString &host) {
            return QJsonObject {{"hostName", host}, {"port", 22},
                {"secretData", "test-secret"}, {"userName", "root"}};
        };
        settings.setValue("Conf/twoHopDeployment/" + pair,
            QJsonDocument(journal).toJson(QJsonDocument::Compact));
        settings.setValue("Conf/twoHopCredentials/" + pair,
            QJsonDocument(QJsonObject {{"version", 1}, {"entry", credential("127.0.0.11")},
                {"exit", credential("127.0.0.12")}}).toJson(QJsonDocument::Compact));
        QVERIFY(settings.sync());

        QVERIFY(controller->selectPair(pair));
        QCOMPARE(controller->phase(), QString("complete"));
        QVERIFY(controller->hasCredentials());
        QVERIFY(controller->hasSharablePair());
        QVERIFY(!controller->diagnosticPending());

        QQmlComponent component(&engine, QUrl("qrc:/ui/qml/Pages2/PageChainManagement.qml"));
        QScopedPointer<QObject> page(component.create());
        QVERIFY2(page, qPrintable(component.errorString()));
        QVERIFY(page->property("hasPair").toBool());

        auto *entryFields = page->findChild<QObject *>("twoHopEntryFields");
        auto *exitFields = page->findChild<QObject *>("twoHopExitFields");
        auto *dnsField = page->findChild<QObject *>("twoHopReadinessDns");
        QVERIFY(entryFields && exitFields && dnsField);
        QVERIFY(!entryFields->property("visible").toBool());
        QVERIFY(!exitFields->property("visible").toBool());
        QVERIFY(!dnsField->property("visible").toBool());

        QVERIFY(!page->findChild<QObject *>("twoHopReplacePairButton"));
        QVERIFY(!page->findChild<QObject *>("twoHopReviewReplacementButton"));
        QVERIFY(!page->findChild<QObject *>("twoHopReplacementConfirmation"));

        auto *summary = page->findChild<QObject *>("twoHopInstalledSummary");
        QVERIFY(summary);
        QVERIFY(summary->property("visible").toBool());
        auto *remove = page->findChild<QObject *>("twoHopStopPairButton");
        QVERIFY(remove);
        QVERIFY(remove->property("visible").toBool());

        // No background work to settle before teardown: selectPair performs
        // no SSH, and without a pendingEntry preparation record the page's
        // diagnostic refresh is a documented no-op (the pool is never used).
        settings.clearSettings();
        QVERIFY(settings.sync());
        QVERIFY(!controller->hasSharablePair());
    }

    // Measured 2026-12-15: after a completed install the wizard page stays
    // alive under the navigation stack with automatic=true, and EVERY
    // changed() emission (diagnostic expiry, user-operation finish, the
    // management page's own periodic timers) pushed ANOTHER management page
    // onto the stack. The unbounded push storm saturated the GUI thread and
    // froze the app ("answers once every two seconds"). Completion
    // navigation must be one-shot regardless of how many changed() or
    // operationCompleted emissions arrive after completion.
    void completionChangedStormNavigatesToManagementOnce()
    {
        SecureQSettings settings("TwoHopStorm-" + QUuid::createUuid().toString(), "test", nullptr, false);
        QQmlApplicationEngine engine;
        engine.addImportPath("qrc:/ui/qml/Modules");
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        auto controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController, nullptr);
        engine.rootContext()->setContextProperty("TwoHopInstallController", controller.get());
        QQmlComponent connectionComponent(&engine);
        connectionComponent.setData("import QtQml\nQtObject { property bool isConnected: false;"
                                    " property bool isConnectionInProgress: false }", QUrl());
        QScopedPointer<QObject> connection(connectionComponent.create());
        QVERIFY2(connection, qPrintable(connectionComponent.errorString()));
        engine.rootContext()->setContextProperty("ConnectionController", connection.data());

        const QString pair = QUuid::createUuid().toString(QUuid::WithoutBraces);
        const auto review = [](const QString &host, const QString &fingerprint) {
            return QJsonObject {{"address", host}, {"algorithm", "ssh-ed25519"},
                {"fingerprint", fingerprint}, {"hostName", host}, {"port", 22}, {"userName", "root"}};
        };
        const QJsonObject topology {{"dnsPath", "exit"}, {"entryProtocol", "amnezia-awg2"},
            {"entryServerId", pair + "-entry"}, {"exitProtocol", "amnezia-awg2"},
            {"exitServerId", pair + "-exit"}, {"failClosed", true}, {"id", pair},
            {"ipv6Policy", "block"}, {"version", 1}};
        const auto ack = [](const char *step, int revision) {
            return QJsonObject {{"receiptDigest", QString(64, QChar('1'))},
                {"requestDigest", QString(64, QChar('2'))},
                {"revision", QString::number(revision)}, {"step", step}};
        };
        const QJsonArray history {ack("preflight", 1), ack("prepare-exit", 2),
            ack("prepare-entry", 3), ack("verify", 4), ack("activate", 5)};
        const QJsonObject journal {
            {"entryReview", review("127.0.0.11", "SHA256:" + QString(43, QChar('A')))},
            {"exitReview", review("127.0.0.12", "SHA256:" + QString(43, QChar('B')))},
            {"history", history},
            {"operation", QJsonObject {{"id", QUuid::createUuid().toString(QUuid::WithoutBraces)},
                {"pending", false}, {"revision", QString::number(5)}, {"step", "complete"},
                {"topology", topology}, {"version", 1}}},
            {"version", 1}};
        const auto credential = [](const QString &host) {
            return QJsonObject {{"hostName", host}, {"port", 22},
                {"secretData", "test-secret"}, {"userName", "root"}};
        };
        settings.setValue("Conf/twoHopDeployment/" + pair,
            QJsonDocument(journal).toJson(QJsonDocument::Compact));
        settings.setValue("Conf/twoHopCredentials/" + pair,
            QJsonDocument(QJsonObject {{"version", 1}, {"entry", credential("127.0.0.11")},
                {"exit", credential("127.0.0.12")}}).toJson(QJsonDocument::Compact));
        QVERIFY(settings.sync());

        QVERIFY(controller->selectPair(pair));
        QCOMPARE(controller->phase(), QString("complete"));
        QVERIFY(controller->hasCredentials());

        QQmlComponent component(&engine, QUrl("qrc:/ui/qml/Pages2/PageSetupWizardTwoHop.qml"));
        QScopedPointer<QObject> page(component.create());
        QVERIFY2(page, qPrintable(component.errorString()));
        QVERIFY(page->property("hasPair").toBool());
        auto *pageController = core.findChild<PageController *>();
        QVERIFY(pageController);
        QSignalSpy navigation(pageController, &PageController::goToPage);
        // The Install button leaves automatic=true set for the whole life of
        // the page (never reset after completion) - the storm precondition.
        page->setProperty("automatic", true);
        for (int i = 0; i < 10; ++i)
            emit controller->changed();
        for (int i = 0; i < 3; ++i)
            emit controller->operationCompleted();
        QTRY_COMPARE_WITH_TIMEOUT(navigation.count(), 1, 5000);
        // Let any queued re-entrant emissions land: the count must not grow.
        QTest::qWait(200);
        QCOMPARE(navigation.count(), 1);
        QVERIFY(page->property("completionNavigated").toBool());
        settings.clearSettings();
    }

    // Measured 2026-12-16: "!busy" visibility on the Change-SSH-logins
    // button blinked it at every inter-step gap of the automatic install
    // (busy drops for the ~1.5s advance-timer window between steps), which
    // read as a button flipping between "Cancel installation" and
    // "Change SSH logins". The button must stay hidden for the whole
    // automatic run, and remain reachable when the wizard is idle (the
    // broken-logins escape hatch).
    void changeLoginsButtonDoesNotBlinkDuringAutomaticRun()
    {
        SecureQSettings settings("TwoHopBlink-" + QUuid::createUuid().toString(), "test", nullptr, false);
        QQmlApplicationEngine engine;
        engine.addImportPath("qrc:/ui/qml/Modules");
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        auto controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController, nullptr);
        engine.rootContext()->setContextProperty("TwoHopInstallController", controller.get());
        QQmlComponent connectionComponent(&engine);
        // isConnected=true on purpose: the wizard's 1.5s advance timer must
        // never start a real controller operation from inside this test -
        // the assertions below are synchronous binding evaluations, and a
        // stray operation flipping busy would make them pass or fail on
        // timing instead of on the visibility rule under test.
        connectionComponent.setData("import QtQml\nQtObject { property bool isConnected: true;"
                                    " property bool isConnectionInProgress: false }", QUrl());
        QScopedPointer<QObject> connection(connectionComponent.create());
        QVERIFY2(connection, qPrintable(connectionComponent.errorString()));
        engine.rootContext()->setContextProperty("ConnectionController", connection.data());

        // A mid-install pair: history acks preflight+prepare-exit leave the
        // operation pending at prepare-entry (revision 3), the state the
        // advance timer walks through with automatic=true.
        const QString pair = QUuid::createUuid().toString(QUuid::WithoutBraces);
        const auto review = [](const QString &host, const QString &fingerprint) {
            return QJsonObject {{"address", host}, {"algorithm", "ssh-ed25519"},
                {"fingerprint", fingerprint}, {"hostName", host}, {"port", 22}, {"userName", "root"}};
        };
        const QJsonObject topology {{"dnsPath", "exit"}, {"entryProtocol", "amnezia-awg2"},
            {"entryServerId", pair + "-entry"}, {"exitProtocol", "amnezia-awg2"},
            {"exitServerId", pair + "-exit"}, {"failClosed", true}, {"id", pair},
            {"ipv6Policy", "block"}, {"version", 1}};
        const auto ack = [](const char *step, int revision) {
            return QJsonObject {{"receiptDigest", QString(64, QChar('1'))},
                {"requestDigest", QString(64, QChar('2'))},
                {"revision", QString::number(revision)}, {"step", step}};
        };
        const QJsonArray history {ack("preflight", 1), ack("prepare-exit", 2)};
        const QJsonObject journal {
            {"entryReview", review("127.0.0.11", "SHA256:" + QString(43, QChar('A')))},
            {"exitReview", review("127.0.0.12", "SHA256:" + QString(43, QChar('B')))},
            {"history", history},
            {"operation", QJsonObject {{"id", QUuid::createUuid().toString(QUuid::WithoutBraces)},
                {"pending", true}, {"revision", QString::number(3)}, {"step", "prepare-entry"},
                {"topology", topology}, {"version", 1}}},
            {"version", 1}};
        const auto credential = [](const QString &host) {
            return QJsonObject {{"hostName", host}, {"port", 22},
                {"secretData", "test-secret"}, {"userName", "root"}};
        };
        settings.setValue("Conf/twoHopDeployment/" + pair,
            QJsonDocument(journal).toJson(QJsonDocument::Compact));
        settings.setValue("Conf/twoHopCredentials/" + pair,
            QJsonDocument(QJsonObject {{"version", 1}, {"entry", credential("127.0.0.11")},
                {"exit", credential("127.0.0.12")}}).toJson(QJsonDocument::Compact));
        QVERIFY(settings.sync());

        QVERIFY(controller->selectPair(pair));
        QCOMPARE(controller->phase(), QString("prepare-entry"));
        QVERIFY(controller->hasCredentials());

        QQmlComponent component(&engine, QUrl("qrc:/ui/qml/Pages2/PageSetupWizardTwoHop.qml"));
        QScopedPointer<QObject> page(component.create());
        QVERIFY2(page, qPrintable(component.errorString()));
        QVERIFY(page->property("hasPair").toBool());
        auto *changeLogins = page->findChild<QObject *>("twoHopChangeLoginsButton");
        QVERIFY(changeLogins);
        // Idle wizard (post-restart): the escape hatch is reachable.
        QVERIFY(!page->property("automatic").toBool());
        QVERIFY(changeLogins->property("visible").toBool());
        // The automatic run (Install pressed): the button must stay hidden
        // for the whole run. This is exactly the inter-step-gap state
        // (busy=false); declarative bindings re-evaluate synchronously, so
        // the assertions are timing-independent, and the isConnected stub
        // keeps the advance timer from ever starting a real operation.
        page->setProperty("automatic", true);
        QVERIFY(!controller->busy());
        QVERIFY(!changeLogins->property("visible").toBool());
        // The advance timer window passes with nothing runnable: no
        // operation is started and the button stays hidden throughout.
        QTest::qWait(1700);
        QVERIFY(!controller->busy());
        QVERIFY(!changeLogins->property("visible").toBool());
        // Back to idle: reachable again.
        page->setProperty("automatic", false);
        QVERIFY(changeLogins->property("visible").toBool());
        QVERIFY(!controller->busy());
        settings.clearSettings();
    }

    // Pages reachable from the pair flows must load with the full context
    // even in the empty state; structural QML errors here abort production.
    void shareAndManagementPagesLoad()
    {
        SecureQSettings settings("TwoHopPages-" + QUuid::createUuid().toString(), "test", nullptr, false);
        // Declared before the engine so it outlives every QML reference.
        auto containerProps = std::make_unique<ContainerProps>();
        QQmlApplicationEngine engine;
        engine.addImportPath("qrc:/ui/qml/Modules");
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        auto controller = std::make_unique<TwoHopInstallUiController>(&settings, core.m_importCoreController, nullptr);
        engine.rootContext()->setContextProperty("TwoHopInstallController", controller.get());
        // Production registers these via AmneziaApplication::registerTypes();
        // tests must do the same or the pages refuse to load.
        qmlRegisterType<qqsfpm::QQmlSortFilterProxyModel>("SortFilterProxyModel", 0, 2, "SortFilterProxyModel");
        qmlRegisterSingletonInstance("ContainerProps", 1, 0, "ContainerProps", containerProps.get());
        qmlRegisterSingletonType(QUrl("qrc:/ui/qml/Filters/ContainersModelFilters.qml"),
                                 "ContainersModelFilters", 1, 0, "ContainersModelFilters");
        for (const char *path : {"qrc:/ui/qml/Pages2/PageShare.qml",
                                 "qrc:/ui/qml/Pages2/PageShareFullAccess.qml",
                                 "qrc:/ui/qml/Pages2/PageChainManagement.qml",
                                 "qrc:/ui/qml/Pages2/PageSettingsServerServices.qml"}) {
            QVERIFY(!controller->dnsEnabled());
            QQmlComponent component(&engine, QUrl(path));
            QVERIFY2(component.isReady(), qPrintable(component.errorString()));
            QScopedPointer<QObject> page(component.create());
            QVERIFY2(page, qPrintable(component.errorString()));
        }
        settings.clearSettings();
    }

    void diagnosticQmlLoadsRealCatalog_data()
    {
        QTest::addColumn<QString>("language");
        QTest::addColumn<QString>("diagnostic");
        QTest::addColumn<QString>("review");
        QTest::addColumn<QString>("topology");
        QTest::newRow("ru_RU") << QString("ru_RU")
            << QString::fromUtf8("Диагностическое состояние неизвестно. Текущая готовность не подтверждена.")
            << QString::fromUtf8("Вход: %1\n%2\n\nВыход: %3\n%4")
            << QString::fromUtf8("Двухузловая цепочка");
        QTest::newRow("fr_FR") << QString("fr_FR")
            << QString::fromUtf8("L’état du diagnostic est inconnu. La disponibilité actuelle n’est pas confirmée.")
            << QString::fromUtf8("Entrée : %1\n%2\n\nSortie : %3\n%4")
            << QString::fromUtf8("Deux sauts");
        QTest::newRow("es_ES") << QString("es_ES")
            << QString::fromUtf8("Se desconoce el estado del diagnóstico. No se confirma la disponibilidad actual.")
            << QString::fromUtf8("Entrada: %1\n%2\n\nSalida: %3\n%4")
            << QString::fromUtf8("Dos saltos");
        QTest::newRow("uk_UA") << QString("uk_UA")
            << QString::fromUtf8("Діагностичний стан невідомий. Поточну готовність не підтверджено.")
            << QString::fromUtf8("Вхід: %1\n%2\n\nВихід: %3\n%4")
            << QString::fromUtf8("Двовузловий ланцюжок");
        QTest::newRow("zh_CN") << QString("zh_CN")
            << QString::fromUtf8("诊断状态未知，无法确认当前是否就绪。")
            << QString::fromUtf8("入口：%1\n%2\n\n出口：%3\n%4")
            << QString::fromUtf8("双跳");
        QTest::newRow("ko_KR") << QString("ko_KR")
            << QString::fromUtf8("진단 상태를 알 수 없습니다. 현재 준비 상태는 확인되지 않았습니다.")
            << QString::fromUtf8("진입: %1\n%2\n\n출구: %3\n%4")
            << QString::fromUtf8("2홉");
        QTest::newRow("hi_IN") << QString("hi_IN")
            << QString::fromUtf8("निदान की स्थिति अज्ञात है। वर्तमान तैयारी की पुष्टि नहीं हुई है।")
            << QString::fromUtf8("प्रवेश: %1\n%2\n\nनिकास: %3\n%4")
            << QString::fromUtf8("टू-हॉप");
        QTest::newRow("ar_EG") << QString("ar_EG")
            << QString::fromUtf8("حالة التشخيص غير معروفة. لم يتم تأكيد الجاهزية الحالية.")
            << QString::fromUtf8("الدخول: %1\n%2\n\nالخروج: %3\n%4")
            << QString::fromUtf8("قفزتان");
        QTest::newRow("fa_IR") << QString("fa_IR")
            << QString::fromUtf8("وضعیت عیب‌یابی نامشخص است. آمادگی فعلی تأیید نشده است.")
            << QString::fromUtf8("ورودی: %1\n%2\n\nخروجی: %3\n%4")
            << QString::fromUtf8("دوپرشی");
        QTest::newRow("ur_PK") << QString("ur_PK")
            << QString::fromUtf8("تشخیصی حالت نامعلوم ہے۔ موجودہ تیاری کی تصدیق نہیں ہوئی۔")
            << QString::fromUtf8("داخلہ: %1\n%2\n\nخروج: %3\n%4")
            << QString::fromUtf8("دو ہاپ");
        QTest::newRow("th_TH") << QString("th_TH")
            << QString::fromUtf8("ไม่ทราบสถานะการวินิจฉัย ยังไม่ยืนยันความพร้อมใช้งานในขณะนี้")
            << QString::fromUtf8("ขาเข้า: %1\n%2\n\nขาออก: %3\n%4")
            << QString::fromUtf8("สองฮอป");
        QTest::newRow("my_MM") << QString("my_MM")
            << QString::fromUtf8("စစ်ဆေးမှုအခြေအနေကို မသိပါ။ လက်ရှိ အဆင်သင့်ဖြစ်မှုကို အတည်မပြုရသေးပါ။")
            << QString::fromUtf8("အဝင်: %1\n%2\n\nအထွက်: %3\n%4")
            << QString::fromUtf8("နှစ်ဆင့်");
    }
    void diagnosticQmlLoadsRealCatalog()
    {
        QFETCH(QString, language);
        QFETCH(QString, diagnostic);
        QFETCH(QString, review);
        QFETCH(QString, topology);
        const auto directory = qEnvironmentVariable("AMNEZIA_TWO_HOP_QM_DIR");
        if (directory.isEmpty()) QSKIP("Explicit freshly compiled catalog directory required");
        QTranslator translator;
        QVERIFY(translator.load(directory + "/amneziavpn_" + language + ".qm"));
        QVERIFY(QCoreApplication::installTranslator(&translator));
        struct Cleanup {
            QTranslator *translator;
            ~Cleanup() { QCoreApplication::removeTranslator(translator); }
        } cleanup {&translator};
        SecureQSettings settings("TwoHopRealLocale-" + QUuid::createUuid().toString(), "test", nullptr, false);
        QQmlApplicationEngine engine;
        engine.addImportPath("qrc:/ui/qml/Modules");
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        QQmlComponent component(&engine, QUrl("qrc:/ui/qml/Pages2/PageChainManagement.qml"));
        QScopedPointer<QObject> page(component.create());
        QVERIFY2(page, qPrintable(component.errorString()));
        bool shown = false;
        for (auto *child : page->findChildren<QObject *>())
            shown |= child->property("text").toString() == diagnostic;
        QVERIFY(shown);
        QCOMPARE(translator.translate("TwoHopInstallUiController", "Entry: %1\n%2\n\nExit: %3\n%4"),
                 review);
        QCOMPARE(translator.translate("PageSetupWizardTopology", "Two-hop"),
                 topology);
        const auto hasText = [&](const QString &text) {
            for (auto *child : page->findChildren<QObject *>())
                if (child->property("text").toString() == text) return true;
            return false;
        };
        // The read-only management surface replaced the replacement dialog:
        // its summary and destructive-action strings must load from the real
        // catalog like everything else on the page.
        const char *summary = "Installed chain";
        const auto translatedSummary = translator.translate("PageSetupWizardTwoHop", summary);
        QVERIFY(!translatedSummary.isEmpty());
        QVERIFY(translatedSummary != QString::fromUtf8(summary));
        QVERIFY(hasText(translatedSummary));
        const char *forget = "Forget the removed pair records";
        const auto translatedForget = translator.translate("PageSetupWizardTwoHop", forget);
        QVERIFY(!translatedForget.isEmpty());
        QVERIFY(translatedForget != QString::fromUtf8(forget));
        QVERIFY(hasText(translatedForget));
        const QStringList codes {"ready", "entry-unreachable", "exit-readiness-failed",
                                 "transit-unconfirmed", "adapter-unavailable", "stale", "unknown"};
        const QList<QByteArray> sources {
            "Fresh hop readiness confirmed. This is not the device VPN Connected check.",
            "Entry SSH control channel is unreachable. Transit and exit state are unknown.",
            "The exit authenticated a failed readiness check. Its configured Internet probes failed.",
            "No authenticated hop response. Transit, exit availability or filtering may be responsible.",
            "The entry transit adapter is unavailable.",
            "Diagnostic observation expired. Refresh to check again.",
            "Diagnostic state is unknown. No current readiness is inferred."};
        for (int i = 0; i < codes.size(); ++i) {
            const auto expected = translator.translate("PageSetupWizardTwoHop", sources.at(i).constData());
            QVERIFY(!expected.isEmpty());
            QVERIFY(expected != QString::fromUtf8(sources.at(i)));
            QVariant text;
            QVERIFY(QMetaObject::invokeMethod(page.data(), "diagnosticText", Q_RETURN_ARG(QVariant, text),
                                             Q_ARG(QVariant, QVariant(codes.at(i)))));
            QCOMPARE(text.toString(), expected);
        }
        settings.clearSettings();
    }

    void diagnosticQmlRetranslatesAndFallsBack()
    {
        SecureQSettings settings("TwoHopLocale-" + QUuid::createUuid().toString(), "test", nullptr, false);
        QQmlApplicationEngine engine;
        engine.addImportPath("qrc:/ui/qml/Modules");
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        QQmlComponent component(&engine, QUrl("qrc:/ui/qml/Pages2/PageChainManagement.qml"));
        QScopedPointer<QObject> page(component.create());
        QVERIFY2(page, qPrintable(component.errorString()));
        class Translator : public QTranslator {
        public:
            bool isEmpty() const override { return false; }
            QString translate(const char *context, const char *source, const char *, int) const override {
                if (QByteArray(context) == "PageSetupWizardTwoHop"
                    && QByteArray(source) == "Diagnostic state is unknown. No current readiness is inferred.")
                    return QString::fromUtf8("Состояние неизвестно. Готовность не подтверждена.");
                return {};
            }
        } translator;
        struct Cleanup {
            QTranslator *translator;
            ~Cleanup() { QCoreApplication::removeTranslator(translator); }
        } cleanup {&translator};
        QVERIFY(QCoreApplication::installTranslator(&translator));
        engine.retranslate();
        const auto shown = [&] (const QString &text) {
            for (auto *child : page->findChildren<QObject *>())
                if (child->property("text").toString() == text) return true;
            return false;
        };
        QTRY_VERIFY(shown(QString::fromUtf8("Состояние неизвестно. Готовность не подтверждена.")));
        QVERIFY(QCoreApplication::removeTranslator(&translator));
        engine.retranslate();
        QTRY_VERIFY(shown("Diagnostic state is unknown. No current readiness is inferred."));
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
