#include <QtTest>
#include <QCryptographicHash>
#include <QJsonDocument>
#include <QJsonArray>
#include <QTemporaryDir>
#include <QFile>
#include <QProcess>
#include <QStandardPaths>
#include <functional>
#include "secureQSettings.h"
#include "core/controllers/selfhosted/twoHopSshWorker.h"
#include "core/controllers/selfhosted/twoHopDeploymentJournal.h"
#include "core/controllers/selfhosted/twoHopDeploymentCoordinator.h"
#include "core/controllers/selfhosted/twoHopPrerequisites.h"
#include <QElapsedTimer>
#include "core/controllers/selfhosted/importController.h"
#include "ui/controllers/selfhosted/twoHopInstallUiController.h"

using namespace amnezia;

namespace {
QString digest(const QByteArray &bytes)
{
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

TwoHopOperation operation()
{
    TwoHopOperation op;
    op.id = "a1223344-5566-7788-9900-aabbccddeeff";
    op.topology.id = "11223344-5566-7788-9900-aabbccddeeff";
    op.topology.entryServerId = "entry";
    op.topology.exitServerId = "exit";
    op.topology.entryProtocol = DockerContainer::WireGuard;
    op.topology.exitProtocol = DockerContainer::OpenVpn;
    op.step = TwoHopOperation::Step::PrepareEntry;
    op.pending = true;
    op.revision = 3;
    return op;
}

QJsonObject gateway()
{
    return {{"pairId", operation().topology.id}, {"entryProtocol", "amnezia-wireguard"},
            {"exitProtocol", "amnezia-openvpn"}, {"nativeProfile", "SYNTHETIC-PRIVATE-PAYLOAD"},
            {"health", QJsonObject {{"key", "SYNTHETIC-ADMIN-KEY"}}}};
}

QJsonObject runtime()
{
    return {{"gatewayImage", "registry.test/gateway@sha256:" + QString(64, 'a')},
            {"entryImage", "registry.test/entry@sha256:" + QString(64, 'b')},
            {"entryProtocol", "amnezia-wireguard"}, {"entryPort", 51820}, {"entryTransport", "udp"}};
}

template<typename Plan>
class Transport : public TwoHopSshTransport
{
public:
    explicit Transport(const Plan &plan) : plan(plan) {}
    const Plan &plan;
    QStringList commands;
    QMap<QString, QByteArray> uploads;
    QString corrupt;
    bool complete = false;
    bool buildFailed = false;
    std::function<void()> onCommand;
    ErrorCode uploadError = ErrorCode::NoError;
    QString directory() const { return "/tmp/amnezia-two-hop-1000-" + plan.requestDigest(); }
    QJsonArray existing;
    QByteArray privatePayload;
    QJsonObject lastReceipt;
    QStringList downloads;

    ErrorCode downloadPrivate(const QString &path, qint64, const QByteArray &, QByteArray &payload) override
    {
        downloads.append(path);
        payload = corrupt == "download" ? QByteArray("partial") : privatePayload;
        return ErrorCode::NoError;
    }

    ErrorCode uploadPrivate(const QString &path, const QByteArray &payload) override
    {
        if (uploadError != ErrorCode::NoError)
            return uploadError;
        uploads.insert(path, payload);
        return ErrorCode::NoError;
    }

    ErrorCode runPublicCommand(const QString &command, QByteArray &output) override
    {
        commands.append(command);
        if (onCommand)
            onCommand();
        if (command == "id -u") {
            output = "1000\n";
            return ErrorCode::NoError;
        }
        QJsonObject receipt;
        if (command.contains("--clean-export-sha256")) {
            receipt = {{"version", 1}, {"pairId", plan.pairId()}, {"requestDigest", plan.requestDigest()},
                       {"uid", 1000}, {"cleaned", true}};
        } else if (command.contains("--export-uid")) {
            receipt = {{"version", 1}, {"pairId", plan.pairId()}, {"requestDigest", plan.requestDigest()},
                       {"materialDigest", QString(64, 'd')}, {"uid", 1000},
                       {"path", "/var/lib/amnezia-two-hop-exports/1000-" + plan.requestDigest() + "/service-client.json"},
                       {"bytes", privatePayload.size()}, {"sha256", digest(privatePayload)}};
            if (corrupt == "export-path")
                receipt.insert("path", "/etc/shadow");
        } else if (command.contains("--clean-transfer")) {
            receipt = {{"version", 1}, {"directory", directory()}, {"cleaned", true}};
        } else if (command.contains("--request-digest")) {
            receipt = {{"version", 1}, {"directory", directory()}, {"uid", 1000}, {"complete", existing}};
            if (corrupt == "path")
                receipt.insert("directory", "/tmp/unsafe';echo injected");
        } else if (command.contains("--manifest-base64")) {
            const QString base = "/opt/amnezia/two-hop/" + plan.pairId();
            receipt = {{"version", 1}, {"pairId", plan.pairId()}, {"bundleDigest", plan.bundleDigest()},
                       {"workersDirectory", base + "/workers/" + plan.bundleDigest()},
                       {"stateDirectory", base + "/state"}};
            if (corrupt == "bundle")
                receipt.insert("bundleDigest", QString(64, '0'));
        } else if (command.contains("import_staged.py")) {
            const QString kind = command.contains("--kind gateway") ? "gateway" : "request";
            const auto bytes = uploads.value(directory() + "/" + kind + ".pending");
            receipt = {{"version", 1}, {"pairId", plan.pairId()}, {"kind", kind},
                       {"sha256", digest(bytes)}, {"bytes", bytes.size()}};
            if (corrupt == "import")
                receipt.insert("sha256", QString(64, '0'));
        } else if (command.contains("--clean-device-export")) {
            receipt = {{"version", 1}, {"pairId", plan.pairId()}, {"requestDigest", plan.requestDigest()},
                       {"uid", 1000}, {"cleaned", true}};
        } else if (command.contains("--export-device")) {
            receipt = {{"version", 1}, {"pairId", plan.pairId()}, {"requestDigest", plan.requestDigest()},
                       {"materialDigest", QString(64, 'd')}, {"uid", 1000},
                       {"path", "/var/lib/amnezia-two-hop-device-exports/1000-" + plan.requestDigest() + "/device-profile.json"},
                       {"bytes", privatePayload.size()}, {"sha256", digest(privatePayload)}};
            if (corrupt == "export-path")
                receipt.insert("path", "/etc/shadow");
            if (corrupt == "export-busy" || corrupt == "export-busy-binding")
                receipt = {{"version", 1}, {"pairId", plan.pairId()}, {"busy", true},
                    {"planDigest", corrupt == "export-busy" ? plan.request().value("planDigest") : QJsonValue(QString(64, '0'))}};
        } else if (command.contains("--verify-closed")) {
            const auto encoded = command.section("--request-base64 ", 1).trimmed();
            auto token = encoded;
            token.remove('\'');
            const auto raw = QByteArray::fromBase64(token.toLatin1());
            const auto request = QJsonDocument::fromJson(raw).object();
            for (const auto &field : {"version", "pairId", "operationId", "revision", "step"})
                receipt.insert(field, request.value(field));
            receipt.insert("requestDigest", corrupt == "digest" ? QString(64, '0') : digest(raw));
            receipt.insert("complete", complete);
        } else if (command.contains("--activate") || command.contains("--stop")) {
            const auto request = plan.request();
            for (const auto &field : {"version", "pairId", "operationId", "revision", "step"})
                receipt.insert(field, request.value(field));
            receipt.insert("requestDigest", corrupt == "digest" ? QString(64, '0') : plan.requestDigest());
            receipt.insert("complete", complete);
        } else if (command.contains("/host_service.py")) {
            const auto request = plan.request();
            for (const auto &field : {"version", "pairId", "operationId", "revision", "step"})
                receipt.insert(field, request.value(field));
            receipt.insert("requestDigest", corrupt == "digest" ? QString(64, '0') : plan.requestDigest());
            receipt.insert("complete", complete);
            receipt.insert("desiredRunning", true);
            receipt.insert("unitActive", false);
            receipt.insert("processesRunning", false);
            if (corrupt == "readiness")
                receipt.insert("ready", true);
        } else if (command.contains("/exit_material_job.py") || command.contains("/entry_material_job.py")) {
            receipt = plan.request();
            receipt.insert("requestDigest", plan.requestDigest());
            receipt.insert("complete", true);
            receipt.insert("materialDigest", corrupt == "material" ? QString("invalid") : QString(64, 'd'));
        } else if (command.contains("/exit_identity_job.py")) {
            receipt = plan.request();
            receipt.insert("requestDigest", corrupt == "digest" ? QString(64, '0') : plan.requestDigest());
            receipt.insert("complete", true);
            receipt.insert("publicKey", corrupt == "pin" ? QString("not-a-key")
                : QString::fromLatin1(QByteArray(32, 'p').toBase64()));
            if (corrupt == "image")
                receipt.insert("imageId", "runtime:latest");
        } else if (command.contains("/image_job.py")) {
            receipt = plan.request();
            receipt.insert("requestDigest", corrupt == "digest" ? QString(64, '0') : plan.requestDigest());
            receipt.insert("complete", complete);
            receipt.insert("failed", buildFailed);
            receipt.insert("imageId", complete ? QJsonValue("sha256:" + QString(64, 'd')) : QJsonValue(QJsonValue::Null));
            if (corrupt == "image")
                receipt.insert("imageId", "runtime:latest");
        } else {
            const auto request = plan.request();
            receipt = {{"version", 1}, {"pairId", plan.pairId()},
                       {"operationId", request.value("operationId")}, {"revision", request.value("revision")},
                       {"step", "prepare-entry"}, {"requestDigest", plan.requestDigest()}, {"complete", complete}};
            if (corrupt == "operation")
                receipt.insert("operationId", "other");
            if (corrupt == "revision")
                receipt.insert("revision", "4");
            if (corrupt == "digest")
                receipt.insert("requestDigest", QString(64, '0'));
        }
        output = QJsonDocument(receipt).toJson(QJsonDocument::Compact);
        lastReceipt = receipt;
        return ErrorCode::NoError;
    }
};
}

class TwoHopSshWorkerTest : public QObject
{
    Q_OBJECT
private slots:
    void shadowsocksEntryRuntimeRequiresDualTransport()
    {
        auto op = operation();
        op.topology.entryProtocol = DockerContainer::SSXray;
        auto config = gateway();
        config.insert("entryProtocol", "amnezia-ssxray");
        auto owner = runtime();
        owner.insert("entryProtocol", "amnezia-ssxray");
        owner.insert("entryTransport", "tcp+udp");
        QVERIFY(TwoHopEntryPlan::create(op, config, owner));
        for (const auto &transport : {"tcp", "udp"}) {
            owner.insert("entryTransport", transport);
            QVERIFY(!TwoHopEntryPlan::create(op, config, owner));
        }
        owner = runtime();
        owner.insert("entryTransport", "tcp+udp");
        QVERIFY(!TwoHopEntryPlan::create(operation(), gateway(), owner));
    }

    void shadowsocksPrivateDeviceCompositionRejectsRoutingBypasses()
    {
        SecureQSettings settings("TwoHopWorkerTest", "ss-device-compose", nullptr, false);
        SecureServersRepository servers(&settings);
        SecureAppSettingsRepository app(&settings);
        ImportController importer(&servers, &app);
        auto topology = operation().topology;
        topology.entryProtocol = DockerContainer::SSXray;
        TwoHopHealthEndpoint health {topology.id, "10.202.0.1", 18081, QByteArray(32, 'k')};
        QJsonObject server {{"address", "192.0.2.2"}, {"port", 443}, {"method", "aes-256-gcm"},
            {"password", QString::fromLatin1(QByteArray(32, 's').toBase64())}};
        QJsonObject outbound {{"protocol", "shadowsocks"},
            {"settings", QJsonObject {{"servers", QJsonArray {server}}}}};
        QJsonObject native {{"outbounds", QJsonArray {outbound}}};
        const auto compose = [&](const QJsonObject &profile) {
            const QJsonObject snapshot {{"version", 1}, {"pairId", topology.id}, {"protocol", "amnezia-ssxray"},
                {"materialDigest", QString(64, 'a')}, {"planDigest", QString(64, 'b')},
                {"requestDigest", QString(64, 'c')},
                {"nativeProfile", QString::fromUtf8(QJsonDocument(profile).toJson())}};
            return importer.composeTwoHopDevice(QJsonDocument(snapshot).toJson(), topology, health);
        };
        const auto config = compose(native);
        QVERIFY(!config.isEmpty());
        QCOMPARE(config.value("defaultContainer").toString(), QString("amnezia-ssxray"));
        QCOMPARE(config.value("containers").toArray().first().toObject().value("twoHopHealth").toObject(), health.toJson());
        for (const auto &field : {"routing", "inbounds", "dns"}) {
            auto changed = native;
            changed.insert(field, QJsonObject {});
            QVERIFY(compose(changed).isEmpty());
        }
        outbound.insert("streamSettings", QJsonObject {{"sockopt", QJsonObject {{"mark", 123}}}});
        QVERIFY(compose(QJsonObject {{"outbounds", QJsonArray {outbound}}}).isEmpty());
        QCOMPARE(servers.serversCount(), 0);
    }

    void shadowsocksPublicSpecRequiresExactDualTransport()
    {
        QJsonObject spec {{"protocol", "amnezia-ssxray"}, {"endpoint", "192.0.2.2"},
            {"network", "10.201.0.0/24"}, {"port", 443}, {"mtu", 1280}, {"transport", "tcp+udp"}};
        QVERIFY(TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-ssxray"));
        QVERIFY(!TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-wireguard"));
        for (const auto &transport : {"tcp", "udp", ""}) {
            auto changed = spec;
            changed.insert("transport", transport);
            QVERIFY(!TwoHopSshWorker::validPublicProtocolSpec(changed, "amnezia-ssxray"));
        }
        spec.insert("password", "must-not-be-public");
        QVERIFY(!TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-ssxray"));
    }

    void validatesPublicOpenVpnExitSpecWithoutPrivateOptions()
    {
        QJsonObject spec {{"protocol", "amnezia-openvpn"}, {"endpoint", "192.0.2.100"},
            {"port", 1194}, {"network", "10.200.0.0/24"}, {"mtu", 1280}, {"transport", "tcp"}};
        QVERIFY(TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-openvpn"));
        spec.insert("transport", "udp");
        QVERIFY(TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-openvpn"));
        spec.insert("transport", "tcp\nplugin bad");
        QVERIFY(!TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-openvpn"));
        spec.insert("transport", "tcp");
        QVERIFY(!TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-wireguard"));
        spec.insert("caPrivateKey", "SYNTHETIC-SECRET");
        QVERIFY(!TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-openvpn"));
    }

    void prerequisiteJobThroughReviewedSsh()
    {
        const auto portText = qEnvironmentVariable("AMNEZIA_TWO_HOP_PREREQUISITE_SSH_PORT");
        if (portText.isEmpty())
            QSKIP("Explicit disposable SSH fixture required");
        bool validPort = false;
        const auto port = portText.toInt(&validPort);
        QVERIFY(validPort && port > 0 && port <= 65535);
        const auto password = qEnvironmentVariable("AMNEZIA_TWO_HOP_PREREQUISITE_SSH_PASSWORD");
        QVERIFY(!password.isEmpty());
        const auto identity = PinnedSshSession::discover("127.0.0.1", port);
        QVERIFY2(identity.valid(), qPrintable(identity.error));
        ServerCredentials credentials {"127.0.0.1", "root", password, port};
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        SecureQSettings settings("TwoHopWorkerTest", "real-prerequisites", nullptr, false);
        auto op = operation();
        op.step = TwoHopOperation::Step::Preflight;
        op.revision = 1;
        bool complete = false;
        QElapsedTimer deadline;
        deadline.start();
        while (!complete && deadline.elapsed() < 600000) {
            // Reconnect with the original reviewed pin after every bounded call:
            // package installation must not depend on SSH channel lifetime.
            PinnedSshSession session;
            const auto error = session.connect(credentials, identity);
            QVERIFY2(error.isEmpty(), qPrintable(error));
            TwoHopPinnedTransport transport(session);
            const auto result = TwoHopPrerequisites::ensure(op, "entry", settings, transport);
            QCOMPARE(result.error, ErrorCode::NoError);
            complete = result.complete;
            if (!complete)
                QTest::qWait(1000);
        }
        QVERIFY(complete);
        PinnedSshSession session;
        QVERIFY(session.connect(credentials, identity).isEmpty());
        const auto check = session.executeBoundedPublic("docker buildx version");
        QVERIFY2(check.succeeded(), qPrintable(check.error));
        QVERIFY(check.output.contains("buildx"));
    }

    void prerequisiteJobPersistsSourceAndInspectsBoundDetachedUnit()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        SecureQSettings settings("TwoHopWorkerTest", "prerequisites", nullptr, false);
        auto op = operation();
        op.step = TwoHopOperation::Step::Preflight;
        op.revision = 1;
        struct Transport final : TwoHopSshTransport {
            QByteArray report = "LoadState=not-found\n";
            QStringList commands;
            std::function<void()> before;
            ErrorCode runPublicCommand(const QString &command, QByteArray &output) override {
                if (before) before();
                commands.append(command);
                output = command.contains("systemctl show") ? report : QByteArray {};
                return ErrorCode::NoError;
            }
            ErrorCode uploadPrivate(const QString &, const QByteArray &) override { return ErrorCode::SshInternalError; }
        } transport;
        const auto key = "Conf/twoHopPrerequisites/" + op.topology.id + "/entry";
        transport.before = [&] { QVERIFY(settings.value(key).isValid()); };
        const auto started = TwoHopPrerequisites::ensure(op, "entry", settings, transport);
        QCOMPARE(started.error, ErrorCode::NoError);
        QVERIFY(!started.complete);
        QVERIFY(transport.commands.last().contains("systemd-run"));
        QVERIFY(transport.commands.last().contains("--no-block"));
        QVERIFY(transport.commands.last().contains("MemoryMax=4294967296"));
        const auto binding = digest(settings.value(key).toByteArray());
        QFile source(":/server_scripts/two_hop_prerequisites.sh");
        QVERIFY(source.open(QIODevice::ReadOnly));
        const auto recipe = source.readAll();
        transport.report = "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\n"
            "Description=amnezia-two-hop-prerequisites:" + binding.toLatin1()
            + "\nEnvironment=AMNEZIA_RECIPE=" + recipe.toBase64()
            + "\nExecStart={ path=/bin/sh ; argv[]=/bin/sh -c /bin/echo \"$$AMNEZIA_RECIPE\" | /usr/bin/base64 -d | /bin/sh ; ignore_errors=no ; status=0 }\n"
              "User=root\nGroup=root\nCPUQuotaPerSecUSec=2s\nMemoryMax=4294967296\nMemorySwapMax=0\n"
              "TimeoutStartUSec=30min\nRemainAfterExit=yes\nExecMainStatus=0\n";
        const auto completed = TwoHopPrerequisites::ensure(op, "entry", settings, transport);
        QCOMPARE(completed.error, ErrorCode::NoError);
        QVERIFY(completed.complete);
        QCOMPARE(completed.receipt.value("requestDigest").toString(), binding);
        const auto valid = transport.report;
        transport.report.replace("$$AMNEZIA_RECIPE", "$AMNEZIA_RECIPE");
        QVERIFY(TwoHopPrerequisites::ensure(op, "entry", settings, transport).complete);
        transport.report.replace("ActiveState=active", "ActiveState=activating");
        transport.report.replace("SubState=exited", "SubState=start");
        const auto running = TwoHopPrerequisites::ensure(op, "entry", settings, transport);
        QCOMPARE(running.error, ErrorCode::NoError);
        QVERIFY(!running.complete);
        transport.report.replace("$AMNEZIA_RECIPE", "$OTHER_RECIPE");
        QVERIFY(TwoHopPrerequisites::ensure(op, "entry", settings, transport).error != ErrorCode::NoError);
        transport.report = valid;
        transport.report.replace("CPUQuotaPerSecUSec=2s", "CPUQuotaPerSecUSec=infinity");
        QVERIFY(TwoHopPrerequisites::ensure(op, "entry", settings, transport).error != ErrorCode::NoError);
        transport.report = valid;
        transport.report.replace("ActiveState=active", "ActiveState=failed");
        QVERIFY(TwoHopPrerequisites::ensure(op, "entry", settings, transport).error != ErrorCode::NoError);
        QCOMPARE(TwoHopPrerequisites::ensure(op, "entry", settings, transport, true).error, ErrorCode::NoError);
        QVERIFY(transport.commands.last().contains("systemctl restart"));
        QVERIFY(!settings.backupAppConfig().contains("twoHopPrerequisites"));
    }

    void composesNativeDeviceWithPinnedContainerHealthWithoutImporting()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        SecureQSettings settings("TwoHopWorkerTest", "device-compose", nullptr, false);
        SecureServersRepository servers(&settings);
        SecureAppSettingsRepository app(&settings);
        ImportController importer(&servers, &app);
        TwoHopInstallUiController wizard(&settings, &importer);
        QVERIFY(!wizard.approve({}, {}));
        QVERIFY(!wizard.recover("unknown", {}, {}));
        wizard.discover({}, {});
        QVERIFY(!wizard.busy());
        QVERIFY(!wizard.error().isEmpty());
        QVERIFY(wizard.review().isEmpty());
        wizard.advance();
        QVERIFY(!wizard.busy());
        auto topology = operation().topology;
        TwoHopHealthEndpoint health {topology.id, "10.200.0.1", 18081, QByteArray(32, 'k')};
        const auto key = QString::fromLatin1(QByteArray(32, 'a').toBase64());
        const QString native = "[Interface]\nPrivateKey = " + key
            + "\nAddress = 10.201.0.2/32\n[Peer]\nPublicKey = " + key
            + "\nEndpoint = 192.0.2.2:51820\nAllowedIPs = 0.0.0.0/0\n";
        QJsonObject snapshot {
            {"version", 1}, {"pairId", topology.id}, {"protocol", "amnezia-wireguard"},
            {"materialDigest", QString(64, 'a')}, {"planDigest", QString(64, 'b')},
            {"requestDigest", QString(64, 'c')}, {"nativeProfile", native}
        };
        const auto compose = [&] {
            return importer.composeTwoHopDevice(QJsonDocument(snapshot).toJson(QJsonDocument::Compact), topology, health);
        };
        const auto config = compose();
        QVERIFY(!config.isEmpty());
        QCOMPARE(config.value("containers").toArray().first().toObject().value("twoHopHealth").toObject(), health.toJson());
        QCOMPARE(servers.serversCount(), 0);
        const auto encodedSnapshot = QJsonDocument(snapshot).toJson(QJsonDocument::Compact);
        QCOMPARE(importer.saveTwoHopDevice(encodedSnapshot, topology, health), ErrorCode::NoError);
        QCOMPARE(importer.saveTwoHopDevice(encodedSnapshot, topology, health), ErrorCode::NoError);
        QCOMPARE(servers.serversCount(), 1);
        SecureServersRepository reopened(&settings);
        QCOMPARE(reopened.serversCount(), 1);
        const auto persisted = reopened.serverJsonById(topology.id);
        QVERIFY(persisted);
        QCOMPARE(persisted->value("containers").toArray().first().toObject().value("twoHopHealth").toObject(), health.toJson());
        auto changedProfile = config;
        changedProfile.insert("description", "must-not-overwrite");
        QVERIFY(!servers.saveTwoHopNativeDurably(topology.id, changedProfile));
        snapshot.insert("adminKey", "must-not-enter-profile");
        QVERIFY(compose().isEmpty());
        snapshot.remove("adminKey");
        topology.entryProtocol = DockerContainer::Awg2;
        snapshot.insert("protocol", "amnezia-awg2");
        QVERIFY(compose().isEmpty()); // WG bytes cannot silently become AWG.
        snapshot.insert("nativeProfile", native + "Jc = 4\nJmin = 40\nJmax = 70\n");
        const auto awg = compose();
        QVERIFY(!awg.isEmpty());
        QCOMPARE(awg.value("defaultContainer").toString(), QString("amnezia-awg2"));
        QCOMPARE(awg.value("containers").toArray().first().toObject().value("container").toString(), QString("amnezia-awg2"));
        topology.entryProtocol = DockerContainer::OpenVpn;
        snapshot.insert("protocol", "amnezia-openvpn");
        snapshot.insert("nativeProfile", "client\nproto tcp4-client\nremote 192.0.2.2 1194\n"
                        "remote-cert-tls server\n<key>\nSYNTHETIC-CLIENT-PRIVATE-KEY\n</key>\n");
        const auto openvpn = compose();
        QVERIFY(!openvpn.isEmpty());
        QCOMPARE(openvpn.value("defaultContainer").toString(), QString("amnezia-openvpn"));
        const auto openvpnContainer = openvpn.value("containers").toArray().first().toObject();
        QCOMPARE(openvpnContainer.value("twoHopHealth").toObject(), health.toJson());
        const auto last = QJsonDocument::fromJson(
            openvpnContainer.value("openvpn").toObject().value("last_config").toString().toUtf8()).object();
        QCOMPARE(last.value("config").toString(), snapshot.value("nativeProfile").toString()
                 + QStringLiteral("\nroute %1 255.255.255.255 vpn_gateway\n").arg(health.address));
        snapshot.insert("nativeProfile", "client\n");
        QVERIFY(compose().isEmpty());
        snapshot.insert("nativeProfile", native);
        snapshot.insert("protocol", "amnezia-wireguard");
        QVERIFY(compose().isEmpty());
        health.pairId = "other";
        QVERIFY(compose().isEmpty());
    }

    void durablePublicCrossHostJournalPinsReviewsAndRejectsStaleTransitions()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        SecureQSettings settings("TwoHopWorkerTest", "deployment-journal", nullptr, false);
        const ServerCredentials entry {"entry.test", "root", "SYNTHETIC-ENTRY-SSH-SECRET", 22};
        const ServerCredentials exit {"exit.test", "admin", "SYNTHETIC-EXIT-SSH-SECRET", 2222};
        const SshIdentity entryPin {"192.0.2.2",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'a').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        const SshIdentity exitPin {"192.0.2.100",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'b').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        auto journal = TwoHopDeploymentJournal::create(operation().topology, entry, entryPin, exit, exitPin);
        QVERIFY(journal);
        QVERIFY(journal->persistInitial(settings));
        SecureQSettings preflightSettings("TwoHopWorkerTest", "preflight", nullptr, false);
        auto preflightJournal = *journal;
        QVERIFY(preflightJournal.persistInitial(preflightSettings));
        struct PreflightTransport final : TwoHopSshTransport {
            QByteArray machine = QByteArray(64, 'a');
            int calls = 0;
            ErrorCode runPublicCommand(const QString &command, QByteArray &output) override
            {
                ++calls;
                if (!command.startsWith("sudo -n python3 -I -c "))
                    return ErrorCode::SshInternalError;
                output = QJsonDocument(QJsonObject {{"version", 1}, {"ready", true},
                    {"machineDigest", QString::fromLatin1(machine)}}).toJson(QJsonDocument::Compact);
                return ErrorCode::NoError;
            }
            ErrorCode uploadPrivate(const QString &, const QByteArray &) override { return ErrorCode::SshInternalError; }
        } preflightEntry, preflightExit;
        QVERIFY(TwoHopDeploymentCoordinator::preflight(preflightJournal, preflightSettings,
            preflightEntry, preflightExit).error != ErrorCode::NoError);
        QVERIFY(preflightJournal.operation().pending);
        QCOMPARE(preflightJournal.operation().step, TwoHopOperation::Step::Preflight);
        preflightExit.machine = QByteArray(64, 'b');
        const auto preflight = TwoHopDeploymentCoordinator::preflight(
            preflightJournal, preflightSettings, preflightEntry, preflightExit);
        QCOMPARE(preflight.error, ErrorCode::NoError);
        QVERIFY(preflight.complete);
        QCOMPARE(preflightJournal.operation().step, TwoHopOperation::Step::PrepareExit);
        QVERIFY(!preflightJournal.operation().pending);
        QCOMPARE(preflightEntry.calls, 2);
        QCOMPARE(preflightExit.calls, 2);
        auto stale = *journal;
        QVERIFY(journal->begin(settings));
        QVERIFY(journal->operation().pending);
        QCOMPARE(journal->operation().revision, quint64(1));
        QVERIFY(!stale.begin(settings));
        QVERIFY(!journal->requestRemoval(settings));
        auto recovered = TwoHopDeploymentJournal::load(operation().topology.id, settings);
        QVERIFY(recovered);
        QCOMPARE(recovered->operation().toJson(), journal->operation().toJson());
        auto credentials = entry;
        credentials.secretData = "ROTATED-SSH-SECRET";
        QVERIFY(recovered->reviewedIdentity(false, credentials).valid());
        credentials.userName = "other";
        QVERIFY(!recovered->reviewedIdentity(false, credentials).valid());
        QVERIFY(!TwoHopReviewedSessions::open(*recovered, credentials, exit));
        auto changedExit = exit;
        changedExit.port = 22;
        QVERIFY(!TwoHopReviewedSessions::open(*recovered, entry, changedExit));
        auto incorrect = recovered->operation();
        ++incorrect.revision;
        QVERIFY(!recovered->acknowledge(incorrect, QString(64, 'a'), QString(64, 'b'), settings));
        QVERIFY(recovered->acknowledge(recovered->operation(), QString(64, 'a'), QString(64, 'b'), settings));
        while (recovered->operation().step != TwoHopOperation::Step::Complete) {
            QVERIFY(recovered->begin(settings));
            QVERIFY(recovered->acknowledge(recovered->operation(), QString(64, 'a'), QString(64, 'b'), settings));
        }
        QVERIFY(recovered->operation().canIssueProfiles()); // ledger, not native verification
        auto corrupt = recovered->toJson();
        auto review = corrupt.value("entryReview").toObject();
        review.insert("secretData", "must-never-persist");
        corrupt.insert("entryReview", review);
        QVERIFY(!TwoHopDeploymentJournal::fromJson(corrupt));
        auto encoded = QJsonDocument(recovered->toJson()).toJson(QJsonDocument::Compact);
        QVERIFY(!encoded.contains("SYNTHETIC-ENTRY-SSH-SECRET"));
        QVERIFY(!encoded.contains("SYNTHETIC-EXIT-SSH-SECRET"));
        QVERIFY(!settings.backupAppConfig().contains("twoHopDeployment"));
        QVERIFY(recovered->requestRemoval(settings));
        QVERIFY(recovered->begin(settings));
        QCOMPARE(recovered->operation().step, TwoHopOperation::Step::RemoveEntry);
        QVERIFY(recovered->acknowledge(recovered->operation(), QString(64, 'a'), QString(64, 'b'), settings));
        QVERIFY(recovered->begin(settings));
        QCOMPARE(recovered->operation().step, TwoHopOperation::Step::RemoveExit);
        QVERIFY(recovered->acknowledge(recovered->operation(), QString(64, 'a'), QString(64, 'b'), settings));
        QCOMPARE(recovered->operation().step, TwoHopOperation::Step::Removed);
        QVERIFY(TwoHopDeploymentJournal::load(operation().topology.id, settings));
    }

    void persistsEntryMaterialAndInstallsServiceWithoutManualStaging()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        SecureQSettings settings("TwoHopWorkerTest", "entry-material-service", nullptr, false);
        const auto op = operation();
        const auto image = TwoHopImagePlan::create(op);
        QVERIFY(image);
        Transport imageTransport(*image);
        imageTransport.complete = true;
        const auto built = TwoHopSshWorker::pollImage(*image, imageTransport);
        QCOMPARE(built.error, ErrorCode::NoError);
        const QJsonObject spec {{"protocol", "amnezia-wireguard"}, {"endpoint", "192.0.2.2"},
            {"port", 51820}, {"network", "10.201.0.0/24"}, {"mtu", 1380}, {"awg", QJsonObject {}}};
        const auto material = TwoHopEntryMaterialPlan::create(op, built.receipt, spec);
        QVERIFY(material);
        Transport materialTransport(*material);
        materialTransport.onCommand = [&] {
            const auto stored = QJsonDocument::fromJson(settings.value(
                "Conf/twoHopPendingEntryMaterial/" + material->pairId()).toByteArray()).object();
            QCOMPARE(stored.value("request").toObject(), material->request());
        };
        const auto initialized = TwoHopSshWorker::initializeEntryMaterialPersisted(op, *material, settings, materialTransport);
        QCOMPARE(initialized.error, ErrorCode::NoError);
        QVERIFY(initialized.complete);
        QVERIFY(materialTransport.uploads.isEmpty());
        QVERIFY(!settings.backupAppConfig().contains("twoHopPendingEntryMaterial"));
        const auto restored = TwoHopSshWorker::pendingEntryMaterial(material->pairId(), settings);
        QVERIFY(restored);
        QCOMPARE(restored->request(), material->request());
        materialTransport.corrupt = "material";
        QVERIFY(TwoHopSshWorker::initializeEntryMaterialPersisted(op, *restored, settings, materialTransport).error
            != ErrorCode::NoError);
        auto badSpec = spec;
        badSpec.insert("awg", QJsonObject {{"HeaderProtectionKey", "private"}});
        QVERIFY(!TwoHopEntryMaterialPlan::create(op, built.receipt, badSpec));
        auto exit = op;
        exit.step = TwoHopOperation::Step::PrepareExit;
        QVERIFY(!TwoHopEntryMaterialPlan::resume(exit, material->request()));
        auto nativeRuntime = runtime();
        nativeRuntime.insert("entryImage", built.receipt.value("imageId"));
        nativeRuntime.insert("gatewayImage", built.receipt.value("imageId"));
        const auto entry = TwoHopEntryPlan::create(op, gateway(), nativeRuntime);
        QVERIFY(entry);
        Transport entryTransport(*entry);
        const auto installed = TwoHopSshWorker::installEntryServicePersisted(op, *entry, settings, entryTransport);
        QCOMPARE(installed.error, ErrorCode::NoError);
        QVERIFY(!installed.complete);
        QVERIFY(entryTransport.commands.last().contains("/host_service.py"));
        QVERIFY(entryTransport.commands.last().contains("--entry"));
        QVERIFY(entryTransport.commands.last().contains("--install"));
        for (const auto &command : entryTransport.commands)
            QVERIFY(!command.contains("/host_job.py"));
        const auto recovered = TwoHopSshWorker::pendingEntry(entry->pairId(), settings);
        QVERIFY(recovered);
        Transport pollTransport(*recovered);
        QCOMPARE(TwoHopSshWorker::pollEntryService(*recovered, pollTransport).error, ErrorCode::NoError);
        QVERIFY(pollTransport.uploads.isEmpty());
        QVERIFY(!op.canIssueProfiles());
        auto activate = op;
        auto verify = op;
        verify.step = TwoHopOperation::Step::Verify;
        verify.revision = 4;
        Transport verificationTransport(*entry);
        const auto unready = TwoHopSshWorker::verifyEntryClosedPersisted(
            verify, *entry, settings, verificationTransport);
        QCOMPARE(unready.error, ErrorCode::NoError);
        QVERIFY(!unready.complete);
        verificationTransport.complete = true;
        QVERIFY(TwoHopSshWorker::verifyEntryClosedPersisted(
            verify, *entry, settings, verificationTransport).complete);
        verificationTransport.corrupt = "digest";
        QVERIFY(TwoHopSshWorker::verifyEntryClosedPersisted(
            verify, *entry, settings, verificationTransport).error != ErrorCode::NoError);
        activate.step = TwoHopOperation::Step::Activate;
        activate.revision = 5;
        const auto activation = TwoHopEntryActivationPlan::create(activate, *entry);
        QVERIFY(activation);
        Transport activationTransport(*activation);
        activationTransport.onCommand = [&] {
            const auto stored = QJsonDocument::fromJson(settings.value(
                "Conf/twoHopPendingEntryActivation/" + activation->pairId()).toByteArray()).object();
            QCOMPARE(stored.value("request").toObject(), activation->request());
        };
        const auto pendingActivation = TwoHopSshWorker::activateEntryPersisted(
            activate, *activation, settings, activationTransport);
        QCOMPARE(pendingActivation.error, ErrorCode::NoError);
        QVERIFY(!pendingActivation.complete);
        const auto recoveredActivation = TwoHopSshWorker::pendingEntryActivation(activation->pairId(), settings);
        QVERIFY(recoveredActivation);
        activationTransport.complete = true;
        const auto activated = TwoHopSshWorker::activateEntryPersisted(
            activate, *recoveredActivation, settings, activationTransport);
        QCOMPARE(activated.error, ErrorCode::NoError);
        QVERIFY(activated.complete);
        QVERIFY(!settings.backupAppConfig().contains("twoHopPendingEntryActivation"));
        const QJsonObject device {
            {"version", 1}, {"pairId", activation->pairId()}, {"requestDigest", activation->requestDigest()},
            {"planDigest", entry->requestDigest()}, {"materialDigest", initialized.receipt.value("materialDigest")},
            {"protocol", "amnezia-wireguard"}, {"nativeProfile", "SYNTHETIC-DEVICE-PRIVATE-KEY"}
        };
        activationTransport.privatePayload = QJsonDocument(device).toJson(QJsonDocument::Compact);
        QByteArray privateOutput("old-private-output");
        QCOMPARE(TwoHopSshWorker::fetchDeviceProfile(activate, *activation, activated.receipt,
            initialized.receipt, activationTransport, privateOutput), ErrorCode::NoError);
        QCOMPARE(privateOutput, activationTransport.privatePayload);
        activationTransport.corrupt = "export-busy";
        bool exportPending = false;
        QCOMPARE(TwoHopSshWorker::fetchDeviceProfile(activate, *activation, activated.receipt,
            initialized.receipt, activationTransport, privateOutput, &exportPending), ErrorCode::NoError);
        QVERIFY(exportPending);
        QVERIFY(privateOutput.isEmpty());
        activationTransport.corrupt = "export-busy-binding";
        QVERIFY(TwoHopSshWorker::fetchDeviceProfile(activate, *activation, activated.receipt,
            initialized.receipt, activationTransport, privateOutput, &exportPending) != ErrorCode::NoError);
        QVERIFY(!exportPending);
        activationTransport.corrupt.clear();
        privateOutput = activationTransport.privatePayload;
        QCOMPARE(TwoHopSshWorker::cleanDeviceProfile(activate, *activation, activated.receipt,
            initialized.receipt, privateOutput, activationTransport), ErrorCode::NoError);
        QVERIFY(!activationTransport.commands.join('\n').contains("SYNTHETIC-DEVICE-PRIVATE-KEY"));
        activationTransport.corrupt = "export-path";
        QVERIFY(TwoHopSshWorker::fetchDeviceProfile(activate, *activation, activated.receipt,
            initialized.receipt, activationTransport, privateOutput) != ErrorCode::NoError);
        QVERIFY(privateOutput.isEmpty());
        auto wrong = activated.receipt;
        wrong.insert("requestDigest", QString(64, '0'));
        const auto commandsBefore = activationTransport.commands.size();
        QVERIFY(TwoHopSshWorker::fetchDeviceProfile(activate, *activation, wrong,
            initialized.receipt, activationTransport, privateOutput) != ErrorCode::NoError);
        QCOMPARE(activationTransport.commands.size(), commandsBefore);
        QVERIFY(!activate.canIssueProfiles());
        const QJsonObject activationReview {
            {"hostName", "entry.test"}, {"userName", "root"}, {"port", 22}, {"address", "192.0.2.2"},
            {"fingerprint", "SHA256:" + QString::fromLatin1(
                QByteArray(32, 'a').toBase64(QByteArray::OmitTrailingEquals))}, {"algorithm", "ssh-ed25519"}
        };
        auto activationExitReview = activationReview;
        activationExitReview.insert("address", "192.0.2.100");
        QJsonArray activationHistory;
        int activationRevision = 0;
        for (const auto &step : {"preflight", "prepare-exit", "prepare-entry", "verify"})
            activationHistory.append(QJsonObject {{"step", step}, {"revision", QString::number(++activationRevision)},
                {"requestDigest", QString(64, 'a')}, {"receiptDigest", QString(64, 'b')}});
        const QJsonObject activationJournalRecord {
            {"version", 1}, {"operation", activate.toJson()}, {"entryReview", activationReview},
            {"exitReview", activationExitReview}, {"history", activationHistory}
        };
        auto activationJournal = TwoHopDeploymentJournal::fromJson(activationJournalRecord);
        QVERIFY(activationJournal);
        settings.setValue("Conf/twoHopDeployment/" + activate.topology.id,
            QJsonDocument(activationJournalRecord).toJson(QJsonDocument::Compact));
        settings.setValue("Conf/twoHopEntryPreparation/" + activate.topology.id,
            QJsonDocument(QJsonObject {{"operation", op.toJson()}, {"material", initialized.receipt},
                {"image", built.receipt}, {"service", installed.receipt}}).toJson(QJsonDocument::Compact));
        QVERIFY(settings.sync());
        activationTransport.corrupt.clear();
        const auto saveFailure = TwoHopDeploymentCoordinator::activateAndSaveDevice(
            *activationJournal, settings, activationTransport, [](const QByteArray &) { return ErrorCode::SshInternalError; });
        QVERIFY(saveFailure.error != ErrorCode::NoError);
        QCOMPARE(activationJournal->operation().step, TwoHopOperation::Step::Activate);
        QVERIFY(activationJournal->operation().pending);
        QByteArray savedPrivate;
        const auto savedDevice = TwoHopDeploymentCoordinator::activateAndSaveDevice(
            *activationJournal, settings, activationTransport, [&](const QByteArray &bytes) {
                savedPrivate = bytes;
                return ErrorCode::NoError;
            });
        QCOMPARE(savedDevice.error, ErrorCode::NoError);
        QVERIFY(savedDevice.complete);
        QCOMPARE(savedPrivate, activationTransport.privatePayload);
        QCOMPARE(activationJournal->operation().step, TwoHopOperation::Step::Complete);
        QVERIFY(!QJsonDocument(activationJournal->toJson()).toJson().contains("SYNTHETIC-DEVICE-PRIVATE-KEY"));
        auto removing = activate;
        removing.pending = false;
        removing.step = TwoHopOperation::Step::Complete;
        QVERIFY(removing.requestRemoval());
        QVERIFY(removing.begin());
        const auto removal = TwoHopServiceRemovalPlan::create(removing, *entry);
        QVERIFY(removal);
        Transport removalTransport(*removal);
        removalTransport.complete = true;
        removalTransport.onCommand = [&] {
            const auto stored = QJsonDocument::fromJson(settings.value(
                "Conf/twoHopPendingRemoval/" + removal->pairId() + "/entry").toByteArray()).object();
            QCOMPARE(stored.value("request").toObject(), removal->request());
        };
        const auto removed = TwoHopSshWorker::removeServicePersisted(removing, *removal, settings, removalTransport);
        QCOMPARE(removed.error, ErrorCode::NoError);
        QVERIFY(removed.complete);
        QCOMPARE(removing.step, TwoHopOperation::Step::RemoveEntry); // no implicit journal ack
        removalTransport.corrupt = "digest";
        QVERIFY(TwoHopSshWorker::removeServicePersisted(removing, *removal, settings,
            removalTransport).error != ErrorCode::NoError);
        auto wrongRemoval = removing;
        wrongRemoval.step = TwoHopOperation::Step::RemoveExit;
        QVERIFY(!TwoHopServiceRemovalPlan::create(wrongRemoval, *entry));
        const QJsonObject review {
            {"hostName", "entry.test"}, {"userName", "root"}, {"port", 22}, {"address", "192.0.2.2"},
            {"fingerprint", "SHA256:" + QString::fromLatin1(
                QByteArray(32, 'a').toBase64(QByteArray::OmitTrailingEquals))}, {"algorithm", "ssh-ed25519"}
        };
        auto exitReview = review;
        exitReview.insert("address", "192.0.2.100");
        QJsonArray history;
        int revision = 0;
        for (const auto &step : {"preflight", "prepare-exit", "prepare-entry", "verify", "activate"})
            history.append(QJsonObject {{"step", step}, {"revision", QString::number(++revision)},
                {"requestDigest", QString(64, 'a')}, {"receiptDigest", QString(64, 'b')}});
        const QJsonObject journalRecord {
            {"version", 1}, {"operation", removing.toJson()}, {"entryReview", review},
            {"exitReview", exitReview}, {"history", history}
        };
        auto removalJournal = TwoHopDeploymentJournal::fromJson(journalRecord);
        QVERIFY(removalJournal);
        settings.setValue("Conf/twoHopDeployment/" + removal->pairId(),
            QJsonDocument(journalRecord).toJson(QJsonDocument::Compact));
        QVERIFY(settings.sync());
        Transport unusedExit(*removal);
        const auto deniedRemoval = TwoHopDeploymentCoordinator::removeNext(
            *removalJournal, settings, removalTransport, unusedExit);
        QVERIFY(deniedRemoval.error != ErrorCode::NoError);
        QCOMPARE(removalJournal->operation().step, TwoHopOperation::Step::RemoveEntry);
        QVERIFY(removalJournal->operation().pending);
        QVERIFY(unusedExit.commands.isEmpty());
        removalTransport.corrupt.clear();
        const auto reconciled = TwoHopDeploymentCoordinator::removeNext(
            *removalJournal, settings, removalTransport, unusedExit);
        QCOMPARE(reconciled.error, ErrorCode::NoError);
        QVERIFY(reconciled.complete);
        QCOMPARE(removalJournal->operation().step, TwoHopOperation::Step::RemoveExit);
        QVERIFY(!removalJournal->operation().pending);
        QVERIFY(unusedExit.commands.isEmpty());
    }

    void validatesOpenVpnEntryMaterialPlans()
    {
        auto op = operation();
        op.topology.entryProtocol = DockerContainer::OpenVpn;
        const auto image = TwoHopImagePlan::create(op);
        QVERIFY(image);
        Transport transport(*image);
        transport.complete = true;
        const auto built = TwoHopSshWorker::pollImage(*image, transport);
        QCOMPARE(built.error, ErrorCode::NoError);
        for (const auto &protocolTransport : {QString("udp"), QString("tcp")}) {
            QJsonObject spec {{"protocol", "amnezia-openvpn"}, {"endpoint", "192.0.2.2"},
                {"port", 1194}, {"network", "10.201.0.0/24"}, {"mtu", 1280},
                {"transport", protocolTransport}};
            TwoHopDeploymentCoordinator::Inputs inputs;
            inputs.entryProtocolSpec = spec;
            inputs.exitProtocolSpec = spec;
            inputs.exitProtocolSpec.insert("endpoint", "192.0.2.100");
            inputs.exitProtocolSpec.insert("network", "10.200.0.0/24");
            inputs.exitProtocolSpec.insert("port", 1195);
            inputs.exitHealth = {{"address", "10.202.0.1"}, {"adminPort", 18080},
                {"clientPort", 18081}, {"resolvers", QJsonArray {"1.1.1.1"}}};
            inputs.entryNetwork = {{"wan", "eth0"}, {"bridgeAddress", "172.31.255.1/30"},
                {"healthAddress", "10.202.0.1"}, {"healthPort", 18080}};
            inputs.entryRuntime = {{"entryProtocol", "amnezia-openvpn"}, {"entryPort", 1194},
                {"entryTransport", protocolTransport}};
            QVERIFY(TwoHopDeploymentCoordinator::Inputs::fromJson(inputs.toJson(), op.topology));
            inputs.entryRuntime.insert("entryTransport", protocolTransport == "tcp" ? "udp" : "tcp");
            QVERIFY(!TwoHopDeploymentCoordinator::Inputs::fromJson(inputs.toJson(), op.topology));
            const auto plan = TwoHopEntryMaterialPlan::create(op, built.receipt, spec);
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
            QVERIFY(plan);
            QVERIFY(TwoHopEntryMaterialPlan::resume(op, plan->request()));
#else
            QVERIFY(!plan);
#endif
            spec.insert("caPrivateKey", "must-not-enter-public-plan");
            QVERIFY(!TwoHopEntryMaterialPlan::create(op, built.receipt, spec));
        }
    }

    void persistsExitMaterialBeforeEffectsAndRestoresBoundRequest()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        auto op = operation();
        op.step = TwoHopOperation::Step::PrepareExit;
        op.revision = 2;
        op.topology.exitProtocol = DockerContainer::WireGuard;
        const auto image = TwoHopImagePlan::create(op);
        QVERIFY(image);
        Transport imageTransport(*image);
        imageTransport.complete = true;
        const auto built = TwoHopSshWorker::pollImage(*image, imageTransport);
        const auto identity = TwoHopExitIdentityPlan::create(op, built.receipt);
        QVERIFY(identity);
        SecureQSettings settings("TwoHopWorkerTest", "material", nullptr, false);
        Transport identityTransport(*identity);
        const auto initialized = TwoHopSshWorker::initializeExitIdentityPersisted(op, *identity, settings, identityTransport);
        QCOMPARE(initialized.error, ErrorCode::NoError);
        QJsonObject spec {{"protocol", "amnezia-wireguard"}, {"endpoint", "192.0.2.100"},
                          {"port", 51820}, {"network", "10.200.0.0/24"}, {"mtu", 1420},
                          {"awg", QJsonObject {}}};
        const auto plan = TwoHopExitMaterialPlan::create(op, initialized.receipt, spec);
        QVERIFY(plan);
        Transport transport(*plan);
        transport.onCommand = [&] {
            const auto stored = QJsonDocument::fromJson(settings.value(
                "Conf/twoHopPendingExitMaterial/" + plan->pairId()).toByteArray()).object();
            QCOMPARE(stored.value("request").toObject(), plan->request());
        };
        const auto result = TwoHopSshWorker::initializeExitMaterialPersisted(op, *plan, settings, transport);
        QCOMPARE(result.error, ErrorCode::NoError);
        QVERIFY(result.complete);
        QVERIFY(transport.uploads.isEmpty());
        QVERIFY(op.pending);
        QVERIFY(!op.canIssueProfiles());
        QVERIFY(!settings.backupAppConfig().contains("twoHopPendingExitMaterial"));
        const QJsonObject health {{"address", "10.201.0.1"}, {"adminPort", 18080}, {"clientPort", 18081},
                                 {"resolvers", QJsonArray {"1.1.1.1"}}};
        const auto service = TwoHopExitServicePlan::create(op, *plan, result.receipt, initialized.receipt, health);
        QVERIFY(service);
        QCOMPARE(service->request().keys(), (QStringList {
            "imageId", "materialDigest", "materialRequestDigest", "operationId", "pairId",
            "revision", "runtime", "step", "topologyDigest", "version", "workerBundle"
        }));
        auto wrongStep = service->request();
        wrongStep.insert("step", "prepare-entry");
        QVERIFY(!TwoHopExitServicePlan::resume(op, wrongStep));
        auto unknownField = service->request();
        unknownField.insert("sourceDigest", QString(64, 'a'));
        QVERIFY(!TwoHopExitServicePlan::resume(op, unknownField));
        Transport serviceTransport(*service);
        serviceTransport.onCommand = [&] {
            const auto stored = QJsonDocument::fromJson(settings.value(
                "Conf/twoHopPendingExitService/" + service->pairId()).toByteArray()).object();
            QCOMPARE(stored.value("request").toObject(), service->request());
        };
        const auto pendingService = TwoHopSshWorker::prepareExitServicePersisted(op, *service, settings, serviceTransport);
        QCOMPARE(serviceTransport.commands.size(), 1);
        QVERIFY(TwoHopExitServicePlan::resume(op, service->request()));
        QCOMPARE(serviceTransport.lastReceipt.size(), 10);
        QCOMPARE(serviceTransport.lastReceipt.value("requestDigest").toString(), service->requestDigest());
        for (const auto &field : {"version", "pairId", "operationId", "revision", "step"})
            QCOMPARE(serviceTransport.lastReceipt.value(field), service->request().value(field));
        QCOMPARE(pendingService.error, ErrorCode::NoError);
        QVERIFY(!pendingService.complete);
        TwoHopOperation recoveredServiceOperation;
        const auto recoveredService = TwoHopSshWorker::pendingExitService(service->pairId(), settings, &recoveredServiceOperation);
        QVERIFY(recoveredService);
        QCOMPARE(recoveredService->request(), service->request());
        serviceTransport.complete = true;
        const auto observedService = TwoHopSshWorker::pollExitService(*recoveredService, serviceTransport);
        QCOMPARE(observedService.error, ErrorCode::NoError);
        QVERIFY(observedService.complete); // historical acknowledgement, even when processes are down
        QVERIFY(!observedService.receipt.value("processesRunning").toBool());
        QVERIFY(!op.canIssueProfiles());
        QVERIFY(!settings.backupAppConfig().contains("twoHopPendingExitService"));
        const QJsonObject reviewed {
            {"hostName", "entry.test"}, {"userName", "root"}, {"port", 22}, {"address", "192.0.2.2"},
            {"fingerprint", "SHA256:" + QString::fromLatin1(
                QByteArray(32, 'a').toBase64(QByteArray::OmitTrailingEquals))}, {"algorithm", "ssh-ed25519"}
        };
        auto reviewedExit = reviewed;
        reviewedExit.insert("address", "192.0.2.100");
        const QJsonObject journalRecord {
            {"version", 1}, {"operation", op.toJson()}, {"entryReview", reviewed}, {"exitReview", reviewedExit},
            {"history", QJsonArray {QJsonObject {{"step", "preflight"}, {"revision", "1"},
                {"requestDigest", QString(64, 'a')}, {"receiptDigest", QString(64, 'b')}}}}
        };
        auto journal = TwoHopDeploymentJournal::fromJson(journalRecord);
        QVERIFY(journal);
        settings.setValue("Conf/twoHopDeployment/" + op.topology.id,
            QJsonDocument(journalRecord).toJson(QJsonDocument::Compact));
        settings.setValue("Conf/twoHopPendingImage/" + op.topology.id + "/exit",
            QJsonDocument(QJsonObject {{"version", 1}, {"operation", op.toJson()}, {"request", image->request()}})
                .toJson(QJsonDocument::Compact));
        QVERIFY(settings.sync());
        struct RoutedTransport final : TwoHopSshTransport {
            std::function<ErrorCode(const QString &, QByteArray &)> command;
            std::function<ErrorCode(const QString &, const QByteArray &)> upload;
            ErrorCode runPublicCommand(const QString &value, QByteArray &output) override { return command(value, output); }
            ErrorCode uploadPrivate(const QString &path, const QByteArray &bytes) override
            { return upload ? upload(path, bytes) : ErrorCode::SshInternalError; }
        } routed;
        routed.command = [&](const QString &command, QByteArray &output) {
            if (command.contains("/image_job.py"))
                return imageTransport.runPublicCommand(command, output);
            if (command.contains("/exit_identity_job.py"))
                return identityTransport.runPublicCommand(command, output);
            if (command.contains("/exit_material_job.py"))
                return transport.runPublicCommand(command, output);
            return serviceTransport.runPublicCommand(command, output);
        };
        serviceTransport.complete = false;
        const auto preparing = TwoHopDeploymentCoordinator::prepareExit(*journal, spec, health, settings, routed);
        QCOMPARE(preparing.error, ErrorCode::NoError);
        QVERIFY(!preparing.complete);
        QCOMPARE(journal->operation().step, TwoHopOperation::Step::PrepareExit);
        serviceTransport.complete = true;
        const auto prepared = TwoHopDeploymentCoordinator::prepareExit(*journal, spec, health, settings, routed);
        QCOMPARE(prepared.error, ErrorCode::NoError);
        QVERIFY(prepared.complete);
        QCOMPARE(journal->operation().step, TwoHopOperation::Step::PrepareEntry);
        QVERIFY(!journal->operation().canIssueProfiles());
        QVERIFY(!settings.backupAppConfig().contains("twoHopExitPreparation"));
        const auto selectedHealth = TwoHopDeploymentCoordinator::preparedExitHealth(*journal, settings);
        QVERIFY(selectedHealth);
        QCOMPARE(selectedHealth->pairId, op.topology.id);
        QCOMPARE(selectedHealth->address, QString("10.201.0.1"));
        QCOMPARE(selectedHealth->port, 18081);
        QCOMPARE(selectedHealth->publicKey.toBase64(), initialized.receipt.value("publicKey").toString().toLatin1());
        const auto receiptKey = "Conf/twoHopExitPreparation/" + op.topology.id;
        TwoHopDeploymentCoordinator::Inputs inputs;
        inputs.exitProtocolSpec = spec;
        inputs.entryProtocolSpec = spec;
        inputs.entryProtocolSpec.insert("endpoint", "192.0.2.2");
        inputs.entryProtocolSpec.insert("network", "10.201.0.0/24");
        inputs.exitHealth = health;
        inputs.entryNetwork = {{"wan", "eth0"}, {"bridgeAddress", "172.31.255.1/30"},
                               {"healthAddress", health.value("address")}, {"healthPort", health.value("adminPort")}};
        inputs.entryRuntime = {{"entryProtocol", "amnezia-wireguard"}, {"entryPort", 51820}, {"entryTransport", "udp"}};
        auto overlappingHealth = inputs;
        overlappingHealth.exitHealth.insert("address", "10.200.0.1");
        QVERIFY(!TwoHopDeploymentCoordinator::Inputs::fromJson(overlappingHealth.toJson(), op.topology));
        auto conflictingPort = inputs;
        conflictingPort.exitHealth.insert("clientPort", inputs.exitProtocolSpec.value("port"));
        QVERIFY(!TwoHopDeploymentCoordinator::Inputs::fromJson(conflictingPort.toJson(), op.topology));
        auto wrongHealthTarget = inputs;
        wrongHealthTarget.entryNetwork.insert("healthPort", 62000);
        QVERIFY(!TwoHopDeploymentCoordinator::Inputs::fromJson(wrongHealthTarget.toJson(), op.topology));
        QVERIFY(TwoHopDeploymentCoordinator::saveInputs(*journal, inputs, settings));
        const auto recoveredInputs = TwoHopDeploymentCoordinator::loadInputs(*journal, settings);
        QVERIFY(recoveredInputs);
        QCOMPARE(recoveredInputs->toJson(), inputs.toJson());
        QVERIFY(TwoHopDeploymentCoordinator::saveInputs(*journal, inputs, settings));
        auto secretInputs = inputs;
        secretInputs.entryRuntime.insert("adminKey", "must-not-persist");
        QVERIFY(!TwoHopDeploymentCoordinator::saveInputs(*journal, secretInputs, settings));
        auto changedInputs = inputs;
        changedInputs.entryNetwork.insert("healthPort", 62001);
        QVERIFY(!TwoHopDeploymentCoordinator::saveInputs(*journal, changedInputs, settings));
        QVERIFY(!settings.backupAppConfig().contains("twoHopDeploymentInputs"));
        const auto originalReceipts = settings.value(receiptKey);
        auto tampered = QJsonDocument::fromJson(originalReceipts.toByteArray()).object();
        auto tamperedIdentity = tampered.value("identity").toObject();
        tamperedIdentity.insert("publicKey", QString::fromLatin1(QByteArray(32, 'z').toBase64()));
        tampered.insert("identity", tamperedIdentity);
        settings.setValue(receiptKey, QJsonDocument(tampered).toJson(QJsonDocument::Compact));
        QVERIFY(!TwoHopDeploymentCoordinator::preparedExitHealth(*journal, settings));
        settings.setValue(receiptKey, originalReceipts);
        serviceTransport.corrupt = "digest";
        QVERIFY(TwoHopSshWorker::pollExitService(*service, serviceTransport).error != ErrorCode::NoError);
        serviceTransport.corrupt = "readiness";
        QVERIFY(TwoHopSshWorker::pollExitService(*service, serviceTransport).error != ErrorCode::NoError);
        auto badHealth = health;
        badHealth.insert("address", "192.0.2.1");
        QVERIFY(!TwoHopExitServicePlan::create(op, *plan, result.receipt, initialized.receipt, badHealth));
        auto badIdentity = initialized.receipt;
        badIdentity.insert("publicKey", "bad-pin");
        QVERIFY(!TwoHopExitServicePlan::create(op, *plan, result.receipt, badIdentity, health));
        const QJsonObject snapshot {
            {"version", 1}, {"pairId", plan->pairId()}, {"requestDigest", plan->requestDigest()},
            {"materialDigest", result.receipt.value("materialDigest")}, {"protocol", "amnezia-wireguard"},
            {"nativeProfile", "SYNTHETIC-PRIVATE-SERVICE-CLIENT"},
            {"adminKey", QString::fromLatin1(QByteArray(32, 'a').toBase64())}
        };
        transport.privatePayload = QJsonDocument(snapshot).toJson(QJsonDocument::Compact);
        QByteArray privateOutput;
        QCOMPARE(TwoHopSshWorker::fetchExitServiceClient(op, *plan, result.receipt, transport, privateOutput),
                 ErrorCode::NoError);
        QCOMPARE(privateOutput, transport.privatePayload);
        QCOMPARE(transport.downloads.size(), 1);
        QVERIFY(!transport.commands.join('\n').contains("SYNTHETIC-PRIVATE-SERVICE-CLIENT"));
        auto entryOperation = op;
        QVERIFY(entryOperation.acknowledge(op.id, op.step, op.revision));
        QVERIFY(entryOperation.begin());
        const QJsonObject network {
            {"wan", "eth0"}, {"bridgeAddress", "172.31.255.1/30"},
            {"healthAddress", "172.30.255.1"}, {"healthPort", 62000}
        };
        const auto entry = TwoHopSshWorker::entryFromServiceClient(
            entryOperation, op, *plan, result.receipt, privateOutput, network, runtime());
        QVERIFY(entry);
        Transport entryTransport(*entry);
        const auto staged = TwoHopSshWorker::prepareEntryPersisted(entryOperation, *entry, settings, entryTransport);
        QCOMPARE(staged.error, ErrorCode::NoError);
        const auto imported = QJsonDocument::fromJson(entryTransport.uploads.value(
            entryTransport.directory() + "/gateway.pending")).object();
        QCOMPARE(imported.value("nativeProfile"), snapshot.value("nativeProfile"));
        QCOMPARE(imported.value("health").toObject().value("key"), snapshot.value("adminKey"));
        QVERIFY(!imported.contains("signingKey"));
        QVERIFY(!entryTransport.commands.join('\n').contains("SYNTHETIC-PRIVATE-SERVICE-CLIENT"));
        QVERIFY(entryOperation.pending);
        QVERIFY(!entryOperation.canIssueProfiles());
        QCOMPARE(TwoHopSshWorker::cleanExitServiceClient(op, *plan, result.receipt, privateOutput, transport),
                 ErrorCode::NoError);
        SecureQSettings coordinated("TwoHopWorkerTest", "entry-coordinator", nullptr, false);
        for (const auto &key : {
                 "Conf/twoHopDeployment/" + op.topology.id,
                 "Conf/twoHopExitPreparation/" + op.topology.id,
                 "Conf/twoHopPendingExitMaterial/" + op.topology.id})
            coordinated.setValue(key, settings.value(key));
        const auto entryImage = TwoHopImagePlan::create(entryOperation);
        QVERIFY(entryImage);
        Transport entryImageTransport(*entryImage);
        entryImageTransport.complete = true;
        const auto entryBuilt = TwoHopSshWorker::pollImage(*entryImage, entryImageTransport);
        auto entrySpec = spec;
        entrySpec.insert("endpoint", "192.0.2.2");
        entrySpec.insert("network", "10.201.0.0/24");
        const auto entryMaterial = TwoHopEntryMaterialPlan::create(entryOperation, entryBuilt.receipt, entrySpec);
        QVERIFY(entryMaterial);
        Transport entryMaterialTransport(*entryMaterial);
        auto boundRuntime = runtime();
        boundRuntime.insert("entryImage", entryBuilt.receipt.value("imageId"));
        boundRuntime.insert("gatewayImage", entryBuilt.receipt.value("imageId"));
        const auto coordinatedEntry = TwoHopSshWorker::entryFromServiceClient(
            entryOperation, op, *plan, result.receipt, privateOutput, network, boundRuntime);
        QVERIFY(coordinatedEntry);
        Transport coordinatedEntryTransport(*coordinatedEntry);
        RoutedTransport entryRoute;
        entryRoute.command = [&](const QString &command, QByteArray &output) {
            if (command.contains("/image_job.py"))
                return entryImageTransport.runPublicCommand(command, output);
            if (command.contains("/entry_material_job.py"))
                return entryMaterialTransport.runPublicCommand(command, output);
            return coordinatedEntryTransport.runPublicCommand(command, output);
        };
        entryRoute.upload = [&](const QString &path, const QByteArray &bytes) {
            return coordinatedEntryTransport.uploadPrivate(path, bytes);
        };
        coordinated.setValue("Conf/twoHopPendingImage/" + op.topology.id + "/entry",
            QJsonDocument(QJsonObject {{"version", 1}, {"operation", entryOperation.toJson()},
                {"request", entryImage->request()}}).toJson(QJsonDocument::Compact));
        QVERIFY(coordinated.sync());
        const auto entryPending = TwoHopDeploymentCoordinator::prepareEntry(
            *journal, entrySpec, network, runtime(), coordinated, entryRoute, transport);
        QCOMPARE(entryPending.error, ErrorCode::NoError);
        QVERIFY(!entryPending.complete);
        QCOMPARE(journal->operation().step, TwoHopOperation::Step::PrepareEntry);
        coordinatedEntryTransport.complete = true;
        const auto entryComplete = TwoHopDeploymentCoordinator::prepareEntry(
            *journal, entrySpec, network, runtime(), coordinated, entryRoute, transport);
        QCOMPARE(entryComplete.error, ErrorCode::NoError);
        QVERIFY(entryComplete.complete);
        QCOMPARE(journal->operation().step, TwoHopOperation::Step::Verify);
        QVERIFY(!journal->operation().canIssueProfiles());
        QVERIFY(!coordinated.backupAppConfig().contains("twoHopEntryPreparation"));
        coordinatedEntryTransport.complete = false;
        const auto unhealthy = TwoHopDeploymentCoordinator::verifyClosed(*journal, coordinated, entryRoute);
        QCOMPARE(unhealthy.error, ErrorCode::NoError);
        QVERIFY(!unhealthy.complete);
        QCOMPARE(journal->operation().step, TwoHopOperation::Step::Verify);
        coordinatedEntryTransport.complete = true;
        QVERIFY(TwoHopDeploymentCoordinator::verifyClosed(*journal, coordinated, entryRoute).complete);
        QCOMPARE(journal->operation().step, TwoHopOperation::Step::Activate);
        QVERIFY(!journal->operation().canIssueProfiles());
        auto wrongEntry = entryOperation;
        wrongEntry.revision++;
        QVERIFY(!TwoHopSshWorker::entryFromServiceClient(
            wrongEntry, op, *plan, result.receipt, privateOutput, network, runtime()));
        for (const auto &failure : {"download", "export-path"}) {
            transport.corrupt = failure;
            QVERIFY(TwoHopSshWorker::fetchExitServiceClient(op, *plan, result.receipt, transport, privateOutput)
                    != ErrorCode::NoError);
            QVERIFY(privateOutput.isEmpty());
        }
        transport.corrupt.clear();
        auto unsafeSnapshot = snapshot;
        unsafeSnapshot.insert("signingKey", "MUST-NOT-LEAVE-EXIT");
        transport.privatePayload = QJsonDocument(unsafeSnapshot).toJson(QJsonDocument::Compact);
        QVERIFY(TwoHopSshWorker::fetchExitServiceClient(op, *plan, result.receipt, transport, privateOutput)
                != ErrorCode::NoError);
        QVERIFY(privateOutput.isEmpty());
        TwoHopOperation recovered;
        const auto restored = TwoHopSshWorker::pendingExitMaterial(plan->pairId(), settings, &recovered);
        QVERIFY(restored);
        QCOMPARE(restored->request(), plan->request());
        QCOMPARE(recovered.toJson(), op.toJson());
        transport.corrupt = "material";
        QVERIFY(TwoHopSshWorker::initializeExitMaterialPersisted(op, *restored, settings, transport).error
                != ErrorCode::NoError);
        spec.insert("protocol", "amnezia-openvpn");
        QVERIFY(!TwoHopExitMaterialPlan::create(op, initialized.receipt, spec));
        spec.insert("protocol", "amnezia-wireguard");
        spec.insert("privateKey", "must-not-enter-public-argv");
        QVERIFY(!TwoHopExitMaterialPlan::create(op, initialized.receipt, spec));
        spec.remove("privateKey");
        spec.insert("awg", QJsonObject {{"HeaderProtectionKey", "must-not-enter-public-argv"}});
        QVERIFY(!TwoHopExitMaterialPlan::create(op, initialized.receipt, spec));
        auto changed = op;
        changed.topology.exitServerId = "other";
        QVERIFY(!TwoHopExitMaterialPlan::resume(changed, plan->request()));
    }

    void persistsExitIdentityRequestAndRecoversWithoutPrivateKeyTransfer()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        auto op = operation();
        op.step = TwoHopOperation::Step::PrepareExit;
        const auto image = TwoHopImagePlan::create(op);
        QVERIFY(image);
        Transport imageTransport(*image);
        imageTransport.complete = true;
        const auto built = TwoHopSshWorker::pollImage(*image, imageTransport);
        QCOMPARE(built.error, ErrorCode::NoError);
        const auto plan = TwoHopExitIdentityPlan::create(op, built.receipt);
        QVERIFY(plan);
        {
            SecureQSettings settings("TwoHopWorkerTest", "identity", nullptr, false);
            Transport transport(*plan);
            transport.onCommand = [&] {
                const auto stored = QJsonDocument::fromJson(settings.value(
                    "Conf/twoHopPendingExitIdentity/" + plan->pairId()).toByteArray()).object();
                QCOMPARE(stored.value("request").toObject(), plan->request());
            };
            const auto result = TwoHopSshWorker::initializeExitIdentityPersisted(op, *plan, settings, transport);
            QCOMPARE(result.error, ErrorCode::NoError);
            QVERIFY(result.complete);
            QCOMPARE(QByteArray::fromBase64(result.receipt.value("publicKey").toString().toLatin1()), QByteArray(32, 'p'));
            QCOMPARE(transport.commands.size(), 1);
            QVERIFY(transport.uploads.isEmpty());
            QVERIFY(!transport.commands.first().contains("signingKey"));
            QVERIFY(!settings.backupAppConfig().contains("twoHopPendingExitIdentity"));
            QVERIFY(op.pending);
            QVERIFY(!op.canIssueProfiles());
        }
        SecureQSettings settings("TwoHopWorkerTest", "identity", nullptr, false);
        TwoHopOperation recovered;
        const auto resumed = TwoHopSshWorker::pendingExitIdentity(plan->pairId(), settings, &recovered);
        QVERIFY(resumed);
        QCOMPARE(recovered.toJson(), op.toJson());
        Transport retry(*resumed);
        QCOMPARE(TwoHopSshWorker::initializeExitIdentityPersisted(recovered, *resumed, settings, retry).error,
                 ErrorCode::NoError);
        QVERIFY(retry.uploads.isEmpty());
        for (const auto &corruption : {"pin", "digest", "image"}) {
            retry.corrupt = corruption;
            QVERIFY(TwoHopSshWorker::initializeExitIdentityPersisted(recovered, *resumed, settings, retry).error
                    != ErrorCode::NoError);
        }
        auto changed = op;
        changed.topology.exitServerId = "other-exit";
        QVERIFY(!TwoHopExitIdentityPlan::resume(changed, plan->request()));
        changed = op;
        changed.revision++;
        auto nextRequest = plan->request();
        nextRequest.insert("revision", QString::number(changed.revision));
        const auto next = TwoHopExitIdentityPlan::resume(changed, nextRequest);
        QVERIFY(next);
        Transport denied(*next);
        QVERIFY(TwoHopSshWorker::initializeExitIdentityPersisted(changed, *next, settings, denied).error
                != ErrorCode::NoError);
        QVERIFY(denied.commands.isEmpty());
        op.step = TwoHopOperation::Step::PrepareEntry;
        QVERIFY(!TwoHopExitIdentityPlan::resume(op, plan->request()));
        auto notComplete = built.receipt;
        notComplete.insert("complete", false);
        QVERIFY(!TwoHopExitIdentityPlan::create(recovered, notComplete));
    }

    void imageRequestDigestMatchesPythonHostCanonicalization()
    {
        const auto plan = TwoHopImagePlan::create(operation());
        QVERIFY(plan);
        auto python = QStandardPaths::findExecutable("python3");
        if (python.isEmpty())
            python = QStandardPaths::findExecutable("python");
        QVERIFY(!python.isEmpty());
        QProcess process;
        process.start(python, {"-c",
            "import hashlib,json,sys; value=json.load(sys.stdin); "
            "print(hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest())"});
        QVERIFY(process.waitForStarted(3000));
        process.write(QJsonDocument(plan->request()).toJson(QJsonDocument::Compact));
        process.closeWriteChannel();
        QVERIFY(process.waitForFinished(3000));
        QCOMPARE(process.exitCode(), 0);
        QCOMPARE(QString::fromLatin1(process.readAllStandardOutput()).trimmed(), plan->requestDigest());
    }

    void persistsImageBeforeEffectsAndResumesOnlyBoundPolling()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        const auto op = operation();
        const auto plan = TwoHopImagePlan::create(op);
        QVERIFY(plan);
        QCOMPARE(plan->role(), QString("entry"));
        {
            SecureQSettings settings("TwoHopWorkerTest", "images", nullptr, false);
            Transport transport(*plan);
            transport.onCommand = [&] {
                const auto stored = QJsonDocument::fromJson(settings.value(
                    "Conf/twoHopPendingImage/" + plan->pairId() + "/entry").toByteArray()).object();
                QCOMPARE(stored.value("request").toObject(), plan->request());
            };
            const auto result = TwoHopSshWorker::prepareImagePersisted(op, *plan, settings, transport);
            QCOMPARE(result.error, ErrorCode::NoError);
            QVERIFY(!result.complete);
            QCOMPARE(transport.uploads.size(), 17);
            QVERIFY(transport.uploads.contains(transport.directory() + "/openvpn_material.py"));
            QVERIFY(transport.uploads.value(transport.directory() + "/runtime-context.pending")
                        .startsWith(QByteArray::fromHex("1f8b")));
            QVERIFY(!settings.backupAppConfig().contains("twoHopPendingImage"));
        }
        SecureQSettings settings("TwoHopWorkerTest", "images", nullptr, false);
        TwoHopOperation recovered;
        const auto resumed = TwoHopSshWorker::pendingImage(plan->pairId(), "entry", settings, &recovered);
        QVERIFY(resumed);
        QCOMPARE(recovered.toJson(), op.toJson());
        Transport polling(*resumed);
        polling.complete = true;
        const auto result = TwoHopSshWorker::pollImage(*resumed, polling);
        QCOMPARE(result.error, ErrorCode::NoError);
        QVERIFY(result.complete);
        QCOMPARE(result.receipt.value("imageId").toString(), "sha256:" + QString(64, 'd'));
        QCOMPARE(polling.commands.size(), 1);
        QVERIFY(polling.uploads.isEmpty());
        QVERIFY(TwoHopSshWorker::prepareImagePersisted(op, *resumed, settings, polling).error != ErrorCode::NoError);

        auto changed = op;
        changed.revision++;
        const auto next = TwoHopImagePlan::create(changed);
        QVERIFY(next);
        Transport denied(*next);
        QVERIFY(TwoHopSshWorker::prepareImagePersisted(changed, *next, settings, denied).error != ErrorCode::NoError);
        QVERIFY(denied.commands.isEmpty());
    }

    void imagePlanBindsRoleTopologyBundleAndFailedResults()
    {
        auto op = operation();
        const auto plan = TwoHopImagePlan::create(op);
        QVERIFY(plan);
        auto oldRequest = plan->request();
        oldRequest.insert("workerBundle", QString(64, 'c'));
        const auto old = TwoHopImagePlan::resume(op, oldRequest);
        QVERIFY(old);
        Transport polling(*old);
        polling.complete = true;
        QCOMPARE(TwoHopSshWorker::pollImage(*old, polling).error, ErrorCode::NoError);
        QVERIFY(polling.commands.first().contains(QString(64, 'c')));
        polling.corrupt = "image";
        QVERIFY(TwoHopSshWorker::pollImage(*old, polling).error != ErrorCode::NoError);
        polling.corrupt = "digest";
        QVERIFY(TwoHopSshWorker::pollImage(*old, polling).error != ErrorCode::NoError);
        polling.corrupt.clear();
        polling.complete = false;
        polling.buildFailed = true;
        const auto failed = TwoHopSshWorker::pollImage(*old, polling);
        QVERIFY(failed.error != ErrorCode::NoError);
        QVERIFY(!failed.complete);
        QVERIFY(failed.receipt.value("failed").toBool());
        op.topology.exitServerId = "another-exit";
        QVERIFY(!TwoHopImagePlan::resume(op, oldRequest));
        op = operation();
        oldRequest.insert("role", "exit");
        QVERIFY(!TwoHopImagePlan::resume(op, oldRequest));
        op.step = TwoHopOperation::Step::PrepareExit;
        const auto exit = TwoHopImagePlan::create(op);
        QVERIFY(exit);
        QCOMPARE(exit->role(), QString("exit"));
    }

    void persistsPublicPendingBeforeEffectsAndRecoversAfterRestart()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        const auto op = operation();
        const auto plan = TwoHopEntryPlan::create(op, gateway(), runtime());
        QVERIFY(plan);
        {
            SecureQSettings settings("TwoHopWorkerTest", "pending", nullptr, false);
            Transport transport(*plan);
            transport.uploadError = ErrorCode::SshInternalError;
            QVERIFY(TwoHopSshWorker::prepareEntryPersisted(op, *plan, settings, transport).error
                    != ErrorCode::NoError);
            QVERIFY(!transport.commands.isEmpty());
            const auto stored = settings.value("Conf/twoHopPendingEntry/" + plan->pairId()).toByteArray();
            QVERIFY(!stored.isEmpty());
            QVERIFY(!stored.contains("SYNTHETIC"));
            QVERIFY(!settings.backupAppConfig().contains("twoHopPendingEntry"));
        }
        SecureQSettings settings("TwoHopWorkerTest", "pending", nullptr, false);
        TwoHopOperation recovered;
        const auto resumed = TwoHopSshWorker::pendingEntry(plan->pairId(), settings, &recovered);
        QVERIFY(resumed);
        QCOMPARE(recovered.toJson(), op.toJson());
        QCOMPARE(resumed->requestDigest(), plan->requestDigest());
        Transport transport(*resumed);
        QCOMPARE(TwoHopSshWorker::pollEntry(*resumed, transport).error, ErrorCode::NoError);
        QVERIFY(transport.uploads.isEmpty());

        auto changedGateway = gateway();
        changedGateway.insert("nativeProfile", "DIFFERENT-PRIVATE-PAYLOAD");
        const auto conflict = TwoHopEntryPlan::create(op, changedGateway, runtime());
        QVERIFY(conflict);
        Transport denied(*conflict);
        QVERIFY(TwoHopSshWorker::prepareEntryPersisted(op, *conflict, settings, denied).error
                != ErrorCode::NoError);
        QVERIFY(denied.commands.isEmpty());
        QVERIFY(denied.uploads.isEmpty());

        settings.setValue("Conf/twoHopPendingEntry/" + plan->pairId(), QByteArray("corrupt"));
        QVERIFY(!TwoHopSshWorker::pendingEntry(plan->pairId(), settings));
        QVERIFY(TwoHopSshWorker::prepareEntryPersisted(op, *plan, settings, denied).error
                != ErrorCode::NoError);
        QVERIFY(denied.commands.isEmpty());
    }

    void buildsBoundPrivatePlan()
    {
        const auto plan = TwoHopEntryPlan::create(operation(), gateway(), runtime());
        QVERIFY(plan);
        QCOMPARE(plan->request().value("workerBundle").toString(), plan->bundleDigest());
        QVERIFY(!QJsonDocument(plan->request()).toJson().contains("SYNTHETIC"));
        QCOMPARE(plan->request().value("revision").toString(), QString("3"));
        QFile context(":/server_scripts/two_hop/runtime-context.tar.gz");
        QVERIFY(context.open(QIODevice::ReadOnly));
        const auto bytes = context.readAll();
        QVERIFY(bytes.size() > 1000 && bytes.size() <= 2 * 1024 * 1024);
        QVERIFY(bytes.startsWith(QByteArray::fromHex("1f8b")));
    }

    void resumesVerifiedModuleUploadsAndRejectsUnknownReceiptFiles()
    {
        const auto plan = TwoHopEntryPlan::create(operation(), gateway(), runtime());
        QVERIFY(plan);
        Transport previous(*plan);
        QCOMPARE(TwoHopSshWorker::prepareEntry(*plan, previous).error, ErrorCode::NoError);
        Transport retry(*plan);
        for (auto file = previous.uploads.cbegin(); file != previous.uploads.cend(); ++file) {
            if (file.key().endsWith(".py"))
                retry.existing.append(file.key().section('/', -1));
        }
        QCOMPARE(retry.existing.size(), 16);
        QVERIFY(retry.existing.contains("openvpn_material.py"));
        QCOMPARE(TwoHopSshWorker::prepareEntry(*plan, retry).error, ErrorCode::NoError);
        QCOMPARE(retry.uploads.size(), 2);
        QVERIFY(retry.commands.first().contains(plan->requestDigest()));
        Transport unsafe(*plan);
        unsafe.existing.append("foreign");
        QVERIFY(TwoHopSshWorker::prepareEntry(*plan, unsafe).error != ErrorCode::NoError);
        QVERIFY(unsafe.uploads.isEmpty());
    }

    void rejectsNonpendingWrongStepPairProtocolOrUnpinnedImage()
    {
        auto op = operation();
        op.pending = false;
        QVERIFY(!TwoHopEntryPlan::create(op, gateway(), runtime()));
        op = operation();
        op.step = TwoHopOperation::Step::Activate;
        QVERIFY(!TwoHopEntryPlan::create(op, gateway(), runtime()));
        auto config = gateway();
        config.insert("pairId", "other");
        QVERIFY(!TwoHopEntryPlan::create(operation(), config, runtime()));
        config = gateway();
        config.insert("signingKey", "must-remain-on-exit");
        QVERIFY(!TwoHopEntryPlan::create(operation(), config, runtime()));
        auto settings = runtime();
        settings.insert("gatewayImage", "gateway:latest");
        QVERIFY(!TwoHopEntryPlan::create(operation(), gateway(), settings));
        settings = runtime();
        settings.insert("entryTransport", "tcp");
        QVERIFY(!TwoHopEntryPlan::create(operation(), gateway(), settings));
    }

    void sendsSecretsOnlyAsPrivateFilesAndDoesNotAcknowledgeOperation()
    {
        const auto op = operation();
        const auto plan = TwoHopEntryPlan::create(op, gateway(), runtime());
        QVERIFY(plan);
        Transport transport(*plan);
        const auto result = TwoHopSshWorker::prepareEntry(*plan, transport);
        QCOMPARE(result.error, ErrorCode::NoError);
        QVERIFY(!result.complete);
        QCOMPARE(transport.uploads.size(), 18);
        QVERIFY(transport.uploads.contains(transport.directory() + "/openvpn_material.py"));
        QVERIFY(transport.uploads.value(transport.directory() + "/gateway.pending").contains("SYNTHETIC-ADMIN-KEY"));
        for (const auto &command : transport.commands) {
            QVERIFY(!command.contains("SYNTHETIC-PRIVATE-PAYLOAD"));
            QVERIFY(!command.contains("SYNTHETIC-ADMIN-KEY"));
        }
        QVERIFY(op.pending);
        QCOMPARE(op.step, TwoHopOperation::Step::PrepareEntry);
    }

    void validatesEveryRemoteReceiptAndStopsOnTransferFailure()
    {
        const auto plan = TwoHopEntryPlan::create(operation(), gateway(), runtime());
        QVERIFY(plan);
        for (const auto &corrupt : {"path", "bundle", "import", "operation", "revision", "digest"}) {
            Transport transport(*plan);
            transport.complete = true;
            transport.corrupt = corrupt;
            const auto result = TwoHopSshWorker::prepareEntry(*plan, transport);
            QVERIFY(result.error != ErrorCode::NoError);
            QVERIFY(!result.complete);
        }
        Transport transport(*plan);
        transport.uploadError = ErrorCode::PermissionsError;
        QCOMPARE(TwoHopSshWorker::prepareEntry(*plan, transport).error, ErrorCode::PermissionsError);
        QCOMPARE(transport.commands.size(), 1);
    }

    void pollsPersistedJobWithoutUploadingSecretsAgain()
    {
        const auto plan = TwoHopEntryPlan::create(operation(), gateway(), runtime());
        QVERIFY(plan);
        Transport transport(*plan);
        transport.complete = true;
        const auto result = TwoHopSshWorker::pollEntry(*plan, transport);
        QCOMPARE(result.error, ErrorCode::NoError);
        QVERIFY(result.complete);
        QVERIFY(transport.uploads.isEmpty());
        QCOMPARE(transport.commands.size(), 1);
    }

    void resumesOldBundleAndRejectsChangedTopologyOrRevision()
    {
        const auto op = operation();
        const auto fresh = TwoHopEntryPlan::create(op, gateway(), runtime());
        QVERIFY(fresh);
        auto persisted = fresh->request();
        persisted.insert("workerBundle", QString(64, 'c'));
        const auto resumed = TwoHopEntryPlan::resume(op, persisted);
        QVERIFY(resumed);
        Transport transport(*resumed);
        transport.complete = true;
        QCOMPARE(TwoHopSshWorker::pollEntry(*resumed, transport).error, ErrorCode::NoError);
        QVERIFY(transport.commands[0].contains(QString(64, 'c')));
        QVERIFY(transport.uploads.isEmpty());
        QVERIFY(TwoHopSshWorker::prepareEntry(*resumed, transport).error != ErrorCode::NoError);
        auto changed = op;
        changed.topology.exitServerId = "another-exit";
        QVERIFY(!TwoHopEntryPlan::resume(changed, persisted));
        changed = op;
        changed.revision++;
        QVERIFY(!TwoHopEntryPlan::resume(changed, persisted));
    }
};

QTEST_GUILESS_MAIN(TwoHopSshWorkerTest)
#include "testTwoHopSshWorker.moc"
