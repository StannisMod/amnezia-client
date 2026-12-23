#include <QtTest>
#include <QBuffer>
#include <QCryptographicHash>
#include <QJsonDocument>
#include <QJsonArray>
#include <QTemporaryDir>
#include <QFile>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QUuid>
#include <functional>
#include <libssh/libssh.h>
#include "secureQSettings.h"
#include "core/controllers/selfhosted/twoHopSshWorker.h"
#include "core/controllers/selfhosted/twoHopDeploymentJournal.h"
#include "core/controllers/selfhosted/twoHopDeploymentCoordinator.h"
#include "core/controllers/selfhosted/twoHopPrerequisites.h"
#include "core/controllers/selfhosted/twoHopSshPortMove.h"
#include <QElapsedTimer>
#include "core/controllers/selfhosted/importController.h"
#include "core/controllers/selfhosted/exportController.h"
#include "ui/controllers/selfhosted/twoHopInstallUiController.h"
#include "core/controllers/connectionController.h"
#ifdef AMNEZIA_PENDING_INSTALLED_UI
#include <QQmlApplicationEngine>
#include <QQmlComponent>
#include <QScopedPointer>
#include "amneziaApplication.h"
#include "utils/testCoreController.h"
#include "ui/utils/pageEnum.h"
#endif

using namespace amnezia;

namespace {
QString digest(const QByteArray &bytes)
{
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}

// Worker roster size, derived from the packaged manifest so adding a module
// updates the expectations instead of failing four hardcoded counts.
int bundleRosterSize()
{
    QFile manifest(QStringLiteral(":/server_scripts/two_hop/modules.json"));
    if (!manifest.open(QIODevice::ReadOnly))
        return -1;
    const auto roster = QJsonDocument::fromJson(manifest.readAll()).object()
                            .value(QStringLiteral("bundle")).toArray();
    return roster.size();
}

QString publicCommandSource(const QString &command)
{
    const auto start = command.indexOf("base64.b64decode(");
    if (start < 0) return command;
    const auto match = QRegularExpression("[A-Za-z0-9+/]{16,}={0,2}").match(command, start + 17);
    return match.hasMatch() ? QString::fromUtf8(QByteArray::fromBase64(match.captured().toLatin1())) : QString();
}

QString removedPairProof(const QString &pair)
{
    const QString code = "import os,pathlib,subprocess; p=pathlib.Path('/opt/amnezia/two-hop/" + pair
        + "/state'); leaves=['entry-material/material.json','exit-material/material.json',"
          "'exit-identity/identity.json','exit-identity/identity.pending','gateway.json','request.json']; "
          "assert not any(os.path.lexists(p/x) for x in leaves); "
          "units=pathlib.Path('/etc/systemd/system'); "
          "names=['amnezia-two-hop-" + pair + "-'+r+'.service' for r in ('entry','exit')]; "
          "assert not any(os.path.lexists(units/n) or os.path.lexists(units/'multi-user.target.wants'/n) for n in names); "
          "r=subprocess.run(['docker','container','ls','-aq','--filter',"
          "'label=org.amnezia.two-hop.pair=" + pair
        + "'],capture_output=True,check=True,timeout=5); assert not r.stdout.strip()";
    return "sudo -n python3 -I -c 'import base64;exec(base64.b64decode(\""
        + QString::fromLatin1(code.toUtf8().toBase64()) + "\"))'";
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
    // Failure injection for the bounded-stderr diagnostic channel.
    ErrorCode commandError = ErrorCode::NoError;
    QByteArray stderrTail;
    bool complete = false;
    bool buildFailed = false;
    // ssh_port_job behaviour: converged phases report complete with the
    // listener set implied by the request; toggling these off simulates a
    // phase that cannot converge (the worker then self-heals server-side).
    bool portDualConverges = true;
    bool portFinalizeConverges = true;
    std::function<void()> onCommand;
    std::function<void(const QString &)> onUpload;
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
        if (onUpload) onUpload(path);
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
        if (commandError != ErrorCode::NoError) {
            output.clear();
            return commandError;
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
            // Echo the digest the caller actually staged with: flows built
            // around this plan pass plan.requestDigest(), the port-move flow
            // passes its own phaseless operation digest.
            const QString passed = command.section("--request-digest ", 1).section(' ', 0, 0).trimmed();
            receipt = {{"version", 1},
                       {"directory", "/tmp/amnezia-two-hop-1000-" + passed}, {"uid", 1000}, {"complete", existing}};
            if (corrupt == "path")
                receipt.insert("directory", "/tmp/unsafe';echo injected");
        } else if (command.contains("ssh_port_job.py")) {
            const auto encoded = command.section("--request-base64 ", 1).trimmed();
            auto token = encoded;
            token.remove('\'');
            const auto raw = QByteArray::fromBase64(token.toLatin1());
            const auto request = QJsonDocument::fromJson(raw).object();
            for (const auto &field : {"version", "pairId", "operationId", "revision", "step", "phase"})
                receipt.insert(field, request.value(field));
            receipt.insert("requestDigest", corrupt == "port-digest" ? QString(64, '0') : digest(raw));
            const auto phase = request.value("phase").toString();
            const bool converged = phase == "dual" ? portDualConverges
                : phase == "finalize" ? portFinalizeConverges : true;
            QJsonArray ports;
            if (converged) {
                if (phase == "dual") {
                    ports.append(request.value("currentPort"));
                    ports.append(request.value("targetPort"));
                } else if (phase == "finalize") {
                    ports.append(request.value("targetPort"));
                } else {
                    ports.append(request.value("currentPort"));
                }
            } else {
                ports.append(request.value("currentPort"));
            }
            receipt.insert("complete", converged);
            receipt.insert("ports", ports);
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

    ErrorCode runPublicCommand(const QString &command, QByteArray &output, QByteArray &diagnostic) override
    {
        // Bounded-stderr diagnostic channel: the real transport surfaces the
        // fixed failure token from the job's stderr tail; the fake replays
        // the injected tail and otherwise behaves identically.
        diagnostic = stderrTail;
        return runPublicCommand(command, output);
    }
};
}

class TwoHopSshWorkerTest : public QObject
{
    Q_OBJECT
private slots:
    void pinnedSshAuthOutcomeSeparatesTransportFailureFromRefusal()
    {
        // libssh 0.11 ssh_auth_states_e: SUCCESS=0 DENIED=1 PARTIAL=2
        // INFO=3 AGAIN=4 ERROR=-1. A server-side refusal keeps the
        // authentication_failed token; a transport-level failure during the
        // auth exchange is not a credential rejection. Measured 2026-12-16:
        // the exit host stalled ~15s mid-auth during a deployment, the client
        // classified it as authentication_failed and the whole chain
        // dead-ended with a misleading "wrong login" error.
        QCOMPARE(pinnedSshAuthOutcomeCategory(SSH_AUTH_SUCCESS), QString());
        QCOMPARE(pinnedSshAuthOutcomeCategory(SSH_AUTH_DENIED), QStringLiteral("authentication_failed"));
        QCOMPARE(pinnedSshAuthOutcomeCategory(SSH_AUTH_PARTIAL), QStringLiteral("authentication_failed"));
        QCOMPARE(pinnedSshAuthOutcomeCategory(SSH_AUTH_INFO), QStringLiteral("authentication_failed"));
        QCOMPARE(pinnedSshAuthOutcomeCategory(SSH_AUTH_AGAIN), QStringLiteral("authentication_failed"));
        QCOMPARE(pinnedSshAuthOutcomeCategory(SSH_AUTH_ERROR), QStringLiteral("connection_failed"));
    }

    void reviewedSshRetryScheduleIsBoundedPerPhase()
    {
        // Connect-phase failures ride longer reachability waves than mid-auth
        // drops (measured 2026-12-16: exit-host SYN blackholes came in 30-90s
        // waves), but both phases share one budget: exactly two retries with
        // phase-specific backoff, never a third attempt, never a negative
        // attempt index.
        QCOMPARE(reviewedSshRetryDelayMs(true, 0), 5000);
        QCOMPARE(reviewedSshRetryDelayMs(true, 1), 15000);
        QCOMPARE(reviewedSshRetryDelayMs(false, 0), 2000);
        QCOMPARE(reviewedSshRetryDelayMs(false, 1), 6000);
        QCOMPARE(reviewedSshRetryDelayMs(true, 2), -1);
        QCOMPARE(reviewedSshRetryDelayMs(false, 2), -1);
        QCOMPARE(reviewedSshRetryDelayMs(true, -1), -1);
        QCOMPARE(reviewedSshRetryDelayMs(false, 99), -1);
    }

    void sshPortMovePlanIsStrictlyValidatedAndDurable()
    {
        // Measured 2026-12-16: scanner noise on port 22 correlated with
        // hour-long new-flow blackholes, so completed pairs move their SSH
        // listener to a high port. The plan record is the durable contract:
        // strict shapes in, strict shapes out - a hostile or damaged
        // settings blob must never load, and save() must never write a
        // record load() would reject.
        SecureQSettings settings("TwoHopWorkerTest", "ssh-port-plan", nullptr, false);
        const QString pair = operation().topology.id;
        QVERIFY(!TwoHopSshPortMove::create(pair, {}, 0, {}, 0)); // nothing to do
        QVERIFY(!TwoHopSshPortMove::create(pair, 22, 22, {}, 0)); // target == reviewed port
        QVERIFY(!TwoHopSshPortMove::create(pair, 22, 1023, {}, 0)); // privileged target
        QVERIFY(!TwoHopSshPortMove::create(pair, 22, 70000, {}, 0));
        QVERIFY(!TwoHopSshPortMove::create(pair, 0, 41963, {}, 0)); // bad reviewed port
        QVERIFY(!TwoHopSshPortMove::create("not-a-uuid", 22, 41963, {}, 0));
        const auto plan = TwoHopSshPortMove::create(pair, 22, 41963, 22, 51000);
        QVERIFY(plan);
        QVERIFY(plan->entry.enabled && plan->exit.enabled);
        QVERIFY(!plan->allFinalized());
        QCOMPARE(plan->entry.from, 22);
        QCOMPARE(plan->entry.to, 41963);
        QCOMPARE(plan->exit.to, 51000);
        QVERIFY(!plan->operationId.isEmpty());
        QVERIFY(TwoHopSshPortMove::save(*plan, settings));
        const auto loaded = TwoHopSshPortMove::load(pair, settings);
        QVERIFY(loaded);
        QCOMPARE(loaded->operationId, plan->operationId);
        QCOMPARE(loaded->entry.to, 41963);
        QVERIFY(!TwoHopSshPortMove::load("11223344-5566-7788-9900-aabbccddffff", settings));
        // An unknown failure token is refused on load and on save.
        {
            auto damaged = *plan;
            damaged.entry.state = QStringLiteral("failed");
            damaged.entry.failure = QStringLiteral("free-text-from-a-hostile-settings-blob");
            QVERIFY(!TwoHopSshPortMove::save(damaged, settings));
        }
        {
            auto finalized = *plan;
            finalized.entry.state = QStringLiteral("finalized");
            finalized.exit.state = QStringLiteral("finalized");
            QVERIFY(TwoHopSshPortMove::save(finalized, settings));
            const auto done = TwoHopSshPortMove::load(pair, settings);
            QVERIFY(done);
            QVERIFY(done->allFinalized());
        }
    }

    void sshPortMoveRunNodePersistsOnlyAfterVerifiedDual()
    {
        // The only safe order, measured on a live flapping host: dual-listen,
        // verify the target from the client, persist the new port while both
        // ports still answer, then drop the scanner-exposed port. A lost
        // reply or an interrupted run at any point must leave the stored
        // port pointing at a listening port.
        SecureQSettings settings("TwoHopWorkerTest", "ssh-port-run", nullptr, false);
        const auto plan = TwoHopEntryPlan::create(operation(), gateway(), runtime());
        QVERIFY(plan);
        const QString pair = plan->pairId();
        auto move = TwoHopSshPortMove::create(pair, 22, 41963, {}, 0);
        QVERIFY(move);
        QVERIFY(TwoHopSshPortMove::save(*move, settings));
        Transport<TwoHopEntryPlan> transport(*plan);
        QStringList persisted;
        int verifiedTarget = 0;
        const auto persist = [&](int port) {
            persisted.append(QString::number(port));
            return true;
        };
        const auto verify = [&](int port) {
            verifiedTarget = port;
            return QString();
        };
        QCOMPARE(TwoHopSshPortMove::runNode(*move, false, settings, transport, persist, verify), QString());
        // The staged bundle carries the worker, the listener moved in exactly
        // two worker phases, and the new port was persisted once - between
        // dual and finalize, never before the outside verification.
        bool workerUploaded = false;
        for (auto it = transport.uploads.cbegin(); it != transport.uploads.cend(); ++it)
            if (it.key().endsWith(QStringLiteral("/ssh_port_job.py")))
                workerUploaded = true;
        QVERIFY(workerUploaded);
        int jobInvocations = 0;
        for (const auto &command : transport.commands)
            if (command.contains("ssh_port_job.py"))
                ++jobInvocations;
        QCOMPARE(jobInvocations, 2);
        QCOMPARE(verifiedTarget, 41963);
        QVERIFY(persisted == QStringList {QStringLiteral("41963")});
        const auto stored = TwoHopSshPortMove::load(pair, settings);
        QVERIFY(stored);
        QCOMPARE(stored->entry.state, QStringLiteral("finalized"));
        QVERIFY(stored->entry.failure.isEmpty());
        // A finalized node is a no-op on retry: no worker runs again.
        const int commandsBefore = transport.commands.size();
        QCOMPARE(TwoHopSshPortMove::runNode(*stored, false, settings, transport, persist, verify), QString());
        QCOMPARE(transport.commands.size(), commandsBefore);
        QVERIFY(persisted == QStringList {QStringLiteral("41963")});
    }

    void sshPortMoveFailuresRevertPersistAndStayNonFatal()
    {
        // Every failure path must end with the stored port pointing at a
        // listening port and the node still recoverable: the worker
        // self-heals the listener, runNode reverts any persisted port, and
        // the chain itself never depended on the move.
        SecureQSettings settings("TwoHopWorkerTest", "ssh-port-failures", nullptr, false);
        const auto entry = TwoHopEntryPlan::create(operation(), gateway(), runtime());
        QVERIFY(entry);
        const QString pair = entry->pairId();
        QStringList persisted;
        const auto scenario = [&](bool finalizeConverges, const std::function<QString(int)> &verify,
            const std::function<bool(int)> &persist, const QString &expected,
            const QStringList &expectedPersisted, int expectedJobs) {
            auto move = TwoHopSshPortMove::create(pair, 22, 41963, {}, 0);
            QVERIFY(move);
            QVERIFY(TwoHopSshPortMove::save(*move, settings));
            Transport<TwoHopEntryPlan> transport(*entry);
            transport.portFinalizeConverges = finalizeConverges;
            persisted.clear();
            QCOMPARE(TwoHopSshPortMove::runNode(*move, false, settings, transport, persist, verify), expected);
            QCOMPARE(persisted, expectedPersisted);
            int jobInvocations = 0;
            for (const auto &command : transport.commands)
                if (command.contains("ssh_port_job.py"))
                    ++jobInvocations;
            QCOMPARE(jobInvocations, expectedJobs);
            const auto stored = TwoHopSshPortMove::load(pair, settings);
            QVERIFY(stored);
            QVERIFY(stored->entry.state != QStringLiteral("finalized"));
        };
        const auto recording = [&](int port) {
            persisted.append(QString::number(port));
            return true;
        };
        const auto refusing = [&](int) { return false; };
        const auto reachable = [](int) { return QString(); };

        // 1. The target port does not answer from the client: rollback, and
        // nothing was ever persisted.
        scenario(true, [](int) { return QStringLiteral("connection_failed"); }, recording,
            QStringLiteral("target-unreachable"), {}, 2);
        // Host-key mismatch on the new port is its own fixed token.
        scenario(true, [](int) { return QStringLiteral("host_key_changed"); }, recording,
            QStringLiteral("target-host-key-changed"), {}, 2);
        // 2. The finalize does not converge: the worker restored the old
        // port, so the persisted target is reverted to it.
        scenario(false, reachable, recording, QStringLiteral("worker"),
            QStringList {QStringLiteral("41963"), QStringLiteral("22")}, 3);
        // 3. The local persist refuses: rollback, nothing stuck.
        scenario(true, reachable, refusing, QStringLiteral("persist"), {}, 2);
        // 4. A corrupt worker receipt: fixed worker token, rollback attempted.
        {
            auto move = TwoHopSshPortMove::create(pair, 22, 41963, {}, 0);
            QVERIFY(move);
            QVERIFY(TwoHopSshPortMove::save(*move, settings));
            Transport<TwoHopEntryPlan> transport(*entry);
            transport.corrupt = QStringLiteral("port-digest");
            persisted.clear();
            QCOMPARE(TwoHopSshPortMove::runNode(*move, false, settings, transport, recording, reachable),
                QStringLiteral("worker"));
            QVERIFY(persisted.isEmpty());
            int jobInvocations = 0;
            for (const auto &command : transport.commands)
                if (command.contains("ssh_port_job.py"))
                    ++jobInvocations;
            QCOMPARE(jobInvocations, 2);
        }
    }

    void journalReviewedPortUpdateRoundTripsStrictly()
    {
        // The journal's reviewed endpoint is what every resume attempt and
        // refusal message compares against; the port move must update it
        // with the same compare-before-write discipline as every other
        // journal write, or the next resume would refuse the moved port as
        // an endpoint change.
        SecureQSettings settings("TwoHopWorkerTest", "journal-port", nullptr, false);
        const ServerCredentials entry {"entry.test", "root", "SYNTHETIC-ENTRY-SSH-SECRET", 22};
        const ServerCredentials exitNode {"exit.test", "root", "SYNTHETIC-EXIT-SSH-SECRET", 22};
        const SshIdentity entryPin {"192.0.2.2",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'a').toBase64(QByteArray::OmitTrailingEquals)),
            "ssh-ed25519", {}};
        const SshIdentity exitPin {"192.0.2.100",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'b').toBase64(QByteArray::OmitTrailingEquals)),
            "ssh-ed25519", {}};
        auto journal = TwoHopDeploymentJournal::create(operation().topology, entry, entryPin, exitNode, exitPin);
        QVERIFY(journal);
        QVERIFY(journal->persistInitial(settings));
        QVERIFY(!journal->updateReviewedPort(false, 0, settings));
        QVERIFY(!journal->updateReviewedPort(false, 70000, settings));
        QVERIFY(journal->updateReviewedPort(false, 41963, settings));
        auto reloaded = TwoHopDeploymentJournal::load(operation().topology.id, settings);
        QVERIFY(reloaded);
        QCOMPARE(reloaded->reviewedEndpoint(false).value("port").toInt(), 41963);
        QCOMPARE(reloaded->reviewedEndpoint(true).value("port").toInt(), 22);
        // Every other reviewed field is untouched.
        QCOMPARE(reloaded->reviewedEndpoint(false).value("hostName").toString(), QStringLiteral("entry.test"));
        QCOMPARE(reloaded->reviewedEndpoint(false).value("userName").toString(), QStringLiteral("root"));
        // Idempotent when the port already matches; a stale instance that
        // missed a concurrent write refuses instead of clobbering it.
        QVERIFY(journal->updateReviewedPort(false, 41963, settings));
        auto stale = TwoHopDeploymentJournal::load(operation().topology.id, settings);
        QVERIFY(stale);
        QVERIFY(reloaded->updateReviewedPort(true, 51000, settings));
        QVERIFY(!stale->updateReviewedPort(true, 60000, settings));
        const auto current = TwoHopDeploymentJournal::load(operation().topology.id, settings);
        QVERIFY(current);
        QCOMPARE(current->reviewedEndpoint(true).value("port").toInt(), 51000);
    }

    void sharedRotationBusyMembershipRemainsPendingWithoutExportAuthority()
    {
        ErrorCode error = ErrorCode::SshInternalError;
        QVERIFY(!TwoHopInstallUiController::sharedRotationMembershipReady(
            {ErrorCode::NoError, false, {}}, error));
        QCOMPARE(error, ErrorCode::NoError);
        QVERIFY(!TwoHopInstallUiController::sharedRotationMembershipReady(
            {ErrorCode::SshInternalError, false, {}}, error));
        QCOMPARE(error, ErrorCode::SshInternalError);
        QVERIFY(!TwoHopInstallUiController::sharedRotationMembershipReady(
            {ErrorCode::SshRequestDeniedError, true, {}}, error));
        QCOMPARE(error, ErrorCode::SshRequestDeniedError);
        QVERIFY(TwoHopInstallUiController::sharedRotationMembershipReady(
            {ErrorCode::NoError, true, {}}, error));
        QCOMPARE(error, ErrorCode::NoError);
    }
    void publicDiagnosticAcceptsOnlyFixedVocabulary()
    {
        using amnezia::twoHopPublicDiagnostic;
        // Whole-string anchors: the token must be the entire trimmed line.
        QCOMPARE(twoHopPublicDiagnostic("two_hop_host_job_failed"),
                 QStringLiteral("two_hop_host_job_failed"));
        QCOMPARE(twoHopPublicDiagnostic("two_hop_exit_runtime_failed:child_failed"),
                 QStringLiteral("two_hop_exit_runtime_failed:child_failed"));
        QCOMPARE(twoHopPublicDiagnostic("two_hop_entry_material_failed:image_source_changed"),
                 QStringLiteral("two_hop_entry_material_failed:image_source_changed"));
        // The one client-side emitter: an interrupted staged upload.
        QCOMPARE(twoHopPublicDiagnostic("two_hop_transfer_failed:staged_upload"),
                 QStringLiteral("two_hop_transfer_failed:staged_upload"));
        for (const auto &raw : {
                 QByteArray("prefix two_hop_host_job_failed"),                 // anchored start
                 QByteArray("two_hop_host_job_failed suffix"),                 // anchored end
                 QByteArray("two_hop_unknown_job_failed"),                     // not in vocabulary
                 QByteArray("two_hop_host_job_failed:UPPER"),                  // category charset
                 QByteArray("two_hop_host_job_failed:a-b"),                    // category charset
                 QByteArray("two_hop_host_job_failed:" + QString(65, 'a').toUtf8()), // category cap
                 QByteArray("xx two_hop_host_job_failed\nok two_hop_host_job_failed"), // per-line anchors
                 QByteArray("two_hop_host_job_failed\0hidden", 31),            // NUL is not trimmed
             }) {
            QVERIFY(twoHopPublicDiagnostic(raw).isEmpty());
        }
        // Multi-line stderr: the LAST valid token wins (job scripts emit the
        // fatal token last, after any earlier benign matches).
        QCOMPARE(twoHopPublicDiagnostic("two_hop_docker_command_failed\r\nnoise\n"
                                        "two_hop_systemd_command_failed:unit_missing\n"),
                 QStringLiteral("two_hop_systemd_command_failed:unit_missing"));
        QCOMPARE(twoHopPublicDiagnostic("noise\r\r\n\n  two_hop_worker_bootstrap_failed  \n"),
                 QStringLiteral("two_hop_worker_bootstrap_failed"));
        QVERIFY(twoHopPublicDiagnostic("").isEmpty());
        QVERIFY(twoHopPublicDiagnostic(QByteArray(1, '\0')).isEmpty());
        // Invalid UTF-8 never becomes a token.
        QVERIFY(twoHopPublicDiagnostic(QByteArray("two_hop_host_job_fail\xff" "d")).isEmpty());
    }

    void transportStderrTailSurfacesAsBoundedDiagnostic()
    {
        // The 3-argument transport override carries the job's stderr tail;
        // worker failures surface it only when it is a fixed token.
        const auto image = TwoHopImagePlan::create(operation());
        QVERIFY(image);
        Transport transport(*image);
        transport.commandError = ErrorCode::SshRequestDeniedError;
        transport.stderrTail = "Traceback (most recent call last)\n"
                               "two_hop_image_job_failed:source_missing\n";
        auto built = TwoHopSshWorker::pollImage(*image, transport);
        QCOMPARE(built.error, ErrorCode::SshRequestDeniedError);
        QCOMPARE(built.diagnostic, QStringLiteral("two_hop_image_job_failed:source_missing"));
        // A hostile or noisy tail never reaches the UI channel.
        transport.stderrTail = "curl: (6) Could not resolve host evil.example\nSECRET MATERIAL";
        built = TwoHopSshWorker::pollImage(*image, transport);
        QCOMPARE(built.error, ErrorCode::SshRequestDeniedError);
        QVERIFY(built.diagnostic.isEmpty());
    }

    void xrayRealityPublicSpecAndRuntimeAreExact()
    {
        QJsonObject spec {{"protocol", "amnezia-xray"}, {"endpoint", "192.0.2.2"},
            {"network", "10.201.0.0/24"}, {"port", 443}, {"mtu", 1280}, {"transport", "tcp"},
            {"serverName", "www.googletagmanager.com"}, {"realityTarget", "www.googletagmanager.com"}};
        QVERIFY(TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-xray"));
        for (const auto &name : {"https://example.com", "*.example.com", "127.0.0.1", "UPPER.example", "example.com:443"}) {
            auto changed = spec;
            changed.insert("realityTarget", name);
            QVERIFY(!TwoHopSshWorker::validPublicProtocolSpec(changed, "amnezia-xray"));
        }
        spec.insert("privateKey", "not-public");
        QVERIFY(!TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-xray"));
        auto op = operation();
        op.topology.entryProtocol = DockerContainer::Xray;
        auto config = gateway();
        config.insert("entryProtocol", "amnezia-xray");
        auto owner = runtime();
        owner.insert("entryProtocol", "amnezia-xray");
        owner.insert("entryTransport", "tcp");
        QVERIFY(TwoHopEntryPlan::create(op, config, owner));
        for (const auto &transport : {"udp", "tcp+udp"}) {
            owner.insert("entryTransport", transport);
            QVERIFY(!TwoHopEntryPlan::create(op, config, owner));
        }
    }

    void xrayPrivateDeviceCompositionRejectsSocketAndListenerOverrides()
    {
        SecureQSettings settings("TwoHopWorkerTest", "xray-device-compose", nullptr, false);
        SecureServersRepository servers(&settings);
        SecureAppSettingsRepository app(&settings);
        ImportController importer(&servers, &app);
        auto topology = operation().topology;
        topology.entryProtocol = DockerContainer::Xray;
        TwoHopHealthEndpoint health {topology.id, "10.202.0.1", 18081, QByteArray(32, 'k')};
        const QJsonObject user {{"id", "a1223344-5566-4788-9900-aabbccddeeff"},
            {"encryption", "none"}, {"flow", "xtls-rprx-vision"}};
        const QJsonObject server {{"address", "192.0.2.2"}, {"port", 443}, {"users", QJsonArray{user}}};
        const QJsonObject reality {{"serverName", "www.googletagmanager.com"}, {"fingerprint", "chrome"},
            {"publicKey", QString::fromLatin1(QByteArray(32, 'k').toBase64(
                QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals))}, {"shortId", "0123456789abcdef"}};
        QJsonObject stream {{"network", "tcp"}, {"security", "reality"}, {"realitySettings", reality}};
        QJsonObject outbound {{"protocol", "vless"}, {"settings", QJsonObject{{"vnext", QJsonArray{server}}}},
            {"streamSettings", stream}};
        const QJsonObject native {{"outbounds", QJsonArray{outbound}}};
        const auto compose = [&](const QJsonObject &profile) {
            const QJsonObject snapshot {{"version", 1}, {"pairId", topology.id}, {"protocol", "amnezia-xray"},
                {"materialDigest", QString(64, 'a')}, {"planDigest", QString(64, 'b')},
                {"requestDigest", QString(64, 'c')},
                {"nativeProfile", QString::fromUtf8(QJsonDocument(profile).toJson())}};
            return importer.composeTwoHopDevice(QJsonDocument(snapshot).toJson(), topology, health);
        };
        const auto config = compose(native);
        QVERIFY(!config.isEmpty());
        QCOMPARE(config.value("defaultContainer").toString(), QString("amnezia-xray"));
        for (const auto &field : {"routing", "inbounds", "dns"}) {
            auto changed = native;
            changed.insert(field, QJsonObject{});
            QVERIFY(compose(changed).isEmpty());
        }
        stream.insert("sockopt", QJsonObject{{"mark", 123}});
        outbound.insert("streamSettings", stream);
        QVERIFY(compose(QJsonObject{{"outbounds", QJsonArray{outbound}}}).isEmpty());
        QCOMPARE(servers.serversCount(), 0);
    }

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
        ExportController exporter(&servers, &app);
        const auto shared = exporter.generateIssuedTwoHopConfig(config);
        QCOMPARE(shared.errorCode, ErrorCode::NoError);
        QVERIFY(shared.config.startsWith("vpn://"));
        const auto decoded = QJsonDocument::fromJson(qUncompress(QByteArray::fromBase64(
            shared.config.mid(6).toLatin1(), QByteArray::Base64UrlEncoding))).object();
        QCOMPARE(decoded, config);
        QVERIFY(!shared.qrCodes.isEmpty());
        auto unpinned = config;
        auto unpinnedContainers = unpinned.value("containers").toArray();
        auto unpinnedContainer = unpinnedContainers.first().toObject();
        unpinnedContainer.remove("twoHopHealth");
        unpinnedContainers.replace(0, unpinnedContainer);
        unpinned.insert("containers", unpinnedContainers);
        QVERIFY(exporter.generateIssuedTwoHopConfig(unpinned).errorCode != ErrorCode::NoError);
        for (const auto &field : {"routing", "inbounds", "dns"}) {
            auto changed = native;
            changed.insert(field, QJsonObject {});
            QVERIFY(compose(changed).isEmpty());
        }
        outbound.insert("streamSettings", QJsonObject {{"sockopt", QJsonObject {{"mark", 123}}}});
        QVERIFY(compose(QJsonObject {{"outbounds", QJsonArray {outbound}}}).isEmpty());
        QCOMPARE(servers.serversCount(), 0);
    }

    void privateTransferIntentPrecedesUploadAndSurvivesInterruptedImport()
    {
        SecureQSettings settings("TwoHopWorkerTest", "private-transfer-intent", nullptr, false);
        settings.clearSettings();
        const auto op = operation();
        const auto plan = TwoHopEntryPlan::create(op, gateway(), runtime());
        QVERIFY(plan);
        Transport<TwoHopEntryPlan> transport(*plan);
        const auto key = "Conf/twoHopStagedTransfers/" + plan->pairId() + "/entry";
        bool durableBeforePrivateUpload = false;
        transport.onUpload = [&](const QString &path) {
            if (!path.endsWith("/gateway.pending")) return;
            const auto records = QJsonDocument::fromJson(settings.value(key).toByteArray()).object();
            const auto record = records.value(plan->requestDigest()).toObject();
            durableBeforePrivateUpload = record.value("uid").toString() == "1000"
                && record.value("manifest").toObject().contains("gateway.pending") && settings.sync();
            transport.uploadError = ErrorCode::SshInternalError;
        };
        const auto result = TwoHopSshWorker::prepareEntryPersisted(op, *plan, settings, transport);
        QVERIFY(result.error != ErrorCode::NoError);
        QVERIFY(durableBeforePrivateUpload);
        QVERIFY(!settings.backupAppConfig().contains("twoHopStagedTransfers"));
        const auto bundle = TwoHopWorkerBundle::packaged();
        QVERIFY(bundle);
        const auto before = transport.commands.size();
        QCOMPARE(bundle->cleanRoleTransfers(plan->pairId(), "exit", settings, transport), ErrorCode::NoError);
        QCOMPARE(transport.commands.size(), before);
        QCOMPARE(bundle->cleanRoleTransfers(plan->pairId(), "entry", settings, transport), ErrorCode::NoError);
        QVERIFY(transport.commands.last().contains("--clean-transfer"));
        QVERIFY(QJsonDocument::fromJson(settings.value(key).toByteArray()).object().isEmpty());
        settings.setValue(key, QByteArray("corrupt receipt"));
        const auto after = transport.commands.size();
        QVERIFY(bundle->cleanRoleTransfers(plan->pairId(), "entry", settings, transport) != ErrorCode::NoError);
        QCOMPARE(transport.commands.size(), after);
        // An upgrade may add public modules after this transfer was journaled.
        // Retirement must use the old bound manifest, not require new modules.
        settings.remove(key);
        const auto oldRequest = plan->requestDigest();
        QJsonObject oldManifest;
        for (const auto &module : {"gateway_runtime.py", "host_runtime.py", "host_job.py", "import_staged.py"})
            oldManifest.insert(module, QString(64, 'e'));
        oldManifest.insert("gateway.pending", QString(64, 'f'));
        oldManifest.insert("request.pending", QString(64, 'a'));
        settings.setValue(key, QJsonDocument(QJsonObject {{oldRequest,
            QJsonObject {{"uid", "1000"}, {"manifest", oldManifest}}}}).toJson());
        QVERIFY(settings.sync());
        QCOMPARE(bundle->cleanRoleTransfers(plan->pairId(), "entry", settings, transport), ErrorCode::NoError);
        QVERIFY(QJsonDocument::fromJson(settings.value(key).toByteArray()).object().isEmpty());
        // Cancellation can bootstrap public workers before a role has any
        // private/runtime payload. Retained staging must also clean on replay.
        oldManifest.remove("gateway.pending");
        oldManifest.remove("request.pending");
        const auto savePublic = [&] {
            settings.setValue(key, QJsonDocument(QJsonObject {{oldRequest,
                QJsonObject {{"uid", "1000"}, {"manifest", oldManifest}}}}).toJson());
            return settings.sync();
        };
        QVERIFY(savePublic());
        QCOMPARE(bundle->cleanRoleTransfers(plan->pairId(), "entry", settings, transport), ErrorCode::NoError);
        QVERIFY(QJsonDocument::fromJson(settings.value(key).toByteArray()).object().isEmpty());
        oldManifest.insert("foreign.pending", QString(64, 'e'));
        QVERIFY(savePublic());
        const auto commandsBeforeForeign = transport.commands.size();
        QVERIFY(bundle->cleanRoleTransfers(plan->pairId(), "entry", settings, transport) != ErrorCode::NoError);
        QCOMPARE(transport.commands.size(), commandsBeforeForeign);
        settings.clearSettings();
    }

    void sharedCredentialReplacementIsDurablePinnedAndCompareBeforeWrite()
    {
        SecureQSettings settings("TwoHopWorkerTest", "shared-device-replace", nullptr, false);
        settings.clearSettings();
        SecureServersRepository servers(&settings);
        SecureAppSettingsRepository app(&settings);
        ImportController importer(&servers, &app);
        auto topology = operation().topology;
        topology.entryProtocol = DockerContainer::SSXray;
        TwoHopHealthEndpoint health {topology.id, "10.202.0.1", 18081, QByteArray(32, 'k')};
        const auto snapshot = [&](char value, int port = 443) {
            const QJsonObject server {{"address", "192.0.2.2"}, {"port", port}, {"method", "aes-256-gcm"},
                {"password", QString::fromLatin1(QByteArray(32, value).toBase64())}};
            const QJsonObject outbound {{"protocol", "shadowsocks"},
                {"settings", QJsonObject {{"servers", QJsonArray {server}}}}};
            const QJsonObject native {{"outbounds", QJsonArray {outbound}}};
            return QJsonDocument(QJsonObject {{"version", 1}, {"pairId", topology.id}, {"protocol", "amnezia-ssxray"},
                {"materialDigest", QString(64, 'a')}, {"planDigest", QString(64, 'b')},
                {"requestDigest", QString(64, 'c')},
                {"nativeProfile", QString::fromUtf8(QJsonDocument(native).toJson())}}).toJson();
        };
        QCOMPARE(importer.saveTwoHopDevice(snapshot('s'), topology, health), ErrorCode::NoError);
        const auto original = importer.twoHopDeviceSnapshot(topology.id);
        QVERIFY(!original.isEmpty());
        QCOMPARE(importer.replaceTwoHopSharedDevice(snapshot('t'), topology, health, original), ErrorCode::NoError);
        const auto updated = importer.twoHopDeviceSnapshot(topology.id);
        QVERIFY(updated != original);
        QCOMPARE(updated.value("description"), original.value("description"));
        SecureServersRepository reopened(&settings);
        QCOMPARE(*reopened.serverJsonById(topology.id), updated);
        QCOMPARE(importer.replaceTwoHopSharedDevice(snapshot('t'), topology, health, original), ErrorCode::NoError);
        QVERIFY(importer.replaceTwoHopSharedDevice(snapshot('u', 8443), topology, health, updated) != ErrorCode::NoError);
        QVERIFY(importer.replaceTwoHopSharedDevice(snapshot('u'), topology, health, original) != ErrorCode::NoError);
        auto wrongHealth = health;
        wrongHealth.publicKey = QByteArray(32, 'x');
        QVERIFY(importer.replaceTwoHopSharedDevice(snapshot('u'), topology, wrongHealth, updated) != ErrorCode::NoError);
        QCOMPARE(importer.twoHopDeviceSnapshot(topology.id), updated);
        QVERIFY(!ImportController::canRebaseTwoHopLocalSettings(updated, updated));
        auto edited = updated;
        edited.insert(configKey::description, "Edited local name");
        edited.insert(configKey::dns1, "9.9.9.9");
        QVERIFY(ImportController::canRebaseTwoHopLocalSettings(updated, edited));
        for (const auto &key : {"hostName", "defaultContainer", "containers"}) {
            auto foreign = edited;
            foreign.insert(key, "changed identity");
            QVERIFY(!ImportController::canRebaseTwoHopLocalSettings(updated, foreign));
        }
        QVERIFY(!ImportController::canRebaseTwoHopLocalSettings({}, edited));
        servers.editServer(topology.id, edited, serverConfigUtils::Native);
        QVERIFY(importer.replaceTwoHopSharedDevice(snapshot('u'), topology, health, updated) != ErrorCode::NoError);
        QCOMPARE(importer.twoHopDeviceSnapshot(topology.id), edited);
        QCOMPARE(importer.replaceTwoHopSharedDevice(snapshot('u'), topology, health, edited), ErrorCode::NoError);
        const auto rebased = importer.twoHopDeviceSnapshot(topology.id);
        QCOMPARE(rebased.value(configKey::description), edited.value(configKey::description));
        QCOMPARE(rebased.value(configKey::dns1), edited.value(configKey::dns1));
        settings.clearSettings();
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

    void diagnosticRepliesAreBoundedBoundAndExpire()
    {
        const auto plan = TwoHopEntryPlan::create(operation(), gateway(), runtime());
        QVERIFY(plan);
        class DiagnosticTransport : public TwoHopSshTransport {
        public:
            QJsonObject base, changes;
            int delay = 0;
            ErrorCode uploadPrivate(const QString &, const QByteArray &) override { return ErrorCode::SshInternalError; }
            ErrorCode runPublicCommand(const QString &command, QByteArray &output) override {
                const auto nonce = QRegularExpression("--diagnostic-nonce '([0-9a-f]{32})'").match(command).captured(1);
                if (nonce.isEmpty()) return ErrorCode::SshInternalError;
                auto reply = base;
                reply.insert("nonce", nonce);
                for (auto it = changes.begin(); it != changes.end(); ++it) reply.insert(it.key(), it.value());
                if (delay) QTest::qWait(delay);
                output = QJsonDocument(reply).toJson(QJsonDocument::Compact);
                return ErrorCode::NoError;
            }
        } transport;
        transport.base = {{"version", 1}, {"pairId", plan->pairId()}, {"planDigest", plan->requestDigest()},
            {"instanceId", "b1223344-5566-4788-9900-aabbccddeeff"}, {"code", "exit-readiness-failed"}};
        auto result = TwoHopSshWorker::diagnoseEntry(*plan, transport);
        QCOMPARE(result.error, ErrorCode::NoError);
        QCOMPARE(result.receipt, QJsonObject({{"code", "exit-readiness-failed"}}));
        for (const auto &changes : {QJsonObject {{"pairId", "foreign"}}, QJsonObject {{"nonce", "replay"}},
             QJsonObject {{"instanceId", "invalid"}}, QJsonObject {{"planDigest", QString(64, 'f')}},
             QJsonObject {{"code", "SECRET"}}, QJsonObject {{"privateKey", "SECRET"}}}) {
            transport.changes = changes;
            result = TwoHopSshWorker::diagnoseEntry(*plan, transport);
            QVERIFY(result.error != ErrorCode::NoError);
            QVERIFY(result.receipt.isEmpty());
        }
        transport.changes = {};
        SecureQSettings settings("TwoHopWorkerTest", "diagnostic-age", nullptr, false);
        SecureServersRepository servers(&settings);
        SecureAppSettingsRepository app(&settings);
        ImportController importer(&servers, &app);
        TwoHopInstallUiController wizard(&settings, &importer);
        wizard.m_pairId = plan->pairId();
        wizard.m_diagnosticPair = wizard.m_pairId;
        wizard.m_diagnostic = "ready";
        wizard.m_diagnosticAge.start();
        QCOMPARE(wizard.diagnostic(), QStringLiteral("ready"));
        transport.delay = 5050;
        result = TwoHopSshWorker::diagnoseEntry(*plan, transport);
        QCOMPARE(result.receipt.value("code").toString(), QStringLiteral("stale"));
        // The reply-channel freshness bound (5 s) is the worker's
        // anti-replay guarantee. The controller property deliberately keeps
        // the observation current for a minute instead: the management page
        // no longer loops refreshes, and a 5 s window made the label flip to
        // "stale" immediately after every observation (measured twitching).
        QCOMPARE(wizard.diagnostic(), QStringLiteral("ready"));
        wizard.expireDiagnostic();
        QCOMPARE(wizard.diagnostic(), QStringLiteral("ready"));
        wizard.m_pairId = "different-pair";
        QCOMPARE(wizard.diagnostic(), QStringLiteral("unknown"));
        settings.clearSettings();
    }

    void userActionsAreDurableBeforeSshAndPrivateDuringTransfer()
    {
        const auto plan = TwoHopEntryPlan::create(operation(), gateway(), runtime());
        QVERIFY(plan);
        SecureQSettings settings("TwoHopWorkerTest", "user-actions-private", nullptr, false);
        settings.clearSettings();
        const QJsonObject action {{"version", 1}, {"pairId", plan->pairId()},
            {"planDigest", plan->requestDigest()}, {"operationId", "b1223344-5566-4788-9900-aabbccddeeff"},
            {"userId", "c1223344-5566-4788-9900-aabbccddeeff"}, {"action", "issue"},
            {"expectedRevision", "0"}, {"name", QString::fromUtf8("Закрытая метка пользователя")}};
        const auto bytes = QJsonDocument(action).toJson(QJsonDocument::Compact);
        const auto key = "Conf/twoHopUserActions/" + plan->pairId() + "/"
            + action.value("operationId").toString();
        class UserTransport : public TwoHopSshTransport {
        public:
            SecureQSettings *settings;
            QString key;
            QJsonObject action;
            QByteArray payload;
            QStringList commands;
            bool durable = true, applied = false, corrupt = false;
            int uploads = 0;
            ErrorCode uploadPrivate(const QString &, const QByteArray &value) override
            {
                const auto transfers = QJsonDocument::fromJson(settings->value(
                    "Conf/twoHopStagedUserActions/" + action.value("pairId").toString()).toByteArray()).object();
                durable &= transfers.contains(digest(value) + "-1000") && settings->sync();
                payload = value;
                ++uploads;
                return ErrorCode::NoError;
            }
            ErrorCode runPublicCommand(const QString &command, QByteArray &output) override
            {
                if (command.contains('\n') || command.contains('\r')) return ErrorCode::SshInternalError;
                commands.append(command);
                durable &= settings->value(key + "/request").toByteArray()
                    == QJsonDocument(action).toJson(QJsonDocument::Compact);
                if (command == "id -u") output = "1000\n";
                else if (command.contains("--manage-user")) {
                    const QJsonObject committed {{"version", 1}, {"baseDigest", QString(64, 'a')},
                        {"requestDigest", QString(64, 'b')}, {"revision", "1"},
                        {"operationId", action.value("operationId")}, {"userId", action.value("userId")},
                        {"action", "issue"}};
                    output = QJsonDocument(QJsonObject {{"version", 1}, {"pairId", action.value("pairId")},
                        {"planDigest", action.value("planDigest")}, {"committed", true}, {"applied", applied},
                        {"currentRevision", "1"}, {"receipt", committed},
                        {"actionDigest", corrupt ? QString(64, '0') : digest(payload)}}).toJson();
                } else if (publicCommandSource(command).contains("p.unlink();d.rmdir()")) {
                    output = "cleaned\n";
                    payload.clear();
                } else output = payload.isEmpty() ? "empty\n" : "present\n";
                return ErrorCode::NoError;
            }
        } transport;
        transport.settings = &settings;
        transport.key = key;
        transport.action = action;
        auto result = TwoHopSshWorker::manageEntryUserPersisted(*plan, action, settings, transport);
        QCOMPARE(result.error, ErrorCode::NoError);
        QVERIFY(!result.complete); // Committed is not yet a fresh applied observation.
        QVERIFY(transport.durable);
        QCOMPARE(transport.uploads, 1);
        QVERIFY(settings.value(key + "/receipt").isValid());
        QVERIFY(transport.payload.isEmpty());
        transport.applied = true;
        result = TwoHopSshWorker::manageEntryUserPersisted(*plan, action, settings, transport);
        QCOMPARE(result.error, ErrorCode::NoError);
        QVERIFY(result.complete);
        for (const auto &command : transport.commands)
            QVERIFY(!command.contains(action.value("name").toString()));
        auto changed = action;
        changed.insert("name", "different replay");
        const auto count = transport.commands.size();
        QVERIFY(TwoHopSshWorker::manageEntryUserPersisted(*plan, changed, settings, transport).error != ErrorCode::NoError);
        QCOMPARE(transport.commands.size(), count);
        transport.corrupt = true;
        QVERIFY(TwoHopSshWorker::manageEntryUserPersisted(*plan, action, settings, transport).error != ErrorCode::NoError);
        QVERIFY(!transport.payload.isEmpty()); // Unknown reply retains private retry input.
        QVERIFY(!settings.backupAppConfig().contains("twoHopUserActions"));
        QVERIFY(!settings.backupAppConfig().contains("twoHopStagedUserActions"));
        QCOMPARE(TwoHopSshWorker::cleanEntryUserTransfersPersisted(plan->pairId(), settings, transport),
                 ErrorCode::NoError);
        QVERIFY(transport.payload.isEmpty());
        QVERIFY(QJsonDocument::fromJson(settings.value(
            "Conf/twoHopStagedUserActions/" + plan->pairId()).toByteArray()).object().isEmpty());
        settings.clearSettings();
    }

    void privateJournalGroupRemovalInvalidatesCachedChildrenOnlyWithinThatGroup()
    {
        SecureQSettings settings("TwoHopWorkerTest", "journal-group-cache", nullptr, false);
        settings.clearSettings();
        const auto key = QString("Conf/twoHopUserExportPending/pair");
        settings.setValue(key, QByteArray("private fixture intent"));
        settings.setValue(key + "/cancel", true);
        settings.setValue(key + "-other/cancel", true);
        QVERIFY(settings.value(key + "/cancel").toBool());
        settings.remove(key);
        QVERIFY(settings.sync());
        QVERIFY(!settings.value(key).isValid());
        QVERIFY(!settings.value(key + "/cancel").isValid());
        QVERIFY(settings.value(key + "-other/cancel").toBool());
        settings.clearSettings();
    }

    void privateJournalUsesExistingEnabledPlatformEncryption()
    {
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
        QSKIP("Linux intentionally disables the existing QtKeychain settings encryption policy");
#else
        const auto name = "private-journal-encryption-" + QUuid::createUuid().toString(QUuid::WithoutBraces);
        SecureQSettings settings("TwoHopWorkerTest", name, nullptr, true);
        const auto key = QString("Conf/twoHopUserProfiles/fixture/private");
        const QByteArray privateBytes("SYNTHETIC-PRIVATE-PROFILE-ENCRYPTION-FIXTURE");
        settings.setValue(key, privateBytes);
        QVERIFY(settings.sync());
        QCOMPARE(settings.value(key).toByteArray(), privateBytes);
        QSettings raw("TwoHopWorkerTest", name);
        const auto stored = raw.value(key).toByteArray();
        QVERIFY(stored.startsWith("EncData"));
        QVERIFY(!stored.contains(privateBytes));
        SecureQSettings reopened("TwoHopWorkerTest", name, nullptr, true);
        QCOMPARE(reopened.value(key).toByteArray(), privateBytes);
        QVERIFY(!settings.backupAppConfig().contains("twoHopUserProfiles"));
        settings.clearSettings();
#endif
    }

    void userExportRequiresFinalMatchingMembershipNotRevokedOrBusyState()
    {
        const auto plan = TwoHopEntryPlan::create(operation(), gateway(), runtime());
        QVERIFY(plan);
        const auto id = QString("c1223344-5566-4788-9900-aabbccddeeff");
        const QJsonObject action {{"version", 1}, {"pairId", plan->pairId()}, {"planDigest", plan->requestDigest()},
            {"userId", id}, {"usersRevision", "1"}, {"usersConfigDigest", QString(64, 'b')}};
        const QJsonObject member {{"id", id}, {"name", "private fixture"}, {"revoked", false}};
        QJsonObject users {{"version", 1}, {"pairId", plan->pairId()}, {"planDigest", plan->requestDigest()},
            {"baseDigest", QString(64, 'a')}, {"revision", "1"}, {"usersConfigDigest", QString(64, 'b')},
            {"users", QJsonArray {member}}};
        QVERIFY(TwoHopSshWorker::entryUserExportMatchesCurrentState(*plan, action, users));
        for (const auto &field : {"revision", "usersConfigDigest", "planDigest"}) {
            auto changed = users;
            changed.insert(field, "changed");
            QVERIFY(!TwoHopSshWorker::entryUserExportMatchesCurrentState(*plan, action, changed));
        }
        users.insert("users", QJsonArray {QJsonObject {{"id", id}, {"name", "private fixture"}, {"revoked", true}}});
        QVERIFY(!TwoHopSshWorker::entryUserExportMatchesCurrentState(*plan, action, users));
        users.insert("users", QJsonArray {member, member});
        QVERIFY(!TwoHopSshWorker::entryUserExportMatchesCurrentState(*plan, action, users));
        users.insert("users", QJsonArray {});
        QVERIFY(!TwoHopSshWorker::entryUserExportMatchesCurrentState(*plan, action, users));
        QVERIFY(!TwoHopSshWorker::entryUserExportMatchesCurrentState(*plan, action,
            QJsonObject {{"version", 1}, {"pairId", plan->pairId()},
                         {"planDigest", plan->requestDigest()}, {"busy", true}}));
    }

    void userProfileTransferPersistsBeforeCleanupAndRejectsCorruption()
    {
        const auto plan = TwoHopEntryPlan::create(operation(), gateway(), runtime());
        QVERIFY(plan);
        SecureQSettings settings("TwoHopWorkerTest", "user-profile-private", nullptr, false);
        settings.clearSettings();
        const QJsonObject action {{"version", 1}, {"pairId", plan->pairId()},
            {"planDigest", plan->requestDigest()}, {"userId", "c1223344-5566-4788-9900-aabbccddeeff"},
            {"usersRevision", "1"}, {"usersConfigDigest", QString(64, 'b')}};
        const auto actionBytes = QJsonDocument(action).toJson(QJsonDocument::Compact);
        const auto requestDigest = digest(actionBytes);
        const auto material = QString(64, 'a');
        const auto key = "Conf/twoHopUserProfiles/" + plan->pairId() + "/" + requestDigest;
        const auto snapshot = QJsonDocument(QJsonObject {{"version", 1}, {"pairId", plan->pairId()},
            {"requestDigest", requestDigest}, {"planDigest", plan->requestDigest()}, {"materialDigest", material},
            {"protocol", "amnezia-wireguard"}, {"nativeProfile", "private fixture profile"}})
            .toJson(QJsonDocument::Compact);
        class ProfileTransport : public TwoHopSshTransport {
        public:
            SecureQSettings *settings;
            QString key, pair, requestDigest, material, path;
            QByteArray snapshot, staged;
            bool corrupt = false, cleanupFails = false, busy = false, discarding = false;
            int cleanups = 0, downloads = 0, uid = 1000, inspections = 0;
            bool missingSnapshot = false;
            ErrorCode uploadPrivate(const QString &, const QByteArray &bytes) override
            {
                staged = bytes;
                return ErrorCode::NoError;
            }
            ErrorCode downloadPrivate(const QString &remote, qint64 size, const QByteArray &sha,
                                      QByteArray &bytes) override
            {
                ++downloads;
                if (remote != path || size != snapshot.size() || sha != digest(snapshot).toLatin1())
                    return ErrorCode::SshInternalError;
                bytes = corrupt ? snapshot + "corrupt" : snapshot;
                return ErrorCode::NoError;
            }
            ErrorCode runPublicCommand(const QString &command, QByteArray &output) override
            {
                if (command.contains('\n') || command.contains('\r')) return ErrorCode::SshInternalError;
                if (command == "id -u") output = QByteArray::number(uid) + "\n";
                else if (command.contains("--clean-user-export")) {
                    ++cleanups;
                    const auto saved = QJsonDocument::fromJson(settings->value(key + "/export").toByteArray()).object();
                    if ((!discarding && settings->value(key + "/private").toByteArray() != snapshot)
                        || saved.value("sha256").toString() != digest(snapshot) || cleanupFails)
                        return ErrorCode::SshInternalError;
                    output = QJsonDocument(QJsonObject {{"version", 1}, {"pairId", pair},
                        {"requestDigest", requestDigest}, {"uid", 1000}, {"cleaned", true}}).toJson();
                } else if (command.contains("--export-user") || command.contains("--inspect-user-export")) {
                    if (command.contains("--inspect-user-export")) ++inspections;
                    if (command.contains("--inspect-user-export") && missingSnapshot) {
                        output = QJsonDocument(QJsonObject {{"version", 1}, {"pairId", pair},
                            {"requestDigest", requestDigest}, {"uid", uid}, {"missing", true}}).toJson();
                    } else if (busy) {
                        const auto request = QJsonDocument::fromJson(
                            settings->value(key + "/request").toByteArray()).object();
                        output = QJsonDocument(QJsonObject {{"version", 1}, {"pairId", pair},
                            {"planDigest", request.value("action").toObject().value("planDigest")},
                            {"busy", true}}).toJson();
                    } else output = QJsonDocument(QJsonObject {{"version", 1}, {"pairId", pair},
                        {"requestDigest", requestDigest}, {"materialDigest", material}, {"uid", 1000},
                        {"path", path}, {"bytes", snapshot.size()}, {"sha256", digest(snapshot)}}).toJson();
                } else if (publicCommandSource(command).contains("p.unlink();d.rmdir()")) {
                    staged.clear();
                    output = "cleaned\n";
                } else output = staged.isEmpty() ? "empty\n" : "present\n";
                return ErrorCode::NoError;
            }
        } transport;
        transport.settings = &settings;
        transport.key = key;
        transport.pair = plan->pairId();
        transport.requestDigest = requestDigest;
        transport.material = material;
        transport.snapshot = snapshot;
        transport.path = "/var/lib/amnezia-two-hop-user-exports/1000-" + requestDigest + "/device-profile.json";
        QByteArray payload;
        bool pending = false;
        transport.busy = true;
        QCOMPARE(TwoHopSshWorker::fetchEntryUserProfilePersisted(
            *plan, action, material, settings, transport, payload, &pending), ErrorCode::NoError);
        QVERIFY(pending);
        QVERIFY(payload.isEmpty());
        QCOMPARE(transport.downloads, 0);
        transport.busy = false;
        transport.corrupt = true;
        QVERIFY(TwoHopSshWorker::fetchEntryUserProfilePersisted(
            *plan, action, material, settings, transport, payload) != ErrorCode::NoError);
        QVERIFY(payload.isEmpty());
        QVERIFY(!settings.value(key + "/private").isValid());
        QCOMPARE(transport.cleanups, 0);
        transport.corrupt = false;
        QCOMPARE(TwoHopSshWorker::fetchEntryUserProfilePersisted(
            *plan, action, material, settings, transport, payload), ErrorCode::NoError);
        QCOMPARE(payload, snapshot);
        QCOMPARE(settings.value(key + "/private").toByteArray(), snapshot);
        QCOMPARE(transport.cleanups, 0);
        transport.cleanupFails = true;
        QVERIFY(TwoHopSshWorker::cleanEntryUserProfilePersisted(
            *plan, action, material, settings, transport) != ErrorCode::NoError);
        QVERIFY(!settings.value(key + "/cleaned").toBool());
        QCOMPARE(settings.value(key + "/private").toByteArray(), snapshot);
        transport.cleanupFails = false;
        QCOMPARE(TwoHopSshWorker::cleanEntryUserProfilePersisted(
            *plan, action, material, settings, transport), ErrorCode::NoError);
        QVERIFY(settings.value(key + "/cleaned").toBool());
        QVERIFY(!settings.backupAppConfig().contains("twoHopUserProfiles"));
        // Cancellation after a lost export reply recovers only the public
        // receipt. No private profile download is required or allowed.
        settings.remove(key + "/export");
        settings.remove(key + "/private");
        settings.setValue(key + "/converted", QByteArray("cached private fixture"));
        QVERIFY(settings.sync());
        const auto downloads = transport.downloads;
        transport.discarding = true;
        QCOMPARE(TwoHopSshWorker::discardEntryUserProfilePersisted(
            *plan, action, material, settings, transport), ErrorCode::NoError);
        QCOMPARE(transport.downloads, downloads);
        QVERIFY(!settings.value(key + "/private").isValid());
        QVERIFY(!settings.value(key + "/converted").isValid());
        settings.setValue(key + "/converted", QByteArray("must survive changed UID"));
        QVERIFY(settings.sync());
        const auto inspections = transport.inspections;
        transport.uid = 1001;
        transport.missingSnapshot = true;
        QVERIFY(TwoHopSshWorker::discardEntryUserProfilePersisted(
            *plan, action, material, settings, transport) != ErrorCode::NoError);
        QCOMPARE(transport.inspections, inspections);
        QCOMPARE(settings.value(key + "/converted").toByteArray(), QByteArray("must survive changed UID"));
        transport.uid = 1000;
        QCOMPARE(TwoHopSshWorker::discardEntryUserProfilePersisted(
            *plan, action, material, settings, transport), ErrorCode::NoError);
        QVERIFY(!settings.value(key + "/converted").isValid());
        settings.clearSettings();
    }

    void generatedAwgProtectionPolicyNeverAcceptsAPublicSecret()
    {
        QJsonObject spec {{"protocol", "amnezia-awg2"}, {"endpoint", "192.0.2.100"},
            {"port", 51820}, {"network", "10.200.0.0/24"}, {"mtu", 1280},
            {"awg", QJsonObject {}}, {"headerProtection", true}};
        QVERIFY(TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-awg2"));
        spec.insert("headerProtection", false);
        QVERIFY(TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-awg2"));
        for (const auto &invalid : {QJsonValue(1), QJsonValue("true"), QJsonValue(QJsonValue::Null)}) {
            spec.insert("headerProtection", invalid);
            QVERIFY(!TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-awg2"));
        }
        spec.insert("headerProtection", true);
        spec.insert("awg", QJsonObject {{"HeaderProtectionKey", "must-not-enter-public-argv"}});
        QVERIFY(!TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-awg2"));
        spec.insert("awg", QJsonObject {});
        spec.insert("protocol", "amnezia-wireguard");
        QVERIFY(!TwoHopSshWorker::validPublicProtocolSpec(spec, "amnezia-wireguard"));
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

    void partialRollbackThroughReviewedSsh_data()
    {
        QTest::addColumn<QString>("boundary");
        QTest::newRow("exit-image") << QStringLiteral("/image_job.py");
        QTest::newRow("exit-identity") << QStringLiteral("/exit_identity_job.py");
        QTest::newRow("exit-material") << QStringLiteral("/exit_material_job.py");
        QTest::newRow("entry-material") << QStringLiteral("/entry_material_job.py");
#ifdef AMNEZIA_PENDING_INSTALLED_UI
        QTest::newRow("busy-pending-retry") << QStringLiteral("@busy-pending-retry");
#endif
    }

    void partialRollbackThroughReviewedSsh()
    {
        const auto entryHost = qEnvironmentVariable("AMNEZIA_TWO_HOP_ROLLBACK_ENTRY");
        const auto exitHost = qEnvironmentVariable("AMNEZIA_TWO_HOP_ROLLBACK_EXIT");
        const auto password = qEnvironmentVariable("AMNEZIA_TWO_HOP_ROLLBACK_PASSWORD");
        if (entryHost.isEmpty() || exitHost.isEmpty() || password.isEmpty())
            QSKIP("Explicit disposable paired SSH rollback fixture required");
        QFETCH(QString, boundary);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        SecureQSettings settings("TwoHopWorkerTest", "paired-ssh-" + QUuid::createUuid().toString(), nullptr, false);
#ifdef AMNEZIA_PENDING_INSTALLED_UI
        QVERIFY(amnApp->networkManager());
        QVERIFY(QFile::exists("/opt/AmneziaVPN/bin/AmneziaVPN"));
        QVERIFY(QFile::exists("/var/run/amneziavpn/daemon.socket"));
        QQmlApplicationEngine engine;
        engine.addImportPath("qrc:/ui/qml/Modules");
        auto vpn = QSharedPointer<VpnConnection>::create(nullptr, nullptr);
        TestCoreController core(vpn, &settings, &engine);
        auto &servers = *core.m_serversRepository;
        auto *controller = core.findChild<TwoHopInstallUiController *>();
        QVERIFY(controller);
        auto &wizard = *controller;
        QQmlComponent component(&engine, QUrl("qrc:/ui/qml/Pages2/PageSetupWizardTwoHop.qml"));
        QVERIFY2(component.isReady(), qPrintable(component.errorString()));
        QScopedPointer<QObject> page(component.create());
        QVERIFY2(page, qPrintable(component.errorString()));
        auto *stop = page->findChild<QObject *>("twoHopStopPairButton");
        QVERIFY(stop);
#else
        SecureServersRepository servers(&settings);
        SecureAppSettingsRepository app(&settings);
        ImportController importer(&servers, &app);
        TwoHopInstallUiController wizard(&settings, &importer);
#endif
        const auto credentials = [&](const QString &host) {
            return QJsonObject {{"hostName", host}, {"port", 22}, {"userName", "root"}, {"secretData", password}};
        };
        wizard.discover(credentials(entryHost), credentials(exitHost));
        QTRY_VERIFY_WITH_TIMEOUT(!wizard.busy(), 30000);
        QVERIFY(wizard.error().isEmpty());
        QVERIFY(wizard.approveNative("amnezia-wireguard", "amnezia-wireguard", 51820, 51820, "eth0"));
        QElapsedTimer prerequisitesDeadline;
        prerequisitesDeadline.start();
        while (wizard.phase() == "preflight" && prerequisitesDeadline.elapsed() < 600000) {
            wizard.advance();
            QTRY_VERIFY_WITH_TIMEOUT(!wizard.busy(), 120000);
            QVERIFY(wizard.error().isEmpty());
            if (wizard.phase() == "preflight") QTest::qWait(250);
        }
        QCOMPARE(wizard.phase(), QStringLiteral("prepare-exit"));
        auto journal = TwoHopDeploymentJournal::load(wizard.pairId(), settings);
        QVERIFY(journal);
        const auto inputs = TwoHopDeploymentCoordinator::loadInputs(*journal, settings);
        QVERIFY(inputs);
        const ServerCredentials entry {entryHost, "root", password, 22}, exit {exitHost, "root", password, 22};
#ifdef AMNEZIA_PENDING_INSTALLED_UI
        if (boundary == "@busy-pending-retry") {
            // A recovered pending installation is retried by the real worker.
            // Click synchronously while its UI owner is busy, not only after
            // an RPC error returns. Either dispatch/cancel ordering must seal.
            QVERIFY(journal->begin(settings));
            const auto original = journal->operation();
            wizard.advance();
            QVERIFY(wizard.busy());
            QVERIFY(stop->property("enabled").toBool());
            QVERIFY(QMetaObject::invokeMethod(stop, "click"));
            QTRY_COMPARE_WITH_TIMEOUT(wizard.phase(), QStringLiteral("removed"), 120000);
            QVERIFY(wizard.error().isEmpty());
            QCOMPARE(servers.serversCount(), 0);
            const auto removed = TwoHopDeploymentJournal::load(original.topology.id, settings);
            QVERIFY(removed && removed->interruptedOperation());
            QCOMPARE(removed->interruptedOperation()->toJson(), original.toJson());
            auto proof = TwoHopReviewedSessions::open(*removed, entry, exit);
            QVERIFY(proof);
            QByteArray output;
            for (auto *transport : {&proof->entry(), &proof->exit()})
                QCOMPARE(transport->runPublicCommand(removedPairProof(original.topology.id), output), ErrorCode::NoError);
            qInfo("PASS: installed QML stop during busy pending retry preserves identity and cleans both reviewed hosts");
            return;
        }
#endif
        auto sessions = TwoHopReviewedSessions::open(*journal, entry, exit);
        QVERIFY(sessions);
        struct LoseReply final : TwoHopSshTransport {
            TwoHopSshTransport &real;
            QString boundary;
            bool lost = false;
            LoseReply(TwoHopSshTransport &real, const QString &boundary) : real(real), boundary(boundary) {}
            ErrorCode runPublicCommand(const QString &command, QByteArray &output) override
            {
                const auto result = real.runPublicCommand(command, output);
                if (result == ErrorCode::NoError && !lost && command.contains(boundary)) {
                    lost = true; // Real remote effect completed, only its reply is lost.
                    output.clear();
                    return ErrorCode::SshInternalError;
                }
                return result;
            }
            ErrorCode uploadPrivate(const QString &path, const QByteArray &bytes) override
            { return real.uploadPrivate(path, bytes); }
            ErrorCode downloadPrivate(const QString &path, qint64 uid, const QByteArray &sha, QByteArray &bytes) override
            { return real.downloadPrivate(path, uid, sha, bytes); }
        };
        const bool entryBoundary = boundary.contains("entry_material");
        const bool imageBoundary = boundary == "/image_job.py";
        LoseReply interrupted(entryBoundary ? sessions->entry() : sessions->exit(), boundary);
        QElapsedTimer deadline;
        deadline.start();
        while (!interrupted.lost && deadline.elapsed() < 600000) {
            const auto result = journal->operation().step == TwoHopOperation::Step::PrepareExit
                ? TwoHopDeploymentCoordinator::prepareExit(*journal, inputs->exitProtocolSpec, inputs->exitHealth,
                    settings, entryBoundary ? static_cast<TwoHopSshTransport &>(sessions->exit()) : interrupted)
                : TwoHopDeploymentCoordinator::prepareEntry(*journal, inputs->entryProtocolSpec, inputs->entryNetwork,
                    inputs->entryRuntime, settings, interrupted, sessions->exit());
            if (interrupted.lost) {
                QVERIFY(result.error != ErrorCode::NoError);
                break;
            }
            QCOMPARE(result.error, ErrorCode::NoError);
            QVERIFY(journal->operation().step == TwoHopOperation::Step::PrepareExit
                    || (entryBoundary && journal->operation().step == TwoHopOperation::Step::PrepareEntry));
            QTest::qWait(250);
        }
        QVERIFY(interrupted.lost);
        const auto original = journal->operation();
        QVERIFY(original.pending);
        const auto base = "/opt/amnezia/two-hop/" + original.topology.id + "/state/";
        const auto leaf = imageBoundary ? "runtime-context.tar.gz" : entryBoundary ? "entry-material/material.json"
            : boundary.contains("exit_material") ? "exit-material/material.json" : "exit-identity/identity.json";
        QByteArray output;
        QCOMPARE((entryBoundary ? sessions->entry() : sessions->exit()).runPublicCommand(
            "sudo -n test -f " + base + leaf, output), ErrorCode::NoError);
#ifdef AMNEZIA_PENDING_INSTALLED_UI
        sessions.reset(); // The production QML handler now owns both sessions.
        QVERIFY(stop->property("enabled").toBool());
        QVERIFY(QMetaObject::invokeMethod(stop, "click"));
        QTRY_COMPARE_WITH_TIMEOUT(wizard.phase(), QStringLiteral("removed"), 120000);
        QVERIFY(wizard.error().isEmpty());
#else
        QVERIFY(wizard.requestRemoval().isEmpty());
        journal = TwoHopDeploymentJournal::load(wizard.pairId(), settings);
        QVERIFY(journal && journal->interruptedOperation());
        QCOMPARE(journal->interruptedOperation()->toJson(), original.toJson());
        LoseReply removalReply(sessions->entry(), " --rollback ");
        const auto removedButLost = TwoHopDeploymentCoordinator::removeNext(
            *journal, settings, removalReply, sessions->exit());
        QVERIFY(removalReply.lost);
        QVERIFY(removedButLost.error != ErrorCode::NoError);
        QCOMPARE(journal->operation().step, TwoHopOperation::Step::RemoveEntry);
        QVERIFY(journal->operation().pending);
        sessions.reset(); // At most the two reviewed authenticated sessions.
        // Reopen from the durable journal, not from the previous in-memory step.
        wizard.advance();
        QTRY_VERIFY_WITH_TIMEOUT(!wizard.busy(), 120000);
        QVERIFY(wizard.error().isEmpty());
        QCOMPARE(wizard.phase(), QStringLiteral("remove-exit"));
        QElapsedTimer rollbackDeadline;
        rollbackDeadline.start();
        while (wizard.phase() == "remove-exit" && rollbackDeadline.elapsed() < 120000) {
            wizard.advance();
            QTRY_VERIFY_WITH_TIMEOUT(!wizard.busy(), 120000);
            QVERIFY(wizard.error().isEmpty());
            if (wizard.phase() == "remove-exit") QTest::qWait(250);
        }
        QCOMPARE(wizard.phase(), QStringLiteral("removed"));
#endif
        QCOMPARE(servers.serversCount(), 0);
        journal = TwoHopDeploymentJournal::load(original.topology.id, settings);
        QVERIFY(journal && journal->interruptedOperation());
        QCOMPARE(journal->interruptedOperation()->toJson(), original.toJson());
        sessions = TwoHopReviewedSessions::open(*journal, entry, exit);
        QVERIFY(sessions);
        const auto workerBase = "/opt/amnezia/two-hop/" + original.topology.id + "/workers/";
        if (imageBoundary) {
            const auto plan = TwoHopSshWorker::pendingImage(original.topology.id, "exit", settings);
            QVERIFY(plan);
            QVERIFY(sessions->exit().runPublicCommand(
                "sudo -n python3 -B -E -s " + workerBase + plan->bundleDigest()
                + "/image_job.py --state-dir " + base + " --run", output) != ErrorCode::NoError);
        } else {
            QJsonObject oldRequest;
            if (entryBoundary) {
                const auto plan = TwoHopSshWorker::pendingEntryMaterial(original.topology.id, settings);
                QVERIFY(plan);
                oldRequest = plan->request();
            } else if (boundary.contains("exit_material")) {
                const auto plan = TwoHopSshWorker::pendingExitMaterial(original.topology.id, settings);
                QVERIFY(plan);
                oldRequest = plan->request();
            } else {
                const auto plan = TwoHopSshWorker::pendingExitIdentity(original.topology.id, settings);
                QVERIFY(plan);
                oldRequest = plan->request();
            }
            const auto replay = "sudo -n python3 -B -E -s " + workerBase
                + oldRequest.value("workerBundle").toString() + boundary + " --state-dir " + base
                + " --request-base64 " + QString::fromLatin1(
                    QJsonDocument(oldRequest).toJson(QJsonDocument::Compact).toBase64());
            QVERIFY((entryBoundary ? sessions->entry() : sessions->exit()).runPublicCommand(replay, output)
                    != ErrorCode::NoError);
        }
        for (auto *transport : {&sessions->entry(), &sessions->exit()}) {
            QCOMPARE(transport->runPublicCommand(removedPairProof(original.topology.id), output), ErrorCode::NoError);
        }
        qInfo("PASS: real reviewed SSH partial-role rollback, lost-effect/removal replies, UI retry and no imported profile");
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

    void jumpTransportThroughEntry()
    {
        // A disposable two-sshd fixture in one container: the entry sshd is
        // the systemd service (AMNEZIA_TWO_HOP_JUMP_ENTRY_PORT) and the exit
        // sshd a manually spawned second instance
        // (AMNEZIA_TWO_HOP_JUMP_EXIT_PORT), both reached at 127.0.0.1 with
        // the root password AMNEZIA_TWO_HOP_JUMP_PASSWORD. Everything the
        // client does to the exit node - identity discovery, authentication,
        // exec, SFTP - must ride the entry's forwarding channel, and the
        // entry's death must cascade as a bounded failure, never a hang.
        const auto entryPortText = qEnvironmentVariable("AMNEZIA_TWO_HOP_JUMP_ENTRY_PORT");
        if (entryPortText.isEmpty())
            QSKIP("Explicit disposable two-sshd jump fixture required");
        bool entryPortValid = false, exitPortValid = false;
        const auto entryPort = entryPortText.toInt(&entryPortValid);
        const auto exitPort = qEnvironmentVariable("AMNEZIA_TWO_HOP_JUMP_EXIT_PORT").toInt(&exitPortValid);
        const auto closedPort = qEnvironmentVariable("AMNEZIA_TWO_HOP_JUMP_CLOSED_PORT").toInt();
        const auto password = qEnvironmentVariable("AMNEZIA_TWO_HOP_JUMP_PASSWORD");
        QVERIFY(entryPortValid && exitPortValid && entryPort > 0 && exitPort > 0
            && entryPort != exitPort && closedPort > 0 && closedPort != entryPort
            && closedPort != exitPort && !password.isEmpty());
        const ServerCredentials entryCredentials {"127.0.0.1", "root", password, entryPort};
        const ServerCredentials exitCredentials {"127.0.0.1", "root", password, exitPort};

        // End-to-end anchor: the exit's real key read directly once by the
        // fixture driver must be exactly what the jump discovery pins - the
        // entry relays the exchange but cannot forge the exit's host key.
        const auto directExit = PinnedSshSession::discover("127.0.0.1", exitPort);
        QVERIFY2(directExit.valid(), qPrintable(directExit.error));
        const auto entryPin = PinnedSshSession::discover("127.0.0.1", entryPort);
        QVERIFY2(entryPin.valid(), qPrintable(entryPin.error));

        // 1. A closed port through the jump fails cleanly and leaves the
        //    entry session usable.
        {
            PinnedSshSession entry;
            QVERIFY(entry.connect(entryCredentials, entryPin).isEmpty());
            const auto closed = PinnedSshSession::discoverViaJump(entry, "127.0.0.1", closedPort);
            QVERIFY(!closed.valid());
            const auto probe = entry.execute("printf still-alive");
            QVERIFY2(probe.succeeded() && probe.output == "still-alive", qPrintable(probe.error));
        }

        // 2. Jump discovery pins the exit end to end; a forged pin is
        //    rejected before any exit credentials are sent; the real pin
        //    authenticates and executes inside the tunnel. The exit session
        //    then outlives the entry PinnedSshSession object (shared
        //    entry-side ownership) and keeps working.
        PinnedSshSession exitSession;
        SshIdentity exitPin;
        {
            PinnedSshSession entry;
            QVERIFY(entry.connect(entryCredentials, entryPin).isEmpty());
            exitPin = PinnedSshSession::discoverViaJump(entry, "127.0.0.1", exitPort);
            QVERIFY2(exitPin.valid(), qPrintable(exitPin.error));
            QCOMPARE(exitPin.address, QStringLiteral("127.0.0.1"));
            QCOMPARE(exitPin.fingerprint, directExit.fingerprint);
            QCOMPARE(exitPin.algorithm, directExit.algorithm);
            auto forged = exitPin;
            forged.fingerprint = QStringLiteral("SHA256:forged");
            QCOMPARE(exitSession.connect(exitCredentials, forged, &entry), QStringLiteral("host_key_changed"));
            const auto probe = entry.execute("printf entry-after-mismatch");
            QVERIFY2(probe.succeeded() && probe.output == "entry-after-mismatch", qPrintable(probe.error));
            const auto connectError = exitSession.connect(exitCredentials, exitPin, &entry);
            QVERIFY2(connectError.isEmpty(), qPrintable(connectError));
            const auto command = exitSession.execute("printf via-jump; exit 9");
            QVERIFY2(command.error.isEmpty(), qPrintable(command.error));
            QCOMPARE(command.exitCode, 9);
            QCOMPARE(command.output, QByteArray("via-jump"));
        }
        // The entry object is gone; the shared entry side keeps the tunnel
        // alive, so the exit session still executes.
        {
            const auto outlived = exitSession.execute("printf outlived-entry");
            QVERIFY2(outlived.succeeded() && outlived.output == "outlived-entry", qPrintable(outlived.error));
        }

        // 3. Interleaved operations serialize on one entry session without
        //    deadlocking, and SFTP transfers ride the tunnel.
        {
            PinnedSshSession entry;
            QVERIFY(entry.connect(entryCredentials, entryPin).isEmpty());
            const auto secondPin = PinnedSshSession::discoverViaJump(entry, "127.0.0.1", exitPort);
            QVERIFY(secondPin.valid());
            PinnedSshSession second;
            QVERIFY(second.connect(exitCredentials, secondPin, &entry).isEmpty());
            for (int round = 0; round < 3; ++round) {
                const auto a = entry.execute("printf e");
                const auto b = second.execute("printf x");
                QVERIFY2(a.succeeded() && a.output == "e", qPrintable(a.error));
                QVERIFY2(b.succeeded() && b.output == "x", qPrintable(b.error));
            }
            QByteArray payload(200000, 'J');
            payload.replace(7, 4, "jump");
            const auto remote = QStringLiteral("/tmp/jump-e2e-")
                + QUuid::createUuid().toString(QUuid::Id128);
            {
                QBuffer source(&payload);
                source.open(QIODevice::ReadOnly);
                QVERIFY(second.upload(source, remote, payload.size()).isEmpty());
            }
            QByteArray fetched;
            {
                QBuffer destination(&fetched);
                destination.open(QIODevice::WriteOnly);
                const auto digest = QCryptographicHash::hash(payload, QCryptographicHash::Sha256);
                QVERIFY(second.download(remote, destination, payload.size(), digest).isEmpty());
            }
            QCOMPARE(fetched, payload);
            second.execute("rm -f -- '" + remote + "'");
        }

        // 4. Entry death cascades: kill the entry connection's sshd worker
        //    (stopping ssh.service alone does not drop the tunnel - Ubuntu's
        //    ssh.service uses KillMode=process and leaves per-connection
        //    workers running, measured 2026-12-21). The exit sshd stays up;
        //    the exit session must fail bounded, never hang or silently
        //    succeed.
        {
            // The kill runs on the exit node through the tunnel itself and
            // targets only the server side of the port-22 connection that
            // carries the tunnel; the exit's own worker (sport 2222) is not
            // matched.
            const auto kill = exitSession.execute(
                "for pid in $(ss -tnp state established '( sport = :22 )' "
                "| grep -o 'pid=[0-9][0-9]*' | cut -d= -f2 | sort -u); do kill -9 $pid; done",
                15000);
            Q_UNUSED(kill);
            QElapsedTimer bounded;
            bounded.start();
            const auto dead = exitSession.execute("printf must-not-run", 10000);
            QVERIFY(!dead.error.isEmpty());
            QVERIFY(bounded.elapsed() < 15000);
        }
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

    void differentiatesResumeRefusalsAndMatchesHostsAcrossSides()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        SecureQSettings settings("TwoHopWorkerTest", "resume-refusals", nullptr, false);
        SecureServersRepository servers(&settings);
        SecureAppSettingsRepository app(&settings);
        ImportController importer(&servers, &app);
        TwoHopInstallUiController controller(&settings, &importer);

        const ServerCredentials entry {"entry.test", "root", "SYNTHETIC-ENTRY-SSH-SECRET", 22};
        const ServerCredentials exit {"exit.test", "root", "SYNTHETIC-EXIT-SSH-SECRET", 22};
        const SshIdentity entryPin {"192.0.2.2",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'a').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        const SshIdentity exitPin {"192.0.2.100",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'b').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        auto op = operation();
        op.topology.entryProtocol = DockerContainer::OpenVpn;
        op.step = TwoHopOperation::Step::Preflight;
        op.pending = false;
        op.revision = 1;
        auto journal = TwoHopDeploymentJournal::create(op.topology, entry, entryPin, exit, exitPin);
        QVERIFY(journal);
        QVERIFY(journal->persistInitial(settings));
        const auto pair = op.topology.id;
        const auto credentials = [](const ServerCredentials &value) {
            return QJsonObject {{"hostName", value.hostName}, {"userName", value.userName},
                {"secretData", value.secretData}, {"port", value.port}};
        };

        // A damaged inputs record is not a login mismatch: the refusal names
        // the damaged local record and the recovery (reinstall).
        const auto damaged = controller.recover(pair, credentials(entry), credentials(exit));
        QVERIFY(!damaged.isEmpty());
        QVERIFY(damaged.contains("damaged"));
        QVERIFY(!damaged.contains("do not match"));

        QJsonObject spec {{"protocol", "amnezia-openvpn"}, {"endpoint", "192.0.2.2"},
            {"port", 1194}, {"network", "10.201.0.0/24"}, {"mtu", 1280}, {"transport", "udp"}};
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
            {"entryTransport", "udp"}};
        QVERIFY(TwoHopDeploymentCoordinator::saveInputs(*journal, inputs, settings));

        // An endpoint mismatch names the node side and the exact expected
        // host, port and user from the saved review.
        auto wrongEntry = entry;
        wrongEntry.hostName = "other.test";
        const auto mismatch = controller.recover(pair, credentials(wrongEntry), credentials(exit));
        QVERIFY(!mismatch.isEmpty());
        QVERIFY(mismatch.contains("intermediate"));
        QVERIFY(mismatch.contains("entry.test"));
        QVERIFY(mismatch.contains("22"));
        QVERIFY(mismatch.contains("root"));

        // Crossed nodes (the first wizard screen prefills the exit field with
        // its server) match by host across sides instead of failing.
        const auto crossed = controller.recover(pair, credentials(exit), credentials(entry));
        QVERIFY(crossed.isEmpty());
        QCOMPARE(controller.pairId(), pair);
        QVERIFY(controller.hasCredentials());
        QCOMPARE(controller.m_entry.hostName, QStringLiteral("entry.test"));
        QCOMPARE(controller.m_exit.hostName, QStringLiteral("exit.test"));

        // An empty form is an incomplete form, not a mismatch.
        const auto incomplete = controller.recover(pair, QJsonObject(), QJsonObject());
        QVERIFY(!incomplete.isEmpty());
        QVERIFY(incomplete.contains("incomplete"));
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
        QVERIFY(!wizard.sharedRotationLocalConflict());
        QVERIFY(!wizard.retrySharedRotationWithCurrentSettings());
        QVERIFY(!wizard.approve({}, {}));
        QVERIFY(!wizard.recover("unknown", {}, {}).isEmpty());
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
        // AWG 3.1 pair material (header-protection policy): Jc/Jmin/Jmax plus
        // S1-S4 padding and HeaderProtectionKey, and no H1-H4 — the same
        // parameter set the Android Awg parser must accept (see
        // client/android/awg/src/test/.../AwgConfigRoundTripTest.kt; the fix
        // for "VPN config format error: Parameter h1 is undefined").
        const QString privKey31 = QStringLiteral("ERERERERERERERERERERERERERERERERERERERERERE=");
        const QString pubKey31 = QStringLiteral("IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=");
        const QString psk31 = QStringLiteral("MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM=");
        const QString hpk31 = QStringLiteral("REREREREREREREREREREREREREREREREREREREREREQ=");
        const QString native31 = QStringLiteral("[Interface]\nPrivateKey = ") + privKey31
            + QStringLiteral("\nAddress = 10.201.0.9/32\nMTU = 1280\nHeaderProtectionKey = ")
            + hpk31 + QStringLiteral("\nJc = 4\nJmax = 70\nJmin = 40\nS1 = 160\nS2 = 104\nS3 = 76\nS4 = 44\n")
            + QStringLiteral("[Peer]\nPublicKey = ") + pubKey31 + QStringLiteral("\nPresharedKey = ")
            + psk31 + QStringLiteral("\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.2:51820\nPersistentKeepalive = 15\n");
        snapshot.insert("nativeProfile", native31);
        const auto awg31 = compose();
        QVERIFY(!awg31.isEmpty());
        QCOMPARE(awg31.value("defaultContainer").toString(), QString("amnezia-awg2"));
        const auto awg31Container = awg31.value("containers").toArray().first().toObject();
        QCOMPARE(awg31Container.value("container").toString(), QString("amnezia-awg2"));
        const auto awg31Last = QJsonDocument::fromJson(
            awg31Container.value("awg").toObject().value("last_config").toString().toUtf8()).object();
        QCOMPARE(awg31Last.value("config").toString(), native31);
        QCOMPARE(awg31Last.value("client_priv_key").toString(), privKey31);
        QCOMPARE(awg31Last.value("client_ip").toString(), QStringLiteral("10.201.0.9/32"));
        QCOMPARE(awg31Last.value("server_pub_key").toString(), pubKey31);
        QCOMPARE(awg31Last.value("psk_key").toString(), psk31);
        QCOMPARE(awg31Last.value("hostName").toString(), QStringLiteral("192.0.2.2"));
        QCOMPARE(awg31Last.value("port").toInt(), 51820);
        QCOMPARE(awg31Last.value("mtu").toString(), QStringLiteral("1280"));
        QCOMPARE(awg31Last.value("persistent_keep_alive").toString(), QStringLiteral("15"));
        QCOMPARE(awg31Last.value("Jc").toString(), QStringLiteral("4"));
        QCOMPARE(awg31Last.value("Jmin").toString(), QStringLiteral("40"));
        QCOMPARE(awg31Last.value("Jmax").toString(), QStringLiteral("70"));
        QCOMPARE(awg31Last.value("S1").toString(), QStringLiteral("160"));
        QCOMPARE(awg31Last.value("S2").toString(), QStringLiteral("104"));
        QCOMPARE(awg31Last.value("S3").toString(), QStringLiteral("76"));
        QCOMPARE(awg31Last.value("S4").toString(), QStringLiteral("44"));
        QCOMPARE(awg31Last.value("HeaderProtectionKey").toString(), hpk31);
        QCOMPARE(awg31Last.value("allowed_ips").toArray(), QJsonArray {QStringLiteral("0.0.0.0/0")});
        // H1-H4 are absent in AWG 3.1 material and must not be synthesized:
        // the amnezia-wg v3.1 UAPI parser treats them as optional and defaults
        // the header ranges to the standard WireGuard message types.
        QVERIFY(!awg31Last.contains("H1"));
        QVERIFY(!awg31Last.contains("H2"));
        QVERIFY(!awg31Last.contains("H3"));
        QVERIFY(!awg31Last.contains("H4"));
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

    void unpreparedRemovalRequiresDurableActualAbsenceAndRejectsCorruptParents()
    {
        SecureQSettings settings("TwoHopWorkerTest", "unprepared-removal", nullptr, false);
        settings.clearSettings();
        const ServerCredentials entry {"entry.test", "root", "SYNTHETIC-SSH-SECRET", 22};
        const ServerCredentials exit {"exit.test", "root", "SYNTHETIC-SSH-SECRET", 22};
        const SshIdentity entryPin {"192.0.2.2",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'a').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        const SshIdentity exitPin {"192.0.2.100",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'b').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        auto journal = TwoHopDeploymentJournal::create(operation().topology, entry, entryPin, exit, exitPin);
        QVERIFY(journal);
        QVERIFY(journal->persistInitial(settings));
        QVERIFY(journal->requestRemoval(settings));
        class AbsenceTransport : public TwoHopSshTransport {
        public:
            SecureQSettings *settings;
            QString pair, role;
            bool present = true, durable = false;
            int calls = 0;
            QStringList purgeCommands;
            ErrorCode purgeError = ErrorCode::NoError;
            ErrorCode uploadPrivate(const QString &, const QByteArray &) override
            {
                return ErrorCode::SshInternalError; // Absence proof must never upload.
            }
            ErrorCode runPublicCommand(const QString &command, QByteArray &output) override
            {
                ++calls;
                if (command.contains('\n') || command.contains('\r'))
                    return ErrorCode::SshInternalError;
                if (publicCommandSource(command).contains("two_hop_purge_removed_pair_v1")) {
                    purgeCommands.append(command);
                    output.clear();
                    return purgeError;
                }
                if (!publicCommandSource(command).contains("two_hop_unprepared_role_absence_v1"))
                    return ErrorCode::SshInternalError;
                const auto saved = QJsonDocument::fromJson(settings->value(
                    "Conf/twoHopPendingRemoval/" + pair + "/" + role + "-absence").toByteArray()).object();
                const auto request = saved.value("request").toObject();
                durable = !request.isEmpty() && settings->sync();
                if (present) return ErrorCode::SshInternalError;
                QJsonObject receipt;
                for (const auto &key : {"version", "pairId", "operationId", "revision", "step"})
                    receipt.insert(key, request.value(key));
                receipt.insert("requestDigest", digest(QJsonDocument(request).toJson(QJsonDocument::Compact)));
                receipt.insert("complete", true);
                receipt.insert("absent", true);
                output = QJsonDocument(receipt).toJson();
                return ErrorCode::NoError;
            }
        } first, second;
        first.settings = second.settings = &settings;
        first.pair = second.pair = journal->operation().topology.id;
        first.role = "entry";
        second.role = "exit";
        const auto privateKey = "Conf/twoHopUserProfiles/" + first.pair + "/fixture/private";
        const auto otherKey = "Conf/twoHopUserProfiles/" + first.pair + "-other/fixture/private";
        settings.setValue(privateKey, QByteArray("private fixture cache"));
        settings.setValue(otherKey, QByteArray("preserve unrelated pair"));
        QVERIFY(settings.sync());
        auto result = TwoHopDeploymentCoordinator::removeNext(*journal, settings, first, second);
        QVERIFY(result.error != ErrorCode::NoError);
        QVERIFY(first.durable);
        QVERIFY(journal->operation().pending);
        const auto interrupted = TwoHopDeploymentJournal::load(first.pair, settings);
        QVERIFY(interrupted);
        QCOMPARE(interrupted->operation().toJson(), journal->operation().toJson());
        QCOMPARE(second.calls, 0);
        first.present = second.present = false;
        result = TwoHopDeploymentCoordinator::removeNext(*journal, settings, first, second);
        QCOMPARE(result.error, ErrorCode::NoError);
        QVERIFY(result.complete);
        QCOMPARE(journal->operation().step, TwoHopOperation::Step::RemoveExit);
        QVERIFY(settings.value(privateKey).isValid());
        settings.setValue("Conf/twoHopPendingExitService/" + first.pair, QByteArray("corrupt parent"));
        QVERIFY(settings.sync());
        result = TwoHopDeploymentCoordinator::removeNext(*journal, settings, first, second);
        QVERIFY(result.error != ErrorCode::NoError);
        QCOMPARE(second.calls, 0); // Corrupt is not absent.
        settings.remove("Conf/twoHopPendingExitService/" + first.pair);
        result = TwoHopDeploymentCoordinator::removeNext(*journal, settings, first, second);
        QCOMPARE(result.error, ErrorCode::NoError);
        QVERIFY(result.complete && second.durable);
        QCOMPARE(journal->operation().step, TwoHopOperation::Step::Removed);
        const auto removed = TwoHopDeploymentJournal::load(first.pair, settings);
        QVERIFY(removed);
        QCOMPARE(removed->operation().step, TwoHopOperation::Step::Removed);
        QVERIFY(!settings.value(privateKey).isValid());
        QCOMPARE(settings.value(otherKey).toByteArray(), QByteArray("preserve unrelated pair"));
        // finishRemoval: both hosts purged, the durable marker recorded, and
        // the command shape is the validated python purge with the pair id
        // as argv (never baked into the script text).
        QVERIFY(!settings.value("Conf/twoHopPurged/" + first.pair).isValid());
        auto finished = TwoHopDeploymentCoordinator::finishRemoval(*journal, settings, first, second);
        QCOMPARE(finished.error, ErrorCode::NoError);
        QVERIFY(finished.complete);
        QVERIFY(settings.value("Conf/twoHopPurged/" + first.pair).toBool());
        QCOMPARE(first.purgeCommands.size(), 1);
        QCOMPARE(second.purgeCommands.size(), 1);
        for (const auto *transport : {&first, &second}) {
            const auto &command = transport->purgeCommands.first();
            QVERIFY(command.startsWith("sudo -n python3 -I -c "));
            QVERIFY(command.endsWith("'" + transport->pair + "'"));
            const auto source = publicCommandSource(command);
            QVERIFY(source.contains("two_hop_purge_removed_pair_v1"));
            QVERIFY(source.contains("shutil.rmtree"));
            QVERIFY(!source.contains(transport->pair));
        }
        // A failed purge keeps the step unfinished: the error token surfaces,
        // no marker is recorded, and the second host is not touched after
        // the first one fails.
        settings.remove("Conf/twoHopPurged/" + first.pair);
        const auto secondPurges = second.purgeCommands.size();
        first.purgeError = ErrorCode::SshRequestDeniedError;
        finished = TwoHopDeploymentCoordinator::finishRemoval(*journal, settings, first, second);
        QVERIFY(finished.error != ErrorCode::NoError);
        QVERIFY(!finished.complete);
        QCOMPARE(finished.diagnostic, QStringLiteral("two_hop_purge_failed"));
        QVERIFY(!settings.value("Conf/twoHopPurged/" + first.pair).toBool());
        QCOMPARE(second.purgeCommands.size(), secondPurges);
        // Retry after the failure purges both again (the failed attempt is
        // also recorded); the durable marker then makes finishRemoval an
        // idempotent no-op.
        first.purgeError = ErrorCode::NoError;
        finished = TwoHopDeploymentCoordinator::finishRemoval(*journal, settings, first, second);
        QCOMPARE(finished.error, ErrorCode::NoError);
        QVERIFY(finished.complete);
        QCOMPARE(first.purgeCommands.size(), 3);
        QCOMPARE(second.purgeCommands.size(), secondPurges + 1);
        finished = TwoHopDeploymentCoordinator::finishRemoval(*journal, settings, first, second);
        QCOMPARE(finished.error, ErrorCode::NoError);
        QVERIFY(finished.complete);
        QCOMPARE(first.purgeCommands.size(), 3);
        QCOMPARE(second.purgeCommands.size(), secondPurges + 1);
        // Direct contract: an invalid pair id never reaches the wire.
        const auto before = first.purgeCommands.size();
        QVERIFY(TwoHopSshWorker::purgeRemovedPairState("'; rm -rf /", first) != ErrorCode::NoError);
        QVERIFY(TwoHopSshWorker::purgeRemovedPairState(QString(), first) != ErrorCode::NoError);
        QCOMPARE(first.purgeCommands.size(), before);
        QCOMPARE(TwoHopSshWorker::purgeRemovedPairState(
            QUuid::createUuid().toString(QUuid::WithoutBraces), first), ErrorCode::NoError);
        QCOMPARE(first.purgeCommands.size(), before + 1);
        settings.setValue(privateKey, QByteArray("simulate cache left after crash"));
        settings.setValue("Conf/twoHopLastPair", first.pair);
        QVERIFY(settings.sync());
        SecureServersRepository servers(&settings);
        SecureAppSettingsRepository app(&settings);
        ImportController importer(&servers, &app);
        TwoHopInstallUiController recoveredUi(&settings, &importer);
        QVERIFY(!settings.value(privateKey).isValid());
        QCOMPARE(settings.value(otherKey).toByteArray(), QByteArray("preserve unrelated pair"));
        settings.clearSettings();
    }

    void staleBundleRolePlansAreRetiredIntoTheAbsencePath()
    {
        // Measured 2026-12-14: a role record written by an older client build
        // matches the removal in every field except the worker-bundle digest,
        // which can never match again. The removal must retire such records
        // locally and continue through the reviewed absence proof instead of
        // dead-ending both removal buttons with a bare internal error.
        SecureQSettings settings("TwoHopWorkerTest", "stale-role-plans", nullptr, false);
        settings.clearSettings();
        const ServerCredentials entry {"entry.test", "root", "SYNTHETIC-SSH-SECRET", 22};
        const ServerCredentials exit {"exit.test", "root", "SYNTHETIC-SSH-SECRET", 22};
        const SshIdentity entryPin {"192.0.2.2",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'a').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        const SshIdentity exitPin {"192.0.2.100",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'b').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        class AbsenceTransport : public TwoHopSshTransport {
        public:
            SecureQSettings *settings;
            QString pair, role;
            bool present = false, durable = false;
            int calls = 0;
            ErrorCode uploadPrivate(const QString &, const QByteArray &) override
            {
                return ErrorCode::SshInternalError; // Absence proof must never upload.
            }
            ErrorCode runPublicCommand(const QString &command, QByteArray &output) override
            {
                ++calls;
                if (command.contains('\n') || command.contains('\r'))
                    return ErrorCode::SshInternalError;
                if (!publicCommandSource(command).contains("two_hop_unprepared_role_absence_v1"))
                    return ErrorCode::SshInternalError;
                const auto saved = QJsonDocument::fromJson(settings->value(
                    "Conf/twoHopPendingRemoval/" + pair + "/" + role + "-absence").toByteArray()).object();
                const auto request = saved.value("request").toObject();
                durable = !request.isEmpty() && settings->sync();
                if (present) return ErrorCode::SshInternalError;
                QJsonObject receipt;
                for (const auto &key : {"version", "pairId", "operationId", "revision", "step"})
                    receipt.insert(key, request.value(key));
                receipt.insert("requestDigest", digest(QJsonDocument(request).toJson(QJsonDocument::Compact)));
                receipt.insert("complete", true);
                receipt.insert("absent", true);
                output = QJsonDocument(receipt).toJson();
                return ErrorCode::NoError;
            }
        } first, second;
        auto prepareInterruptedJournal = [&](std::optional<TwoHopDeploymentJournal> &out, TwoHopOperation &interrupted) {
            out = TwoHopDeploymentJournal::create(operation().topology, entry, entryPin, exit, exitPin);
            QVERIFY(out);
            QVERIFY(out->persistInitial(settings));
            QVERIFY(out->begin(settings));
            QVERIFY(out->acknowledge(out->operation(), QString(64, 'a'), QString(64, 'b'), settings));
            QVERIFY(out->begin(settings));
            QVERIFY(out->acknowledge(out->operation(), QString(64, 'a'), QString(64, 'b'), settings));
            QVERIFY(out->begin(settings)); // PrepareEntry pending: the in-flight prepare.
            interrupted = out->operation();
        };
        TwoHopOperation interrupted;
        std::optional<TwoHopDeploymentJournal> journal;
        prepareInterruptedJournal(journal, interrupted);
        const auto pair = interrupted.topology.id;
        const auto imageKey = "Conf/twoHopPendingImage/" + pair + "/entry";
        auto persistStaleImage = [&](const QString &bundle) {
            const auto image = TwoHopImagePlan::create(interrupted);
            QVERIFY(image);
            auto request = image->request();
            request.insert("workerBundle", bundle);
            settings.setValue(imageKey, QJsonDocument(QJsonObject {{"version", 1},
                {"operation", interrupted.toJson()}, {"request", request}}).toJson(QJsonDocument::Compact));
            QVERIFY(settings.sync());
        };
        first.settings = second.settings = &settings;
        first.pair = second.pair = pair;
        first.role = "entry";
        second.role = "exit";

        // Negative control first: a genuinely invalid plan (malformed digest)
        // fails closed - the record is NOT retired and no host is contacted.
        persistStaleImage(QStringLiteral("not-a-digest"));
        QVERIFY(journal->requestRemoval(settings));
        auto denied = TwoHopDeploymentCoordinator::removeNext(*journal, settings, first, second);
        QVERIFY(denied.error != ErrorCode::NoError);
        QVERIFY(settings.value(imageKey).isValid());
        QCOMPARE(first.calls, 0);
        QCOMPARE(second.calls, 0);

        // The stale case: well-formed record, older build's bundle digest.
        settings.clearSettings();
        prepareInterruptedJournal(journal, interrupted);
        persistStaleImage(QString(64, 'c'));
        QVERIFY(journal->requestRemoval(settings));
        const auto retired = TwoHopDeploymentCoordinator::removeNext(*journal, settings, first, second);
        QCOMPARE(retired.error, ErrorCode::NoError);
        QVERIFY(retired.complete);
        QVERIFY(!settings.value(imageKey).isValid()); // retired locally, not silently kept
        QVERIFY(first.durable);
        QCOMPARE(first.calls, 1); // only the absence proof: rollback never reached the wire
        QCOMPARE(second.calls, 0);
        QCOMPARE(journal->operation().step, TwoHopOperation::Step::RemoveExit);
        QVERIFY(!journal->operation().pending);
        settings.clearSettings();
    }

    void replacementKeepsOriginalInputsAndRequiresBothRemovalAcknowledgements()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        SecureQSettings settings("TwoHopWorkerTest", "replacement-" + QUuid::createUuid().toString(), nullptr, false);
        SecureServersRepository servers(&settings);
        SecureAppSettingsRepository app(&settings);
        ImportController importer(&servers, &app);
        VpnConnection vpn(&servers, &app);
        ConnectionController connections(&servers, &app, &vpn);
        TwoHopInstallUiController wizard(&settings, &importer, nullptr, &connections);
        wizard.m_entry = {"entry.test", "root", "SYNTHETIC-ENTRY-SSH-SECRET", 22};
        wizard.m_exit = {"exit.test", "root", "SYNTHETIC-EXIT-SSH-SECRET", 22};
        wizard.m_entryPin = {"192.0.2.2",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'a').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        wizard.m_exitPin = {"192.0.2.100",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'b').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        QVERIFY(wizard.approveNative("amnezia-wireguard", "amnezia-wireguard", 51820, 51821, "eth0"));
        const auto sourceId = wizard.pairId();
        auto journal = TwoHopDeploymentJournal::load(sourceId, settings);
        QVERIFY(journal);
        const auto original = TwoHopDeploymentCoordinator::loadInputs(*journal, settings)->toJson();
        // Pure journal fixture: these deterministic digests are NOT remote
        // receipts or installed replacement acceptance.
        while (journal->operation().step != TwoHopOperation::Step::Complete) {
            QVERIFY(journal->begin(settings));
            QVERIFY(journal->acknowledge(journal->operation(), QString(64, 'a'), QString(64, 'b'), settings));
        }
        const auto completeBytes = settings.value("Conf/twoHopDeployment/" + sourceId).toByteArray();
        const auto replace = [&] {
            return wizard.approveNative("amnezia-openvpn", "amnezia-awg2", 51900, 51901, "eth0",
                "tcp", "udp", false, true, QJsonArray {"9.9.9.9"}, true);
        };
        settings.setValue("Conf/twoHopUserPending/" + sourceId, QByteArray("pending mutation"));
        QVERIFY(settings.sync());
        QVERIFY(!replace());
        settings.remove("Conf/twoHopUserPending/" + sourceId);
        QVERIFY(!wizard.approveNative("amnezia-wireguard", "amnezia-wireguard", 51820, 51821, "eth0"));
        QVERIFY(replace());
        QCOMPARE(wizard.phase(), QStringLiteral("remove-entry"));
        QVERIFY(wizard.replacementQueued());
        const auto pendingBytes = settings.value("Conf/twoHopDeployment/" + sourceId).toByteArray();
        for (const auto state : {Vpn::Connected, Vpn::Connecting, Vpn::Disconnecting}) {
            vpn.setConnectionState(state);
            wizard.advance();
            QVERIFY(!wizard.busy()); // No worker or SSH scheduled.
            QVERIFY(wizard.error().contains("Disconnect the VPN"));
            QCOMPARE(settings.value("Conf/twoHopDeployment/" + sourceId).toByteArray(), pendingBytes);
            QCOMPARE(wizard.phase(), QStringLiteral("remove-entry"));
        }
        vpn.setConnectionState(Vpn::Disconnected);
        QVERIFY(!replace()); // No second generation from a repeated click.
        const auto key = "Conf/twoHopReplacements/" + sourceId;
        const auto bytes = settings.value(key).toByteArray();
        QVERIFY(!bytes.contains("SYNTHETIC-ENTRY-SSH-SECRET"));
        QVERIFY(!bytes.contains("SYNTHETIC-EXIT-SSH-SECRET"));
        const auto record = QJsonDocument::fromJson(bytes).object();
        const auto target = TwoHopDeploymentJournal::fromJson(record.value("target").toObject());
        QVERIFY(target);
        const auto targetId = target->operation().topology.id;
        // Crash after the intent was committed but before source removal began.
        settings.setValue("Conf/twoHopDeployment/" + sourceId, completeBytes);
        QVERIFY(settings.sync());
        {
            TwoHopInstallUiController recovered(&settings, &importer);
            const auto credentials = [](const ServerCredentials &value) {
                return QJsonObject {{"hostName", value.hostName}, {"userName", value.userName},
                    {"secretData", value.secretData}, {"port", value.port}};
            };
            QVERIFY(recovered.recover(sourceId, credentials(wizard.m_entry), credentials(wizard.m_exit)).isEmpty());
            QCOMPARE(recovered.phase(), QStringLiteral("remove-entry"));
            QCOMPARE(settings.value(key).toByteArray(), bytes);
        }
        QVERIFY(!TwoHopDeploymentJournal::load(targetId, settings));
        QVERIFY(!wizard.startReplacementAfterRemoval());
        journal = TwoHopDeploymentJournal::load(sourceId, settings);
        QCOMPARE(TwoHopDeploymentCoordinator::loadInputs(*journal, settings)->toJson(), original);
        QVERIFY(journal->begin(settings));
        QVERIFY(journal->acknowledge(journal->operation(), QString(64, 'c'), QString(64, 'd'), settings));
        QCOMPARE(journal->operation().step, TwoHopOperation::Step::RemoveExit);
        QVERIFY(!wizard.startReplacementAfterRemoval());
        QVERIFY(!TwoHopDeploymentJournal::load(targetId, settings));
        QVERIFY(journal->begin(settings));
        QVERIFY(journal->acknowledge(journal->operation(), QString(64, 'e'), QString(64, 'f'), settings));
        QCOMPARE(journal->operation().step, TwoHopOperation::Step::Removed);
        QVERIFY(wizard.canManagePair(sourceId)); // Removed source can still resume its queued replacement.
        // Corrupt target input cannot start a new generation after removal.
        auto corrupt = record;
        auto inputs = corrupt.value("inputs").toObject();
        inputs.insert("arbitrary", "untrusted");
        corrupt.insert("inputs", inputs);
        settings.setValue(key, QJsonDocument(corrupt).toJson(QJsonDocument::Compact));
        QVERIFY(settings.sync());
        QVERIFY(!wizard.startReplacementAfterRemoval());
        QVERIFY(!TwoHopDeploymentJournal::load(targetId, settings));
        settings.setValue(key, bytes);
        QVERIFY(settings.sync());
        // Simulate a crash after initial target journal persistence but before
        // inputs/last-selection: resume MUST reuse that exact target identity.
        auto targetCopy = *target;
        QVERIFY(targetCopy.persistInitial(settings));
        // The new completion semantics: a finished removal includes the
        // durable server-purge marker.
        settings.setValue("Conf/twoHopPurged/" + sourceId, true);
        QVERIFY(settings.sync());
        QVERIFY(wizard.startReplacementAfterRemoval());
        QCOMPARE(wizard.pairId(), targetId);
        QCOMPARE(wizard.resumePairId(), targetId);
        QCOMPARE(wizard.phase(), QStringLiteral("preflight"));
        QVERIFY(!wizard.replacementQueued());
        auto saved = TwoHopDeploymentJournal::load(targetId, settings);
        QVERIFY(saved);
        QCOMPARE(saved->operation().toJson(), target->operation().toJson());
        const auto selected = TwoHopDeploymentCoordinator::loadInputs(*saved, settings);
        QVERIFY(selected);
        QCOMPARE(selected->entryProtocolSpec.value("protocol").toString(), QStringLiteral("amnezia-openvpn"));
        QCOMPARE(selected->entryProtocolSpec.value("transport").toString(), QStringLiteral("tcp"));
        QCOMPARE(selected->exitProtocolSpec.value("headerProtection").toBool(), true);
        QCOMPARE(TwoHopDeploymentCoordinator::loadInputs(*journal, settings)->toJson(), original);
        wizard.clearCredentials(); // Make worker fail locally, without network.
        wizard.advance();
        QVERIFY(wizard.busy());
        QObject anotherDeployment;
        QVERIFY(!connections.reserveDeployment(&anotherDeployment));
        QSignalSpy connectRequests(&connections, &ConnectionController::openConnectionRequested);
        QCOMPARE(connections.openConnection(sourceId), ErrorCode::InternalError);
        QCOMPARE(connectRequests.count(), 0);
        QTRY_VERIFY_WITH_TIMEOUT(!wizard.busy(), 3000);
        QVERIFY(connections.reserveDeployment(&anotherDeployment)); // Failure releases reservation.
        connections.releaseDeployment(&anotherDeployment);
    }

    void adminRecoveryRecordRoundTripsVerbatimAndRefusesClobber()
    {
        SecureQSettings settings("TwoHopWorkerTest", "admin-recovery", nullptr, false);
        settings.clearSettings();
        const ServerCredentials entry {"entry.test", "root", "SYNTHETIC-SSH-SECRET", 22};
        const ServerCredentials exit {"exit.test", "root", "SYNTHETIC-SSH-SECRET", 22};
        const SshIdentity entryPin {"192.0.2.2",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'a').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        const SshIdentity exitPin {"192.0.2.100",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'b').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        auto journal = TwoHopDeploymentJournal::create(operation().topology, entry, entryPin, exit, exitPin);
        QVERIFY(journal);
        QVERIFY(journal->persistInitial(settings));
        const auto pair = operation().topology.id;
        // Drive the journal to Complete through the real acknowledge chain:
        // hand-edited records are rejected by the replay validation below.
        while (journal->operation().step != TwoHopOperation::Step::Complete) {
            QVERIFY(journal->begin(settings));
            QVERIFY(journal->acknowledge(journal->operation(), QString(64, 'a'), QString(64, 'b'), settings));
        }
        const auto journalBytes = settings.value("Conf/twoHopDeployment/" + pair).toByteArray();
        const auto loaded = TwoHopDeploymentJournal::load(pair, settings);
        QVERIFY(loaded);
        QCOMPARE(loaded->operation().step, TwoHopOperation::Step::Complete);
        settings.setValue("Conf/twoHopPendingEntry/" + pair, QByteArray("{\"version\":1,\"marker\":\"ENTRY\"}"));
        settings.setValue("Conf/twoHopPendingImage/" + pair + "/entry", QByteArray("{\"version\":1,\"marker\":\"IMG\"}"));
        settings.setValue("Conf/twoHopEntryPreparation/" + pair, QByteArray("{\"marker\":\"PREP\"}"));
        settings.setValue("Conf/twoHopUserProfiles/" + pair, QByteArray("{\"secret\":true}"));
        QVERIFY(settings.sync());
        const auto assembled = TwoHopSshWorker::assembleAdminRecovery(settings, pair);
        QVERIFY(!assembled.isEmpty());
        QVERIFY(!assembled.contains("twoHopUserProfiles"));
        QVERIFY(!assembled.contains("SYNTHETIC-SSH-SECRET"));
        settings.clearSettings();
        QVERIFY(!settings.value("Conf/twoHopDeployment/" + pair).isValid());
        QVERIFY(TwoHopSshWorker::restoreAdminRecovery(settings, pair, assembled));
        QCOMPARE(settings.value("Conf/twoHopDeployment/" + pair).toByteArray(), journalBytes);
        QCOMPARE(settings.value("Conf/twoHopPendingEntry/" + pair).toByteArray(),
                 QByteArray("{\"version\":1,\"marker\":\"ENTRY\"}"));
        QCOMPARE(settings.value("Conf/twoHopPendingImage/" + pair + "/entry").toByteArray(),
                 QByteArray("{\"version\":1,\"marker\":\"IMG\"}"));
        // A record for another pair never applies here.
        QVERIFY(!TwoHopSshWorker::restoreAdminRecovery(settings,
            "b1223344-5566-7788-9900-aabbccddeeff", assembled));
        // A different existing journal for the same pair is never clobbered.
        auto other = loaded->toJson();
        auto otherOp = other.value("operation").toObject();
        otherOp.insert("revision", QString::number(loaded->operation().revision + 7));
        other.insert("operation", otherOp);
        const auto otherBytes = QJsonDocument(other).toJson(QJsonDocument::Compact);
        settings.setValue("Conf/twoHopDeployment/" + pair, otherBytes);
        QVERIFY(settings.sync());
        QVERIFY(!TwoHopSshWorker::restoreAdminRecovery(settings, pair, assembled));
        QCOMPARE(settings.value("Conf/twoHopDeployment/" + pair).toByteArray(), otherBytes);
        settings.clearSettings();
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
            ErrorCode commandError = ErrorCode::NoError;
            QByteArray stderrTail;
            ErrorCode runPublicCommand(const QString &command, QByteArray &output) override
            {
                ++calls;
                if (!command.startsWith("sudo -n python3 -I -c "))
                    return ErrorCode::SshInternalError;
                output = QJsonDocument(QJsonObject {{"version", 1}, {"ready", true},
                    {"machineDigest", QString::fromLatin1(machine)}}).toJson(QJsonDocument::Compact);
                return ErrorCode::NoError;
            }
            ErrorCode runPublicCommand(const QString &command, QByteArray &output,
                QByteArray &diagnostic) override
            {
                diagnostic = stderrTail;
                if (commandError != ErrorCode::NoError) {
                    ++calls; // The refused command still reached the wire.
                    output.clear();
                    return commandError;
                }
                return runPublicCommand(command, output);
            }
            ErrorCode uploadPrivate(const QString &, const QByteArray &) override { return ErrorCode::SshInternalError; }
        } preflightEntry, preflightExit;
        QVERIFY(TwoHopDeploymentCoordinator::preflight(preflightJournal, preflightSettings,
            preflightEntry, preflightExit).error != ErrorCode::NoError);
        QVERIFY(preflightJournal.operation().pending);
        QCOMPARE(preflightJournal.operation().step, TwoHopOperation::Step::Preflight);
        // A foreign pair on the target servers is a synchronous, token'd
        // refusal - never an unexplained spin at the preflight step.
        preflightEntry.commandError = ErrorCode::SshRequestDeniedError;
        preflightEntry.stderrTail = "two_hop_preflight_failed:foreign_pair\n";
        const auto refused = TwoHopDeploymentCoordinator::preflight(
            preflightJournal, preflightSettings, preflightEntry, preflightExit);
        QVERIFY(refused.error != ErrorCode::NoError);
        QVERIFY(!refused.complete);
        QCOMPARE(refused.diagnostic, QStringLiteral("two_hop_preflight_failed:foreign_pair"));
        QVERIFY(preflightJournal.operation().pending);
        QCOMPARE(preflightExit.calls, 1); // The entry refusal stops before the exit host.
        preflightEntry.commandError = ErrorCode::NoError;
        preflightEntry.stderrTail.clear();
        preflightExit.machine = QByteArray(64, 'b');
        const auto preflight = TwoHopDeploymentCoordinator::preflight(
            preflightJournal, preflightSettings, preflightEntry, preflightExit);
        QCOMPARE(preflight.error, ErrorCode::NoError);
        QVERIFY(preflight.complete);
        QCOMPARE(preflightJournal.operation().step, TwoHopOperation::Step::PrepareExit);
        QVERIFY(!preflightJournal.operation().pending);
        QCOMPARE(preflightEntry.calls, 3);
        QCOMPARE(preflightExit.calls, 2);
        auto stale = *journal;
        QVERIFY(journal->begin(settings));
        QVERIFY(journal->operation().pending);
        QCOMPARE(journal->operation().revision, quint64(1));
        QVERIFY(!stale.begin(settings));
        auto pendingOperation = journal->operation();
        QVERIFY(!pendingOperation.requestRemoval()); // plain model removal still cannot discard a pending action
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
        QVERIFY(settings.backupAppConfig().contains("twoHopDeployment"));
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

    void pendingCancellationPreservesOriginalIdentityAndRequiresBothRemovalReceipts()
    {
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        QSettings::setPath(QSettings::NativeFormat, QSettings::UserScope, directory.path());
        const ServerCredentials entry {"entry.test", "root", "synthetic", 22};
        const ServerCredentials exit {"exit.test", "root", "synthetic", 22};
        const SshIdentity entryPin {"192.0.2.2",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'a').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        const SshIdentity exitPin {"192.0.2.100",
            "SHA256:" + QString::fromLatin1(QByteArray(32, 'b').toBase64(QByteArray::OmitTrailingEquals)), "ssh-ed25519", {}};
        for (int phase = 0; phase < 5; ++phase) {
            SecureQSettings settings("TwoHopWorkerTest", "pending-cancel-" + QString::number(phase), nullptr, false);
            auto journal = TwoHopDeploymentJournal::create(operation().topology, entry, entryPin, exit, exitPin);
            QVERIFY(journal);
            QVERIFY(journal->persistInitial(settings));
            for (int completed = 0; completed < phase; ++completed) {
                QVERIFY(journal->begin(settings));
                QVERIFY(journal->acknowledge(journal->operation(), QString(64, 'a'), QString(64, 'b'), settings));
            }
            QVERIFY(journal->begin(settings));
            const auto original = journal->operation();
            auto stale = *journal;
            QVERIFY(journal->requestRemoval(settings));
            QCOMPARE(journal->operation().step, TwoHopOperation::Step::RemoveEntry);
            QCOMPARE(journal->operation().revision, original.revision);
            QCOMPARE(journal->operation().id, original.id);
            QVERIFY(!journal->operation().pending);
            QVERIFY(!journal->operation().canIssueProfiles());
            QVERIFY(journal->interruptedOperation());
            QCOMPARE(journal->interruptedOperation()->toJson(), original.toJson());
            QVERIFY(!stale.acknowledge(original, QString(64, 'a'), QString(64, 'b'), settings));
            auto loaded = TwoHopDeploymentJournal::load(original.topology.id, settings);
            QVERIFY(loaded);
            QCOMPARE(loaded->toJson(), journal->toJson());
            auto missing = journal->toJson();
            missing.remove("interrupted");
            QVERIFY(!TwoHopDeploymentJournal::fromJson(missing));
            auto changed = journal->toJson();
            auto wrong = original;
            ++wrong.revision;
            changed.insert("interrupted", wrong.toJson());
            QVERIFY(!TwoHopDeploymentJournal::fromJson(changed));
            const auto privateKey = "Conf/twoHopUserProfiles/" + original.topology.id + "/synthetic";
            settings.setValue(privateKey, "private-test-sentinel");
            QVERIFY(settings.sync());
            QVERIFY(!TwoHopDeploymentCoordinator::retireRemovedPrivateState(*loaded, settings));
            QVERIFY(loaded->begin(settings));
            QVERIFY(loaded->acknowledge(loaded->operation(), QString(64, 'c'), QString(64, 'd'), settings));
            QCOMPARE(loaded->operation().step, TwoHopOperation::Step::RemoveExit);
            QVERIFY(settings.value(privateKey).isValid());
            auto firstReceipt = TwoHopDeploymentJournal::load(original.topology.id, settings);
            QVERIFY(firstReceipt);
            QCOMPARE(firstReceipt->interruptedOperation()->toJson(), original.toJson());
            QVERIFY(firstReceipt->begin(settings));
            QVERIFY(firstReceipt->acknowledge(firstReceipt->operation(), QString(64, 'e'), QString(64, 'f'), settings));
            QCOMPARE(firstReceipt->operation().step, TwoHopOperation::Step::Removed);
            QVERIFY(TwoHopDeploymentCoordinator::retireRemovedPrivateState(*firstReceipt, settings));
            QVERIFY(!settings.value(privateKey).isValid());
            QVERIFY(TwoHopDeploymentJournal::load(original.topology.id, settings));
        }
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
        QVERIFY(settings.backupAppConfig().contains("twoHopPendingEntryMaterial"));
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
        QVERIFY(settings.backupAppConfig().contains("twoHopPendingEntryActivation"));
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
        QVERIFY(settings.backupAppConfig().contains("twoHopPendingExitMaterial"));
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
        QVERIFY(settings.backupAppConfig().contains("twoHopPendingExitService"));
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
        QVERIFY(settings.backupAppConfig().contains("twoHopExitPreparation"));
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
        QVERIFY(settings.backupAppConfig().contains("twoHopDeploymentInputs"));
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
        QVERIFY(coordinated.backupAppConfig().contains("twoHopEntryPreparation"));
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
            QVERIFY(settings.backupAppConfig().contains("twoHopPendingExitIdentity"));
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
            // Worker roster (modules.json "bundle") + runtime-context.pending.
            QCOMPARE(transport.uploads.size(), bundleRosterSize() + 1);
            QVERIFY(transport.uploads.contains(transport.directory() + "/xray_material.py"));
            QVERIFY(transport.uploads.contains(transport.directory() + "/openvpn_material.py"));
            QVERIFY(transport.uploads.value(transport.directory() + "/runtime-context.pending")
                        .startsWith(QByteArray::fromHex("1f8b")));
            QVERIFY(settings.backupAppConfig().contains("twoHopPendingImage"));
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
            QVERIFY(settings.backupAppConfig().contains("twoHopPendingEntry"));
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
        // Worker roster (modules.json "bundle") module count.
        QCOMPARE(retry.existing.size(), bundleRosterSize());
        QVERIFY(retry.existing.contains("xray_material.py"));
        QVERIFY(retry.existing.contains("openvpn_material.py"));
        QCOMPARE(TwoHopSshWorker::prepareEntry(*plan, retry).error, ErrorCode::NoError);
        QCOMPARE(retry.uploads.size(), 2);
        QVERIFY(retry.commands.first().contains(plan->requestDigest()));
        Transport unsafe(*plan);
        unsafe.existing.append("foreign");
        QVERIFY(TwoHopSshWorker::prepareEntry(*plan, unsafe).error != ErrorCode::NoError);
        QVERIFY(unsafe.uploads.isEmpty());
    }

    void surfacesFixedTokenWhenStagedUploadInterrupts()
    {
        // A proxied link stalls mid-bundle: some modules land, the private
        // channel then aborts before any server job ever ran. The failure
        // must surface as the fixed client-side token, never raw transport
        // text, and no bootstrap/import command may have executed.
        const auto plan = TwoHopEntryPlan::create(operation(), gateway(), runtime());
        QVERIFY(plan);
        Transport interrupted(*plan);
        int uploaded = 0;
        interrupted.onUpload = [&interrupted, &uploaded](const QString &) {
            interrupted.uploadError = ++uploaded > 5 ? ErrorCode::SshInternalError
                                                     : ErrorCode::NoError;
        };
        const auto result = TwoHopSshWorker::prepareEntry(*plan, interrupted);
        QCOMPARE(result.error, ErrorCode::SshInternalError);
        QCOMPARE(result.diagnostic, QStringLiteral("two_hop_transfer_failed:staged_upload"));
        QCOMPARE(interrupted.uploads.size(), 5);
        for (const auto &command : interrupted.commands)
            QVERIFY(!command.contains("import_staged.py"));
        // The same retry transport resumes from the acknowledged files
        // instead of restarting the whole bundle.
        Transport retry(*plan);
        for (auto file = interrupted.uploads.cbegin(); file != interrupted.uploads.cend(); ++file)
            retry.existing.append(file.key().section('/', -1));
        const auto resumed = TwoHopSshWorker::prepareEntry(*plan, retry);
        QCOMPARE(resumed.error, ErrorCode::NoError);
        // Roster modules - 5 acknowledged + gateway.pending/request.pending.
        QCOMPARE(retry.uploads.size(), bundleRosterSize() - 5 + 2);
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
        // Worker roster (modules.json "bundle") + gateway.pending/request.pending.
        QCOMPARE(transport.uploads.size(), bundleRosterSize() + 2);
        QVERIFY(transport.uploads.contains(transport.directory() + "/xray_material.py"));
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

#ifdef AMNEZIA_PENDING_INSTALLED_UI
int main(int argc, char **argv)
{
    QStandardPaths::setTestModeEnabled(true);
    AmneziaApplication app(argc, argv);
    PageLoader::declareQmlPageEnum();
    TwoHopSshWorkerTest test;
    return QTest::qExec(&test, argc, argv);
}
#else
QTEST_GUILESS_MAIN(TwoHopSshWorkerTest)
#endif
#include "testTwoHopSshWorker.moc"
