#include "twoHopDeploymentCoordinator.h"
#include "twoHopForeignTeardown.h"

#include <QCryptographicHash>
#include <QDebug>
#include <QJsonDocument>
#include <QJsonArray>
#include <QUuid>
#include <QRegularExpression>
#include <QHostAddress>
#include "secureQSettings.h"
#include "importController.h"
#include "twoHopPrerequisites.h"

namespace amnezia {
namespace {
bool stillCurrent(const TwoHopOperation &operation, SecureQSettings &settings)
{
    const auto saved = TwoHopDeploymentJournal::load(operation.topology.id, settings);
    return saved && saved->operation().toJson() == operation.toJson();
}

// Retire role records written by an older client build: their worker-bundle
// digest can never match the current bundle, so every rollback attempt on
// them fails closed forever (measured 2026-12-14: a Dec-9 relic record
// dead-ended both removal buttons before any server contact). The records
// are local-only stage hints; dropping them routes the removal through the
// reviewed absence proof on the host instead.
bool retireStaleRoleRecords(const QString &pairId, const QString &role, SecureQSettings &settings)
{
    if (role != "entry" && role != "exit")
        return false;
    QStringList keys {"Conf/twoHopPendingImage/" + pairId + "/" + role,
                      "Conf/twoHopPendingRemoval/" + pairId + "/" + role + "-rollback"};
    if (role == "entry")
        keys << "Conf/twoHopPendingEntryMaterial/" + pairId << "Conf/twoHopPendingEntry/" + pairId;
    else
        keys << "Conf/twoHopPendingExitMaterial/" + pairId << "Conf/twoHopPendingExitIdentity/" + pairId
             << "Conf/twoHopPendingExitService/" + pairId;
    for (const auto &key : keys)
        settings.remove(key);
    settings.sync();
    for (const auto &key : keys)
        if (settings.value(key).isValid())
            return false;
    qInfo("Two-hop removal retired stale role records for pair %s (%s)",
          qPrintable(pairId), qPrintable(role));
    return true;
}
}
bool TwoHopDeploymentCoordinator::retireRemovedPrivateState(const TwoHopDeploymentJournal &journal, SecureQSettings &settings)
{
    const auto operation = journal.operation();
    const auto saved = TwoHopDeploymentJournal::load(operation.topology.id, settings);
    if (!saved || saved->toJson() != journal.toJson() || operation.pending
        || operation.step != TwoHopOperation::Step::Removed) return false;
    // Only after both real remote removal acknowledgements are durable. Public
    // deployment history and ordinary saved server profiles are not these
    // transient private transfer/mutation caches.
    for (const auto &group : {"twoHopUserActions", "twoHopUserProfiles", "twoHopUserPending",
                             "twoHopUserExportPending", "twoHopStagedTransfers", "twoHopStagedUserActions",
                             "twoHopForeignReplace"})
        settings.remove("Conf/" + QString::fromLatin1(group) + "/" + operation.topology.id);
    return settings.sync();
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::finishRemoval(const TwoHopDeploymentJournal &journal,
    SecureQSettings &settings, TwoHopSshTransport &entry, TwoHopSshTransport &exit)
{
    const auto operation = journal.operation();
    if (operation.step != TwoHopOperation::Step::Removed)
        return {ErrorCode::SshInternalError, false, {}};
    if (!retireRemovedPrivateState(journal, settings))
        return {ErrorCode::SshInternalError, false, {}};
    // The acknowledgements are collected, so the pair directory on each host
    // is unreferenced residue (staged workers + already-read receipts).
    // Leaving it made a fresh wizard detect a "deployed chain" that attach
    // could not read (measured 2026-12-14: a cancelled install dead-ended
    // the wizard on rollback residue). The durable marker makes completion
    // crash-safe: a retry after a lost marker merely purges again.
    const QString marker = "Conf/twoHopPurged/" + operation.topology.id;
    if (!settings.value(marker).toBool()) {
        for (auto *transport : {&entry, &exit}) {
            const auto purged = TwoHopSshWorker::purgeRemovedPairState(operation.topology.id, *transport);
            if (purged != ErrorCode::NoError)
                return {purged, false, {}, QStringLiteral("two_hop_purge_failed")};
        }
        settings.setValue(marker, true);
        if (!settings.sync() || !settings.value(marker).toBool())
            return {ErrorCode::SshInternalError, false, {}};
    }
    return {ErrorCode::NoError, true, {}};
}
QJsonObject TwoHopDeploymentCoordinator::Inputs::toJson() const
{
    return {{"entryProtocolSpec", entryProtocolSpec}, {"exitProtocolSpec", exitProtocolSpec},
        {"exitHealth", exitHealth}, {"entryNetwork", entryNetwork}, {"entryRuntime", entryRuntime}};
}

std::optional<TwoHopDeploymentCoordinator::Inputs> TwoHopDeploymentCoordinator::Inputs::fromJson(
    const QJsonObject &value, const TwoHopConfig &topology)
{
    if (!topology.isValid() || value.keys() != QStringList(
            {"entryNetwork", "entryProtocolSpec", "entryRuntime", "exitHealth", "exitProtocolSpec"}))
        return std::nullopt;
    for (auto it = value.begin(); it != value.end(); ++it) {
        if (!it.value().isObject())
            return std::nullopt;
    }
    Inputs inputs {value.value("entryProtocolSpec").toObject(), value.value("exitProtocolSpec").toObject(),
        value.value("exitHealth").toObject(), value.value("entryNetwork").toObject(), value.value("entryRuntime").toObject()};
    const auto descriptor = topology.toJson();
    const auto port = [](const QJsonValue &v) {
        return v.isDouble() && v.toDouble() == v.toInt() && v.toInt() > 0 && v.toInt() <= 65535;
    };
    const auto ip = [](const QJsonValue &v) {
        QHostAddress address;
        return v.isString() && address.setAddress(v.toString()) && address.protocol() == QAbstractSocket::IPv4Protocol
            && address.toString() == v.toString() && !address.isNull() && !address.isMulticast();
    };
    static const QRegularExpression interfaceName(QStringLiteral("\\A[a-zA-Z][a-zA-Z0-9_-]{0,14}\\z"));
    static const QRegularExpression bridge(QStringLiteral("\\A(?:[0-9]{1,3}\\.){3}[0-9]{1,3}/30\\z"));
    if (!TwoHopSshWorker::validPublicProtocolSpec(inputs.entryProtocolSpec, descriptor.value("entryProtocol").toString())
        || !TwoHopSshWorker::validPublicProtocolSpec(inputs.exitProtocolSpec, descriptor.value("exitProtocol").toString())
        || inputs.exitHealth.keys() != QStringList({"address", "adminPort", "clientPort", "resolvers"})
        || !ip(inputs.exitHealth.value("address")) || !port(inputs.exitHealth.value("adminPort"))
        || !port(inputs.exitHealth.value("clientPort"))
        || inputs.exitHealth.value("adminPort") == inputs.exitHealth.value("clientPort")
        || !inputs.exitHealth.value("resolvers").isArray()
        || inputs.exitHealth.value("resolvers").toArray().isEmpty()
        || inputs.exitHealth.value("resolvers").toArray().size() > 4
        || inputs.entryNetwork.keys() != QStringList({"bridgeAddress", "healthAddress", "healthPort", "wan"})
        || !interfaceName.match(inputs.entryNetwork.value("wan").toString()).hasMatch()
        || !bridge.match(inputs.entryNetwork.value("bridgeAddress").toString()).hasMatch()
        || !ip(inputs.entryNetwork.value("healthAddress")) || !port(inputs.entryNetwork.value("healthPort"))
        || inputs.entryNetwork.value("healthAddress") != inputs.exitHealth.value("address")
        || inputs.entryNetwork.value("healthPort") != inputs.exitHealth.value("adminPort")
        || inputs.entryRuntime.keys() != QStringList({"entryPort", "entryProtocol", "entryTransport"})
        || inputs.entryRuntime.value("entryProtocol") != descriptor.value("entryProtocol")
        || inputs.entryRuntime.value("entryPort") != inputs.entryProtocolSpec.value("port")
        || inputs.entryRuntime.value("entryTransport") != (
            (inputs.entryProtocolSpec.value("protocol") == "amnezia-openvpn"
             || inputs.entryProtocolSpec.value("protocol") == "amnezia-ssxray"
             || inputs.entryProtocolSpec.value("protocol") == "amnezia-xray")
                ? inputs.entryProtocolSpec.value("transport") : QJsonValue("udp")))
        return std::nullopt;
    for (const auto &resolver : inputs.exitHealth.value("resolvers").toArray()) {
        if (!ip(resolver))
            return std::nullopt;
    }
    // Match the exit runtime boundary before any remote image/key effects.
    const auto exitSubnet = QHostAddress::parseSubnet(inputs.exitProtocolSpec.value("network").toString());
    if (QHostAddress(inputs.exitHealth.value("address").toString()).isInSubnet(exitSubnet)
        || inputs.exitProtocolSpec.value("port") == inputs.exitHealth.value("adminPort")
        || inputs.exitProtocolSpec.value("port") == inputs.exitHealth.value("clientPort"))
        return std::nullopt;
    return inputs;
}

bool TwoHopDeploymentCoordinator::saveInputs(const TwoHopDeploymentJournal &journal, const Inputs &inputs,
    SecureQSettings &settings)
{
    const auto operation = journal.operation();
    if (!Inputs::fromJson(inputs.toJson(), operation.topology))
        return false;
    const auto encoded = QJsonDocument(QJsonObject {{"version", 1}, {"operationId", operation.id},
        {"topology", operation.topology.toJson()}, {"inputs", inputs.toJson()}}).toJson(QJsonDocument::Compact);
    const auto key = "Conf/twoHopDeploymentInputs/" + operation.topology.id;
    const auto old = settings.value(key);
    if (old.isValid() && old.toByteArray() != encoded)
        return false;
    settings.setValue(key, encoded);
    return settings.sync() && settings.value(key).toByteArray() == encoded;
}

std::optional<TwoHopDeploymentCoordinator::Inputs> TwoHopDeploymentCoordinator::loadInputs(
    const TwoHopDeploymentJournal &journal, SecureQSettings &settings)
{
    const auto operation = journal.operation();
    const auto record = QJsonDocument::fromJson(settings.value(
        "Conf/twoHopDeploymentInputs/" + operation.topology.id).toByteArray()).object();
    if (record.keys() != QStringList({"inputs", "operationId", "topology", "version"})
        || !record.value("version").isDouble() || record.value("version").toDouble() != 1
        || record.value("operationId").toString() != operation.id
        || record.value("topology").toObject() != operation.topology.toJson())
        return std::nullopt;
    return Inputs::fromJson(record.value("inputs").toObject(), operation.topology);
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::advance(TwoHopDeploymentJournal &journal, const Inputs &inputs,
    SecureQSettings &settings, TwoHopReviewedSessions &sessions, ImportController &importer, bool retryPrerequisites,
    const TwoHopProgressFn &progress, const QStringList &replaceEntryTargets, const QStringList &replaceExitTargets)
{
    const auto saved = loadInputs(journal, settings);
    if (!saved || saved->toJson() != inputs.toJson())
        return {ErrorCode::SshInternalError, false, {}};
    switch (journal.operation().step) {
    case TwoHopOperation::Step::Preflight: {
        if (!journal.operation().pending && !journal.begin(settings))
            return {ErrorCode::SshInternalError, false, {}};
        // The explicit replace action runs before anything else: the foreign
        // chain is exactly the blocker the user asked to remove, and the
        // teardown is idempotent (its receipt only completes on a verified
        // clean node), so a plain retry with empty targets skips it.
        for (const auto &role : {QStringLiteral("entry"), QStringLiteral("exit")}) {
            const auto teardown = TwoHopForeignTeardown::ensure(journal.operation(), role,
                role == "entry" ? replaceEntryTargets : replaceExitTargets, settings,
                role == "entry" ? sessions.entry() : sessions.exit(), retryPrerequisites);
            if (teardown.error != ErrorCode::NoError || !teardown.complete)
                return teardown;
        }
        for (const auto &role : {QStringLiteral("entry"), QStringLiteral("exit")}) {
            const auto result = TwoHopPrerequisites::ensure(journal.operation(), role, settings,
                role == "entry" ? sessions.entry() : sessions.exit(), retryPrerequisites);
            if (result.error != ErrorCode::NoError || !result.complete)
                return result;
        }
        return preflight(journal, settings, sessions.entry(), sessions.exit());
    }
    case TwoHopOperation::Step::PrepareExit:
        return prepareExit(journal, inputs.exitProtocolSpec, inputs.exitHealth, settings, sessions.exit(), progress);
    case TwoHopOperation::Step::PrepareEntry:
        return prepareEntry(journal, inputs.entryProtocolSpec, inputs.entryNetwork, inputs.entryRuntime,
            settings, sessions.entry(), sessions.exit(), progress);
    case TwoHopOperation::Step::Verify:
        return verifyClosed(journal, settings, sessions.entry());
    case TwoHopOperation::Step::Activate:
        return activateAndImportDevice(journal, settings, sessions.entry(), importer);
    case TwoHopOperation::Step::RemoveEntry:
    case TwoHopOperation::Step::RemoveExit: {
        const auto result = removeNext(journal, settings, sessions.entry(), sessions.exit(), progress);
        if (result.error != ErrorCode::NoError || !result.complete)
            return result;
        // The last acknowledgement just transitioned the journal to Removed:
        // finish the removal (local retire + server purge) in the same step
        // so the wizard never stops at "removed but not cleaned".
        if (journal.operation().step == TwoHopOperation::Step::Removed)
            return finishRemoval(journal, settings, sessions.entry(), sessions.exit());
        return result;
    }
    case TwoHopOperation::Step::Complete:
        return {ErrorCode::NoError, true, {}};
    case TwoHopOperation::Step::Removed:
        return finishRemoval(journal, settings, sessions.entry(), sessions.exit());
    }
    return {ErrorCode::SshInternalError, false, {}};
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::preflight(TwoHopDeploymentJournal &journal,
    SecureQSettings &settings, TwoHopSshTransport &entry, TwoHopSshTransport &exit)
{
    const auto failed = [] { return TwoHopWorkerResult {ErrorCode::SshInternalError, false, {}}; };
    auto operation = journal.operation();
    if (operation.step != TwoHopOperation::Step::Preflight)
        return failed();
    if (!operation.pending) {
        if (!journal.begin(settings))
            return failed();
        operation = journal.operation();
    }
    // Read-only prerequisite observation. Dependency installation must have a
    // separate durable bounded job; never hide package installs in a 30s RPC.
    // The foreign-pair refusal is synchronous and token'd: a second install
    // over a live chain can never bind its ports (measured 2026-12-14: the
    // exit container restart-looped on "port is already allocated" and the
    // wizard spun on "node service" forever). The refusal also prints a
    // fixed-shape report with the exact foreign pair ids this node holds, so
    // the wizard can offer a genuine "remove the old chain" action instead
    // of a dead end (measured 2026-12-22: the only offered removal was
    // pair-scoped and never touched the foreign chain).
    const QByteArray script = R"PY(import hashlib,json,os,pathlib,platform,shutil,stat,subprocess,sys,uuid
assert os.geteuid()==0 and platform.system()=="Linux" and platform.machine()=="x86_64"
identity=pathlib.Path("/etc/machine-id").read_text().strip()
assert len(identity)==32 and all(c in "0123456789abcdef" for c in identity) and identity!="0"*32
assert pathlib.Path("/run/systemd/system").is_dir()
assert stat.S_ISCHR(os.stat("/dev/net/tun").st_mode)
assert all(shutil.which(tool) for tool in ("docker","systemctl","ip","iptables"))
assert pathlib.Path("/sys/fs/cgroup/cgroup.controllers").is_file()
def pairid(name):
    try:
        return len(name)==36 and str(uuid.UUID(name))==name and uuid.UUID(name).int
    except ValueError:
        return False
base=pathlib.Path("/opt/amnezia/two-hop")
foreign={p.name for p in (base.iterdir() if base.is_dir() else []) if pairid(p.name)}
listed=subprocess.run(["docker","container","ls","-aq","--filter","label=org.amnezia.two-hop.pair",
    "--format","{{.Labels}}"],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=10)
if listed.returncode!=0:
    sys.stderr.write("two_hop_preflight_failed:foreign_pair\n");sys.exit(1)
for line in listed.stdout.decode().splitlines():
    if not line:
        continue
    labeled=False
    for item in line.split(","):
        prefix="org.amnezia.two-hop.pair="
        if item.startswith(prefix) and pairid(item[len(prefix):]):
            foreign.add(item[len(prefix):]);labeled=True
    if not labeled:
        sys.stderr.write("two_hop_preflight_failed:foreign_pair\n");sys.exit(1)
if foreign:
    print(json.dumps({"version":1,"foreign":sorted(foreign)[:8]},sort_keys=True,separators=(",",":")))
    sys.stderr.write("two_hop_preflight_failed:foreign_pair\n");sys.exit(1)
for command in (["docker","info"],["docker","buildx","version"]):
    subprocess.run(command,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
print(json.dumps({"version":1,"machineDigest":hashlib.sha256(identity.encode()).hexdigest(),"ready":True},sort_keys=True,separators=(",",":")))
)PY";
    const auto encoded = script.toBase64();
    const QString command = "sudo -n python3 -I -c 'import base64;exec(base64.b64decode(\""
        + QString::fromLatin1(encoded) + "\"))'";
    static const QRegularExpression digest(QStringLiteral("\\A[0-9a-f]{64}\\z"));
    // The refusal report: exactly {"version":1,"foreign":[uuid...]} printed
    // by the probe before its token'd exit. Every id must round-trip as a
    // strict UUID, so the list can only carry identities this very node
    // enumerated - never free-form server text.
    const auto foreignReport = [](const QByteArray &output) {
        QJsonArray result;
        if (output.size() > 1024) return result;
        const auto document = QJsonDocument::fromJson(output);
        if (!document.isObject()) return result;
        const auto object = document.object();
        if (object.keys() != QStringList({"foreign", "version"})
            || !object.value("version").isDouble() || object.value("version").toDouble() != 1)
            return result;
        const auto foreign = object.value("foreign").toArray();
        if (foreign.isEmpty() || foreign.size() > 8) return result;
        for (const auto &value : foreign) {
            const auto id = value.toString();
            if (id.size() != 36 || QUuid::fromString(id).toString(QUuid::WithoutBraces) != id)
                return QJsonArray();
            result.append(id);
        }
        return result;
    };
    QJsonObject reports;
    QJsonArray foreignEntry, foreignExit;
    for (const auto &role : {QStringLiteral("entry"), QStringLiteral("exit")}) {
        QByteArray output, diagnostics;
        const auto error = (role == "entry" ? entry : exit).runPublicCommand(command, output, diagnostics);
        if (error != ErrorCode::NoError) {
            // A foreign-pair refusal exits 1 but still printed the fixed
            // report on stdout: accept it and keep probing the other node,
            // so the replace action gets the complete per-node target list.
            const auto reported = foreignReport(output);
            if (!reported.isEmpty()) {
                if (role == "entry") foreignEntry = reported; else foreignExit = reported;
                continue;
            }
            return {error, false, {}, TwoHopSshWorker::publicDiagnosticToken(diagnostics)};
        }
        if (output.size() > 1024)
            return failed();
        const auto report = QJsonDocument::fromJson(output).object();
        if (report.keys() != QStringList({"machineDigest", "ready", "version"})
            || !report.value("version").isDouble() || report.value("version").toDouble() != 1
            || !report.value("ready").isBool() || !report.value("ready").toBool()
            || !digest.match(report.value("machineDigest").toString()).hasMatch())
            return failed();
        reports.insert(role, report);
    }
    if (!foreignEntry.isEmpty() || !foreignExit.isEmpty())
        return {ErrorCode::SshInternalError, false,
            {{"version", 1}, {"foreignEntry", foreignEntry}, {"foreignExit", foreignExit}},
            QStringLiteral("two_hop_preflight_failed:foreign_pair")};
    if (reports.value("entry").toObject().value("machineDigest")
        == reports.value("exit").toObject().value("machineDigest"))
        return failed();
    const auto requestDigest = QString::fromLatin1(QCryptographicHash::hash(
        QJsonDocument(operation.toJson()).toJson(QJsonDocument::Compact) + script, QCryptographicHash::Sha256).toHex());
    const auto receiptDigest = QString::fromLatin1(QCryptographicHash::hash(
        QJsonDocument(reports).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
    if (!journal.acknowledge(operation, requestDigest, receiptDigest, settings))
        return failed();
    return {ErrorCode::NoError, true, {{"version", 1}, {"pairId", operation.topology.id},
        {"step", "preflight"}, {"requestDigest", requestDigest}, {"complete", true}}};
}

std::unique_ptr<TwoHopReviewedSessions> TwoHopReviewedSessions::open(
    const TwoHopDeploymentJournal &journal, const ServerCredentials &entry, const ServerCredentials &exit,
    QString *exitFailureCategory, bool *failureIsEntrySide)
{
    if (exitFailureCategory) exitFailureCategory->clear();
    if (failureIsEntrySide) *failureIsEntrySide = false;
    const auto entryPin = journal.reviewedIdentity(false, entry);
    const auto exitPin = journal.reviewedIdentity(true, exit);
    // Validate both before authenticating either. Credentials remain caller-owned
    // and are never added to the public deployment journal.
    if (!entry.isValid() || !exit.isValid() || entry.port > 65535 || exit.port > 65535
        || !entryPin.valid() || !exitPin.valid()) {
        qWarning("Two-hop reviewed sessions failed at credential-or-pin-validation");
        if (exitFailureCategory) *exitFailureCategory = QStringLiteral("invalid_approved_identity");
        return {};
    }
    auto sessions = std::unique_ptr<TwoHopReviewedSessions>(new TwoHopReviewedSessions);
    const auto category = [](const QString &error) {
        const QStringList known {"invalid_approved_identity", "connection_failed", "host_key_changed",
                                 "private_key_needs_decryption", "authentication_failed",
                                 "entry_not_connected", "entry_forwarding_denied"};
        return known.contains(error) ? error : QStringLiteral("unknown_failure");
    };
    const auto entryError = sessions->m_entry.connect(entry, entryPin);
    if (!entryError.isEmpty()) {
        qWarning("Two-hop reviewed sessions failed at entry-connect");
        qWarning().noquote() << "Two-hop reviewed SSH category:" << category(entryError);
        if (exitFailureCategory) *exitFailureCategory = category(entryError);
        if (failureIsEntrySide) *failureIsEntrySide = true;
        return {};
    }
    // The exit session rides a forwarding channel of the reviewed entry
    // session: nothing from this client ever reaches the exit node
    // directly. Its host key is still verified end to end, so the entry
    // relays bytes it cannot read or forge.
    const auto exitError = sessions->m_exit.connect(exit, exitPin, &sessions->m_entry);
    if (!exitError.isEmpty()) {
        qWarning("Two-hop reviewed sessions failed at exit-connect-via-entry");
        qWarning().noquote() << "Two-hop reviewed SSH category:" << category(exitError);
        if (exitFailureCategory) *exitFailureCategory = category(exitError);
        return {};
    }
    return sessions;
}

std::optional<TwoHopHealthEndpoint> TwoHopDeploymentCoordinator::preparedExitHealth(
    const TwoHopDeploymentJournal &journal, SecureQSettings &settings)
{
    const auto current = journal.operation();
    TwoHopOperation materialOperation, serviceOperation;
    const auto material = TwoHopSshWorker::pendingExitMaterial(current.topology.id, settings, &materialOperation);
    const auto service = TwoHopSshWorker::pendingExitService(current.topology.id, settings, &serviceOperation);
    const auto receipts = QJsonDocument::fromJson(settings.value(
        "Conf/twoHopExitPreparation/" + current.topology.id).toByteArray()).object();
    if (!material || !service || materialOperation.id != current.id
        || materialOperation.topology.toJson() != current.topology.toJson()
        || materialOperation.toJson() != serviceOperation.toJson() || receipts.size() != 5
        || receipts.value("operation").toObject() != materialOperation.toJson())
        return std::nullopt;
    const auto runtime = service->request().value("runtime").toObject();
    const auto health = runtime.value("health").toObject();
    const auto checked = TwoHopExitServicePlan::create(materialOperation, *material,
        receipts.value("material").toObject(), receipts.value("identity").toObject(), health);
    if (!checked || checked->request() != service->request())
        return std::nullopt;
    TwoHopHealthEndpoint endpoint {current.topology.id, health.value("address").toString(),
        health.value("clientPort").toInt(), QByteArray::fromBase64(runtime.value("publicKey").toString().toLatin1())};
    return endpoint.isValid() ? std::optional<TwoHopHealthEndpoint>(endpoint) : std::nullopt;
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::activateAndImportDevice(TwoHopDeploymentJournal &journal,
    SecureQSettings &settings, TwoHopSshTransport &entry, ImportController &importer)
{
    const auto health = preparedExitHealth(journal, settings);
    if (!health)
        return {ErrorCode::SshInternalError, false, {}};
    const auto topology = journal.operation().topology;
    return activateAndSaveDevice(journal, settings, entry, [&](const QByteArray &snapshot) {
        return importer.saveTwoHopDevice(snapshot, topology, *health);
    });
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::activateAndSaveDevice(TwoHopDeploymentJournal &journal,
    SecureQSettings &settings, TwoHopSshTransport &entry,
    const std::function<ErrorCode(const QByteArray &)> &savePrivate)
{
    const auto failed = [] { return TwoHopWorkerResult {ErrorCode::SshInternalError, false, {}}; };
    auto operation = journal.operation();
    if (!savePrivate || operation.step != TwoHopOperation::Step::Activate)
        return failed();
    const auto prepared = TwoHopSshWorker::pendingEntry(operation.topology.id, settings);
    if (!prepared)
        return failed();
    auto next = operation;
    if (!next.pending && !next.begin())
        return failed();
    const auto activation = TwoHopEntryActivationPlan::create(next, *prepared);
    const auto receipts = QJsonDocument::fromJson(settings.value(
        "Conf/twoHopEntryPreparation/" + operation.topology.id).toByteArray()).object();
    auto prepareOperation = next;
    prepareOperation.step = TwoHopOperation::Step::PrepareEntry;
    prepareOperation.revision -= 2;
    if (!activation || receipts.size() != 4
        || receipts.value("operation").toObject() != prepareOperation.toJson())
        return failed();
    if (!operation.pending && !journal.begin(settings))
        return failed();
    operation = journal.operation();
    if (!stillCurrent(operation, settings)) return failed();
    const auto activated = TwoHopSshWorker::activateEntryPersisted(operation, *activation, settings, entry);
    if (activated.error != ErrorCode::NoError || !activated.complete)
        return activated;
    if (!stillCurrent(operation, settings)) return failed();
    QByteArray snapshot;
    bool exportPending = false;
    auto error = TwoHopSshWorker::fetchDeviceProfile(operation, *activation, activated.receipt,
        receipts.value("material").toObject(), entry, snapshot, &exportPending);
    if (error != ErrorCode::NoError)
        return {error, false, {}};
    if (exportPending)
        return {ErrorCode::NoError, false, {}};
    if (!stillCurrent(operation, settings)) return failed();
    error = savePrivate(snapshot);
    if (error != ErrorCode::NoError)
        return {error, false, {}}; // do not remove the recoverable remote snapshot
    error = TwoHopSshWorker::cleanDeviceProfile(operation, *activation, activated.receipt,
        receipts.value("material").toObject(), snapshot, entry);
    if (error != ErrorCode::NoError)
        return {error, false, {}};
    const auto digest = QString::fromLatin1(QCryptographicHash::hash(
        QJsonDocument(activated.receipt).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
    if (!journal.acknowledge(operation, activation->requestDigest(), digest, settings))
        return failed();
    return activated;
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::verifyClosed(TwoHopDeploymentJournal &journal,
    SecureQSettings &settings, TwoHopSshTransport &entry)
{
    const auto failed = [] { return TwoHopWorkerResult {ErrorCode::SshInternalError, false, {}}; };
    auto operation = journal.operation();
    if (operation.step != TwoHopOperation::Step::Verify)
        return failed();
    const auto plan = TwoHopSshWorker::pendingEntry(operation.topology.id, settings);
    if (!plan)
        return failed();
    if (!operation.pending) {
        if (!journal.begin(settings))
            return failed();
        operation = journal.operation();
    }
    const auto result = TwoHopSshWorker::verifyEntryClosedPersisted(operation, *plan, settings, entry);
    if (result.error != ErrorCode::NoError || !result.complete)
        return result;
    const auto digest = QString::fromLatin1(QCryptographicHash::hash(
        QJsonDocument(result.receipt).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
    if (!journal.acknowledge(operation, result.receipt.value("requestDigest").toString(), digest, settings))
        return failed();
    return result;
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::prepareEntry(TwoHopDeploymentJournal &journal,
    const QJsonObject &protocolSpec, const QJsonObject &network, const QJsonObject &runtime,
    SecureQSettings &settings, TwoHopSshTransport &entry, TwoHopSshTransport &exit,
    const TwoHopProgressFn &progress)
{
    const auto failed = [] { return TwoHopWorkerResult {ErrorCode::SshInternalError, false, {}}; };
    auto operation = journal.operation();
    if (operation.step != TwoHopOperation::Step::PrepareEntry || operation.revision < 2)
        return failed();
    if (!operation.pending) {
        if (!journal.begin(settings))
            return failed();
        operation = journal.operation();
    }
    auto exitOperation = operation;
    exitOperation.step = TwoHopOperation::Step::PrepareExit;
    --exitOperation.revision;
    const auto exitReceipts = QJsonDocument::fromJson(settings.value(
        "Conf/twoHopExitPreparation/" + operation.topology.id).toByteArray()).object();
    TwoHopOperation savedExit;
    const auto exitMaterial = TwoHopSshWorker::pendingExitMaterial(operation.topology.id, settings, &savedExit);
    if (!exitMaterial || savedExit.toJson() != exitOperation.toJson()
        || exitReceipts.size() != 5 || exitReceipts.value("operation").toObject() != exitOperation.toJson())
        return failed();
    TwoHopOperation savedImage;
    if (!stillCurrent(operation, settings)) return failed();
    auto image = TwoHopSshWorker::pendingImage(operation.topology.id, "entry", settings, &savedImage);
    TwoHopWorkerResult built;
    if (image) {
        if (savedImage.toJson() != operation.toJson())
            return failed();
        built = TwoHopSshWorker::pollImage(*image, entry);
        if (built.error != ErrorCode::NoError && built.diagnostic.isEmpty()) {
            // The pending image can predate a completed worker staging: an
            // interrupted upload leaves image_job.py uninstalled, polling
            // then fails without a fixed token and every retry would
            // deadlock on the pending record. Re-enter staging; it resumes
            // the interrupted transfer instead of restarting it.
            built = TwoHopSshWorker::prepareImagePersisted(operation, *image, settings, entry, progress);
        }
    } else {
        image = TwoHopImagePlan::create(operation);
        if (!image)
            return failed();
        built = TwoHopSshWorker::prepareImagePersisted(operation, *image, settings, entry, progress);
    }
    if (built.error != ErrorCode::NoError || !built.complete)
        return built;
    if (!stillCurrent(operation, settings)) return failed();
    const auto material = TwoHopEntryMaterialPlan::create(operation, built.receipt, protocolSpec);
    if (!material)
        return failed();
    const auto generated = TwoHopSshWorker::initializeEntryMaterialPersisted(operation, *material, settings, entry);
    if (generated.error != ErrorCode::NoError || !generated.complete)
        return generated;
    if (!stillCurrent(operation, settings)) return failed();
    auto boundRuntime = runtime;
    boundRuntime.insert("entryImage", built.receipt.value("imageId"));
    boundRuntime.insert("gatewayImage", built.receipt.value("imageId"));
    QByteArray snapshot;
    auto error = TwoHopSshWorker::fetchExitServiceClient(exitOperation, *exitMaterial,
        exitReceipts.value("material").toObject(), exit, snapshot);
    if (error != ErrorCode::NoError)
        return {error, false, {}};
    QJsonObject proxyTargets;
    if (operation.topology.entryProtocol == DockerContainer::SSXray
        || operation.topology.entryProtocol == DockerContainer::Xray) {
        TwoHopOperation savedService;
        const auto service = TwoHopSshWorker::pendingExitService(operation.topology.id, settings, &savedService);
        if (!service || savedService.toJson() != exitOperation.toJson())
            return failed();
        proxyTargets = service->request().value("runtime").toObject().value("health").toObject();
        if (proxyTargets.isEmpty())
            return failed();
    }
    const auto plan = TwoHopSshWorker::entryFromServiceClient(operation, exitOperation, *exitMaterial,
        exitReceipts.value("material").toObject(), snapshot, network, boundRuntime, proxyTargets);
    if (!plan)
        return failed();
    if (!stillCurrent(operation, settings)) return failed();
    const auto result = TwoHopSshWorker::installEntryServicePersisted(operation, *plan, settings, entry, progress);
    if (result.error != ErrorCode::NoError || !result.complete)
        return result;
    const QJsonObject receipts {{"operation", operation.toJson()}, {"image", built.receipt},
        {"material", generated.receipt}, {"service", result.receipt}};
    const auto encoded = QJsonDocument(receipts).toJson(QJsonDocument::Compact);
    const auto key = "Conf/twoHopEntryPreparation/" + operation.topology.id;
    settings.setValue(key, encoded);
    if (!settings.sync() || settings.value(key).toByteArray() != encoded)
        return failed();
    error = TwoHopSshWorker::cleanExitServiceClient(exitOperation, *exitMaterial,
        exitReceipts.value("material").toObject(), snapshot, exit);
    if (error != ErrorCode::NoError)
        return {error, false, {}};
    const auto digest = QString::fromLatin1(QCryptographicHash::hash(encoded, QCryptographicHash::Sha256).toHex());
    if (!journal.acknowledge(operation, plan->requestDigest(), digest, settings))
        return failed();
    return result;
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::prepareExit(TwoHopDeploymentJournal &journal,
    const QJsonObject &protocolSpec, const QJsonObject &health,
    SecureQSettings &settings, TwoHopSshTransport &exit, const TwoHopProgressFn &progress)
{
    const auto failed = [] { return TwoHopWorkerResult {ErrorCode::SshInternalError, false, {}}; };
    auto operation = journal.operation();
    if (operation.step != TwoHopOperation::Step::PrepareExit)
        return failed();
    if (!operation.pending) {
        if (!journal.begin(settings))
            return failed();
        operation = journal.operation();
    }
    TwoHopOperation saved;
    if (!stillCurrent(operation, settings)) return failed();
    auto image = TwoHopSshWorker::pendingImage(operation.topology.id, "exit", settings, &saved);
    TwoHopWorkerResult built;
    if (image) {
        if (saved.toJson() != operation.toJson())
            return failed();
        built = TwoHopSshWorker::pollImage(*image, exit);
        if (built.error != ErrorCode::NoError && built.diagnostic.isEmpty()) {
            // The pending image can predate a completed worker staging: an
            // interrupted upload leaves image_job.py uninstalled, polling
            // then fails without a fixed token and every retry would
            // deadlock on the pending record. Re-enter staging; it resumes
            // the interrupted transfer instead of restarting it.
            built = TwoHopSshWorker::prepareImagePersisted(operation, *image, settings, exit, progress);
        }
    } else {
        image = TwoHopImagePlan::create(operation);
        if (!image)
            return failed();
        built = TwoHopSshWorker::prepareImagePersisted(operation, *image, settings, exit, progress);
    }
    if (built.error != ErrorCode::NoError || !built.complete)
        return built;
    if (!stillCurrent(operation, settings)) return failed();
    const auto identity = TwoHopExitIdentityPlan::create(operation, built.receipt);
    if (!identity)
        return failed();
    const auto initialized = TwoHopSshWorker::initializeExitIdentityPersisted(operation, *identity, settings, exit);
    if (initialized.error != ErrorCode::NoError || !initialized.complete)
        return initialized;
    if (!stillCurrent(operation, settings)) return failed();
    const auto material = TwoHopExitMaterialPlan::create(operation, initialized.receipt, protocolSpec);
    if (!material)
        return failed();
    const auto generated = TwoHopSshWorker::initializeExitMaterialPersisted(operation, *material, settings, exit);
    if (generated.error != ErrorCode::NoError || !generated.complete)
        return generated;
    if (!stillCurrent(operation, settings)) return failed();
    const auto service = TwoHopExitServicePlan::create(operation, *material, generated.receipt,
                                                       initialized.receipt, health);
    if (!service)
        return failed();
    const auto result = TwoHopSshWorker::prepareExitServicePersisted(operation, *service, settings, exit);
    if (result.error != ErrorCode::NoError || !result.complete)
        return result;
    // Public bindings are retained before advancing the parent. No private
    // snapshot/admin/signing keys cross this persistence boundary.
    const QJsonObject receipts {{"operation", operation.toJson()}, {"image", built.receipt},
        {"identity", initialized.receipt}, {"material", generated.receipt}, {"service", result.receipt}};
    const auto encoded = QJsonDocument(receipts).toJson(QJsonDocument::Compact);
    const auto key = "Conf/twoHopExitPreparation/" + operation.topology.id;
    settings.setValue(key, encoded);
    if (!settings.sync() || settings.value(key).toByteArray() != encoded)
        return failed();
    const auto digest = QString::fromLatin1(QCryptographicHash::hash(
        encoded, QCryptographicHash::Sha256).toHex());
    if (!journal.acknowledge(operation, service->requestDigest(), digest, settings))
        return failed();
    return result;
}

TwoHopWorkerResult TwoHopDeploymentCoordinator::removeNext(TwoHopDeploymentJournal &journal,
    SecureQSettings &settings, TwoHopSshTransport &entry, TwoHopSshTransport &exit,
    const TwoHopProgressFn &progress)
{
    const auto failed = [](const char *stage = "validation") {
        qWarning("Two-hop removal coordinator failed at %s", stage);
        return TwoHopWorkerResult {ErrorCode::SshInternalError, false, {}};
    };
    auto operation = journal.operation();
    if (operation.step != TwoHopOperation::Step::RemoveEntry
        && operation.step != TwoHopOperation::Step::RemoveExit)
        return failed();
    const bool entryRole = operation.step == TwoHopOperation::Step::RemoveEntry;
    if (journal.interruptedOperation()) {
        if (!operation.pending) {
            if (!journal.begin(settings)) return failed("durable-rollback-transition");
            operation = journal.operation();
        }
        auto result = TwoHopSshWorker::rollbackPartialRolePersisted(operation, settings, entryRole ? entry : exit, progress);
        if (result.error == ErrorCode::NoError && result.complete) {
            const auto bundle = TwoHopWorkerBundle::packaged();
            if (!bundle) return failed();
            const auto cleanup = bundle->cleanRoleTransfers(operation.topology.id,
                entryRole ? "entry" : "exit", settings, entryRole ? entry : exit);
            if (cleanup != ErrorCode::NoError) return {cleanup, false, {}};
            if (entryRole) {
                const auto users = TwoHopSshWorker::cleanEntryUserTransfersPersisted(operation.topology.id, settings, entry);
                if (users != ErrorCode::NoError) return {users, false, {}};
            }
            const auto digest = QString::fromLatin1(QCryptographicHash::hash(
                QJsonDocument(result.receipt).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
            if (!journal.acknowledge(operation, result.receipt.value("requestDigest").toString(), digest, settings))
                return failed("rollback-acknowledgement");
            if (journal.operation().step == TwoHopOperation::Step::Removed && !retireRemovedPrivateState(journal, settings))
                return failed();
            return result;
        }
        if (result.diagnostic != QStringLiteral("two_hop_rollback_plans_stale"))
            return result;
        // Stale role plans from an older build: retire them locally and fall
        // through to the absence path below - with no parent plans left it
        // verifies the reviewed host directly instead of dead-ending.
        if (!retireStaleRoleRecords(operation.topology.id, entryRole ? "entry" : "exit", settings))
            return failed("stale-role-retire");
    }
    const auto parentKey = (entryRole ? "Conf/twoHopPendingEntry/" : "Conf/twoHopPendingExitService/")
        + operation.topology.id;
    if (!settings.value(parentKey).isValid()) {
        // No service plan was ever journaled. Require an actual reviewed-host
        // proof that the role has no service, containers or private state.
        if (!operation.pending) {
            if (!journal.begin(settings)) return failed();
            operation = journal.operation();
        }
        const auto bundle = TwoHopWorkerBundle::packaged();
        if (!bundle) return failed();
        const auto cleanup = bundle->cleanRoleTransfers(operation.topology.id,
            entryRole ? "entry" : "exit", settings, entryRole ? entry : exit);
        if (cleanup != ErrorCode::NoError) return {cleanup, false, {}};
        if (entryRole) {
            const auto users = TwoHopSshWorker::cleanEntryUserTransfersPersisted(operation.topology.id, settings, entry);
            if (users != ErrorCode::NoError) return {users, false, {}};
        }
        auto result = TwoHopSshWorker::verifyUnpreparedRoleAbsentPersisted(
            operation, settings, entryRole ? entry : exit);
        if (result.error != ErrorCode::NoError || !result.complete) return result;
        const auto digest = QString::fromLatin1(QCryptographicHash::hash(
            QJsonDocument(result.receipt).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
        if (!journal.acknowledge(operation, result.receipt.value("requestDigest").toString(), digest, settings))
            return failed();
        if (journal.operation().step == TwoHopOperation::Step::Removed && !retireRemovedPrivateState(journal, settings))
            return failed();
        return result;
    }
    // Reconstruct against durable original plans before persisting a transition.
    const auto makePlan = [&](const TwoHopOperation &op) -> std::optional<TwoHopServiceRemovalPlan> {
        if (op.step == TwoHopOperation::Step::RemoveEntry) {
            const auto parent = TwoHopSshWorker::pendingEntry(op.topology.id, settings);
            return parent ? TwoHopServiceRemovalPlan::create(op, *parent) : std::nullopt;
        }
        const auto parent = TwoHopSshWorker::pendingExitService(op.topology.id, settings);
        return parent ? TwoHopServiceRemovalPlan::create(op, *parent) : std::nullopt;
    };
    if (!operation.pending) {
        auto next = operation;
        if (!next.begin()) return failed("begin-transition");
        if (!makePlan(next)) return failed("original-plan");
        if (!journal.begin(settings)) return failed("durable-transition");
        operation = journal.operation();
    }
    const auto plan = makePlan(operation);
    if (!plan)
        return failed("pending-original-plan");
    auto result = TwoHopSshWorker::removeServicePersisted(operation, *plan, settings,
        plan->isEntry() ? entry : exit);
    if (result.error != ErrorCode::NoError || !result.complete)
        return result;
    const auto bundle = TwoHopWorkerBundle::packaged();
    if (!bundle) return failed();
    const auto cleanup = bundle->cleanRoleTransfers(operation.topology.id,
        entryRole ? "entry" : "exit", settings, entryRole ? entry : exit);
    if (cleanup != ErrorCode::NoError) return {cleanup, false, {}};
    if (entryRole) {
        const auto users = TwoHopSshWorker::cleanEntryUserTransfersPersisted(operation.topology.id, settings, entry);
        if (users != ErrorCode::NoError) return {users, false, {}};
    }
    const auto digest = QString::fromLatin1(QCryptographicHash::hash(
        QJsonDocument(result.receipt).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256).toHex());
    if (!journal.acknowledge(operation, plan->requestDigest(), digest, settings))
        return failed(); // exact remote replay remains safe after local sync failure
    if (journal.operation().step == TwoHopOperation::Step::Removed && !retireRemovedPrivateState(journal, settings))
        return failed();
    return result;
}
}
