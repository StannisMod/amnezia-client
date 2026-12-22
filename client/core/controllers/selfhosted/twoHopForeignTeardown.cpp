#include "twoHopForeignTeardown.h"
#include "secureQSettings.h"

#include <QCryptographicHash>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QUuid>

namespace amnezia {
namespace {
QString quote(QString value) { return "'" + value.replace("'", "'\\''") + "'"; }
QString privileged(const QString &command)
{
    return "if [ \"$(/usr/bin/id -u)\" = 0 ]; then exec " + command
        + "; else exec sudo -n " + command + "; fi";
}
QString digest(const QByteArray &bytes)
{
    return QString::fromLatin1(QCryptographicHash::hash(bytes, QCryptographicHash::Sha256).toHex());
}
// The recipe's only variable is the target list. A strict UUID round-trip
// (the same check the preflight report parser applies) means the substituted
// text can never smuggle shell syntax into the generated recipe.
bool validTarget(const QString &value)
{
    return value.size() == 36 && QUuid::fromString(value).toString(QUuid::WithoutBraces) == value;
}
QStringList sanitized(const QStringList &targets)
{
    QStringList result;
    for (const auto &target : targets) {
        if (!validTarget(target) || result.contains(target))
            return {};
        result.append(target);
    }
    return result;
}
}

TwoHopWorkerResult TwoHopForeignTeardown::ensure(const TwoHopOperation &operation, const QString &role,
    const QStringList &targets, SecureQSettings &settings, TwoHopSshTransport &transport, bool retryFailed)
{
    const auto failed = [] { return TwoHopWorkerResult {ErrorCode::SshInternalError, false, {}}; };
    if (!operation.isValid() || !operation.pending || operation.step != TwoHopOperation::Step::Preflight
        || (role != "entry" && role != "exit"))
        return failed();
    // Empty targets mean "no replace requested": a no-op success so the
    // coordinator can call ensure unconditionally on the preflight path.
    if (targets.isEmpty())
        return {ErrorCode::NoError, true, {{"version", 1}, {"pairId", operation.topology.id},
            {"role", role}, {"requestDigest", QString()}, {"complete", true}}};
    const auto list = sanitized(targets);
    // A non-empty but invalid list is a bug, not a request: refuse loudly
    // instead of silently skipping the teardown.
    if (list.isEmpty() || list.size() > 8)
        return failed();
    QFile source(":/server_scripts/two_hop_foreign_teardown.sh");
    if (!source.open(QIODevice::ReadOnly))
        return failed();
    auto recipe = source.readAll();
    if (recipe.isEmpty() || recipe.size() > 32768)
        return failed();
    const auto marker = QByteArrayLiteral("AMNEZIA_TWO_HOP_FOREIGN_TARGETS");
    if (recipe.count(marker) != 1)
        return failed();
    recipe.replace(marker, list.join(QLatin1Char(' ')).toLatin1());
    const QJsonObject request {{"version", 1}, {"operation", operation.toJson()},
        {"role", role}, {"targets", QJsonArray::fromStringList(list)},
        {"sourceDigest", digest(recipe)}};
    const auto encoded = QJsonDocument(request).toJson(QJsonDocument::Compact);
    // One durable record per request binding: a later, different enumeration
    // gets its own record and unit instead of silently rewriting a running
    // one; a replay of the same request always finds its own record.
    const auto binding = digest(encoded);
    const auto key = "Conf/twoHopForeignReplace/" + operation.topology.id + "/" + role + "/" + binding;
    const auto previous = settings.value(key);
    if (!previous.isValid() || previous.toByteArray() != encoded) {
        settings.setValue(key, encoded);
        if (!settings.sync() || settings.value(key).toByteArray() != encoded)
            return failed();
    }
    const auto unit = "amnezia-two-hop-foreign-" + binding + ".service";
    const auto description = "amnezia-two-hop-foreign-teardown:" + binding;
    const QString execution = "/bin/echo \"$AMNEZIA_RECIPE\" | /usr/bin/base64 -d | /bin/sh";
    const auto environment = "AMNEZIA_RECIPE=" + QString::fromLatin1(recipe.toBase64());
    QByteArray output;
    const auto error = transport.runPublicCommand(privileged("/usr/bin/systemctl show " + quote(unit)
        + " --property=LoadState,ActiveState,SubState,Result,Description,Environment,ExecStart,User,Group,"
          "CPUQuotaPerSecUSec,MemoryMax,MemorySwapMax,TimeoutStartUSec,RemainAfterExit,ExecMainStatus"), output);
    if (error != ErrorCode::NoError)
        return {error, false, {}};
    if (output.size() > 65536)
        return failed();
    QMap<QString, QString> fields;
    for (const auto &line : QString::fromUtf8(output).split('\n', Qt::SkipEmptyParts)) {
        const auto index = line.indexOf('=');
        if (index < 1 || fields.contains(line.left(index)))
            return failed();
        fields.insert(line.left(index), line.mid(index + 1));
    }
    if (fields.value("LoadState") != "not-found") {
        const auto exec = fields.value("ExecStart");
        auto serializedExecution = execution;
        serializedExecution.replace("$", "$$");
        const auto prefix = "{ path=/bin/sh ; argv[]=/bin/sh -c " + serializedExecution + " ; ignore_errors=no ;";
        const auto literalPrefix = "{ path=/bin/sh ; argv[]=/bin/sh -c " + execution + " ; ignore_errors=no ;";
        if (fields.size() != 15 || fields.value("LoadState") != "loaded"
            || fields.value("Description") != description || fields.value("Environment") != environment
            || (!exec.startsWith(prefix) && !exec.startsWith(literalPrefix)) || !exec.endsWith("}")
            || exec.count("argv[]=") != 1 || exec.count("path=") != 1
            || fields.value("User") != "root" || fields.value("Group") != "root"
            || fields.value("CPUQuotaPerSecUSec") != "2s" || fields.value("MemoryMax") != "4294967296"
            || fields.value("MemorySwapMax") != "0" || fields.value("TimeoutStartUSec") != "5min"
            || fields.value("RemainAfterExit") != "yes")
            return failed();
        if (fields.value("ActiveState") == "active" && fields.value("SubState") == "exited"
            && fields.value("Result") == "success" && fields.value("ExecMainStatus") == "0")
            return {ErrorCode::NoError, true, {{"version", 1}, {"pairId", operation.topology.id},
                {"role", role}, {"requestDigest", binding}, {"complete", true}}};
        if (fields.value("ActiveState") == "activating")
            return {ErrorCode::NoError, false, {}};
        if (fields.value("ActiveState") != "failed" || !retryFailed)
            return failed();
        const auto restarted = transport.runPublicCommand(
            privileged("/usr/bin/systemctl restart " + quote(unit) + " --no-block"), output);
        return {restarted, false, {}};
    }
    const QString command = "/usr/bin/systemd-run --quiet --no-block --unit=" + quote(unit)
        + " --property=" + quote("Description=" + description)
        + " --property=Type=oneshot --property=RemainAfterExit=yes --property=User=root --property=Group=root"
          " --property=CPUQuota=200% --property=MemoryMax=4294967296 --property=MemorySwapMax=0"
          " --property=TimeoutStartSec=300 --property=StandardOutput=null --property=StandardError=journal"
        + " --property=" + quote("Environment=" + environment)
        + " /bin/sh -c " + quote(execution);
    const auto started = transport.runPublicCommand(privileged(command), output);
    return {started, false, {}};
}
}
