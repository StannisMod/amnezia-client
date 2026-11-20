#include <QJsonDocument>
#include <QTest>
#include <QUuid>
#include <limits>

#include "core/models/selfhosted/twoHopConfig.h"

using namespace amnezia;

class TestTwoHopConfig : public QObject
{
    Q_OBJECT

    static TwoHopConfig topology()
    {
        TwoHopConfig config;
        config.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
        config.entryServerId = QStringLiteral("entry");
        config.exitServerId = QStringLiteral("exit");
        config.entryProtocol = DockerContainer::Awg2;
        config.exitProtocol = DockerContainer::Xray;
        return config;
    }

    static TwoHopOperation operation()
    {
        TwoHopOperation op;
        op.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
        op.topology = topology();
        return op;
    }

private slots:
    void protocolMatrix()
    {
        const auto protocols = TwoHopConfig::protocols();
        QCOMPARE(protocols.size(), 6);
        for (const auto &entry : protocols) {
            for (const auto &exit : protocols) {
                auto config = topology();
                config.entryProtocol = entry.container;
                config.exitProtocol = exit.container;
                QVERIFY(config.isValid());
                const auto restored = TwoHopConfig::fromJson(config.toJson());
                QVERIFY(restored.has_value());
                QCOMPARE(restored->entryProtocol, entry.container);
                QCOMPARE(restored->exitProtocol, exit.container);
                QCOMPARE(restored->toJson(), config.toJson());
            }
        }
        for (const auto unsupported : {DockerContainer::None, DockerContainer::Ipsec,
                                      DockerContainer::Cloak, DockerContainer::ShadowSocks,
                                      DockerContainer::Dns, DockerContainer::Socks5Proxy,
                                      DockerContainer::MtProxy, DockerContainer::Telemt,
                                      DockerContainer::TProxy, DockerContainer::Sftp,
                                      DockerContainer::TorWebSite}) {
            QVERIFY(!TwoHopConfig::supports(unsupported));
            auto config = topology();
            config.entryProtocol = unsupported;
            QVERIFY(!config.isValid());
            config = topology();
            config.exitProtocol = unsupported;
            QVERIFY(!config.isValid());
        }
    }

    void invalidTopology()
    {
        auto config = topology();
        config.exitServerId = config.entryServerId;
        QVERIFY(!config.isValid());
        config = topology();
        config.id = QStringLiteral("../other");
        QVERIFY(!config.isValid());
        config = topology();
        config.entryServerId = QStringLiteral(" ");
        QVERIFY(!config.isValid());
        config = topology();
        config.exitProtocol = static_cast<DockerContainer>(9999);
        QVERIFY(!config.isValid());
    }

    void rejectsUnsafeAndUnknownPolicy()
    {
        const auto original = topology().toJson();
        for (const auto &key : original.keys()) {
            auto json = original;
            json.remove(key);
            QVERIFY2(!TwoHopConfig::fromJson(json), qPrintable(key));
        }
        for (const auto &change : QList<QPair<QString, QJsonValue>> {
                 {"version", 2}, {"version", 1.5}, {"version", "1"},
                 {"failClosed", false}, {"failClosed", "true"},
                 {"dnsPath", "entry"}, {"ipv6Policy", "direct"},
                 {"exitProtocol", "amnezia-ipsec"}, {"entryProtocol", "unknown"}}) {
            auto json = original;
            json[change.first] = change.second;
            QVERIFY(!TwoHopConfig::fromJson(json));
        }
        auto json = original;
        json["password"] = "must-not-be-here";
        QVERIFY(!TwoHopConfig::fromJson(json));
    }

    void deploymentRequiresAllReceipts()
    {
        auto op = operation();
        for (const auto step : {TwoHopOperation::Step::Preflight,
                               TwoHopOperation::Step::PrepareExit,
                               TwoHopOperation::Step::PrepareEntry,
                               TwoHopOperation::Step::Verify,
                               TwoHopOperation::Step::Activate}) {
            QCOMPARE(op.step, step);
            QVERIFY(!op.canIssueProfiles());
            QVERIFY(!op.acknowledge(op.id, step, op.revision));
            QVERIFY(op.begin());
            QVERIFY(!op.begin());
            QVERIFY(!op.canIssueProfiles());
            QVERIFY(!op.requestRemoval());
            const auto saved = TwoHopOperation::fromJson(op.toJson());
            QVERIFY(saved);
            QCOMPARE(saved->toJson(), op.toJson());
            op = *saved; // Simulate restarting with a lost SSH reply.
            QVERIFY(!op.begin());
            QVERIFY(!op.acknowledge("wrong", step, op.revision));
            QVERIFY(!op.acknowledge(op.id, step, op.revision - 1));
            QVERIFY(op.acknowledge(op.id, step, op.revision));
            QVERIFY(!op.acknowledge(op.id, step, op.revision));
        }
        QVERIFY(op.canIssueProfiles());
        QVERIFY(!op.begin());
    }

    void removalOrdersEntryBeforeExit()
    {
        for (const auto initial : {TwoHopOperation::Step::Preflight,
                                  TwoHopOperation::Step::PrepareExit,
                                  TwoHopOperation::Step::PrepareEntry,
                                  TwoHopOperation::Step::Verify,
                                  TwoHopOperation::Step::Activate,
                                  TwoHopOperation::Step::Complete}) {
            auto op = operation();
            op.step = initial;
            QVERIFY(op.requestRemoval());
            QVERIFY(!op.canIssueProfiles());
            QCOMPARE(op.step, TwoHopOperation::Step::RemoveEntry);
            QVERIFY(!op.requestRemoval());
            QVERIFY(op.begin());
            QVERIFY(!op.acknowledge(op.id, TwoHopOperation::Step::RemoveExit, op.revision));
            QVERIFY(op.acknowledge(op.id, TwoHopOperation::Step::RemoveEntry, op.revision));
            QCOMPARE(op.step, TwoHopOperation::Step::RemoveExit);
            QVERIFY(op.begin());
            QVERIFY(op.acknowledge(op.id, TwoHopOperation::Step::RemoveExit, op.revision));
            QCOMPARE(op.step, TwoHopOperation::Step::Removed);
            QVERIFY(!op.begin());
            QVERIFY(!op.requestRemoval());
            QVERIFY(!op.canIssueProfiles());
        }
    }

    void invalidJournals()
    {
        const auto original = operation().toJson();
        for (const auto &key : original.keys()) {
            auto json = original;
            json.remove(key);
            QVERIFY(!TwoHopOperation::fromJson(json));
        }
        for (const auto &change : QList<QPair<QString, QJsonValue>> {
                 {"version", 2}, {"version", 1.5}, {"step", "guess-success"},
                 {"pending", "false"}, {"revision", 1},
                 {"revision", "-1"}, {"revision", "01"},
                 {"revision", "1\n"}, {"revision", " 1"},
                 {"revision", "18446744073709551615"},
                 {"revision", "18446744073709551616"}}) {
            auto json = original;
            json[change.first] = change.second;
            QVERIFY(!TwoHopOperation::fromJson(json));
        }
        for (const auto &step : {"complete", "removed"}) {
            auto json = original;
            json["step"] = step;
            json["pending"] = true;
            QVERIFY(!TwoHopOperation::fromJson(json));
        }
        auto op = operation();
        op.revision = std::numeric_limits<quint64>::max() - 1;
        QVERIFY(!op.begin());
        const auto restored = TwoHopOperation::fromJson(op.toJson());
        QVERIFY(restored);
        QCOMPARE(restored->revision, op.revision);
    }
};

QTEST_GUILESS_MAIN(TestTwoHopConfig)
#include "testTwoHopConfig.moc"
