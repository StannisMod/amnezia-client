#include <QSignalSpy>
#include <QtTest>
#include <QElapsedTimer>
#include <QNetworkInterface>
#include <QNetworkProxy>
#include <QTcpSocket>
#include <QRemoteObjectHost>
#include <QRemoteObjectNode>
#include <QTemporaryDir>
#include "core/models/selfhosted/twoHopConnectionCheck.h"

#include "../../ipc/ipcserverprocess.h"
#include "core/protocols/openVpnProtocol.h"

class OpenVpnTunnelProbeTest : public QObject
{
    Q_OBJECT
private slots:
    void nativeRoutingAdmission()
    {
        const QByteArray profile = R"({"protocol":"openvpn","dns1":"10.202.0.1","sing_box_routing":{"version":2,"default":"direct","rules":[]}})";
        IpcServerProcess process;
        QVERIFY(!process.configureOpenVpnRouting(profile));
        process.setProgram(amnezia::PermittedProcess::OpenVPN);
        QVERIFY(!process.configureOpenVpnRouting(profile)); // no service handlers
        int starts = 0;
        process.setNativeRoutingHandlers([&](QProcess *, const QJsonObject &) {
            ++starts;
            return true;
        }, [](QProcess *) { return true; });
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
        QVERIFY(process.configureOpenVpnRouting(profile));
        QVERIFY(!process.configureOpenVpnRouting(R"({"protocol":"openvpn","native_owner_pid":123,"sing_box_routing":{}})"));
        QVERIFY(!process.configureOpenVpnRouting(R"({"protocol":"wireguard","sing_box_routing":{}})"));
        QVERIFY(!process.configureOpenVpnRouting(R"({"protocol":"openvpn","openvpn_config_data":{},"sing_box_routing":{}})"));
#else
        QVERIFY(!process.configureOpenVpnRouting(profile));
#endif
        QVERIFY(!process.startOpenVpnRouting()); // not a running protected owner
        QCOMPARE(starts, 0);
    }

    void realOwnedTunnelAndNoDirectFallback()
    {
        const auto config = qEnvironmentVariable("AMNEZIA_OPENVPN_PROBE_TEST_CONFIG");
        if (config.isEmpty())
            QSKIP("opt-in isolated real OpenVPN fixture");
        QVERIFY(qEnvironmentVariable("AMNEZIA_DISPOSABLE_NETWORK_TEST") == "1");
        amnezia::TwoHopHealthEndpoint endpoint {
            "11223344-5566-7788-9900-aabbccddeeff", "10.202.0.1", 18081,
            QByteArray::fromBase64(qgetenv("AMNEZIA_OPENVPN_PROBE_TEST_PIN"))
        };
        QVERIFY(endpoint.isValid());
        IpcServerProcess process;
        process.setProgram(amnezia::PermittedProcess::OpenVPN);
        process.setArguments({"--config", config});
        process.start();
        QVERIFY(process.waitForStarted(1000));
        const auto ready = [] {
            const auto iface = QNetworkInterface::interfaceFromName("probe0");
            for (const auto &entry : iface.addressEntries())
                if (entry.ip() == QHostAddress("10.201.0.2"))
                    return true;
            return false;
        };
        QTRY_VERIFY_WITH_TIMEOUT(ready(), 15000);
        QTemporaryDir ipcDirectory;
        QVERIFY(ipcDirectory.isValid());
        const QUrl ipcUrl("local:" + ipcDirectory.path() + "/probe");
        QRemoteObjectHost host(ipcUrl);
        QVERIFY(host.enableRemoting(&process, "OpenVpnProbeTest"));
        QRemoteObjectNode node;
        QVERIFY(node.connectToNode(ipcUrl));
        QScopedPointer<IpcProcessInterfaceReplica> replica(
            node.acquire<IpcProcessInterfaceReplica>("OpenVpnProbeTest"));
        QVERIFY(replica->waitForSource(2000));
        QSignalSpy result(replica.data(), &IpcProcessInterfaceReplica::openVpnHealthFinished);
        amnezia::TwoHopConnectionCheck gate;
        QElapsedTimer clock;
        clock.start();
        QVERIFY(gate.start(endpoint, clock.elapsed()));
        gate.transportReady(clock.elapsed());
        const auto probe = gate.poll(clock.elapsed());
        QVERIFY(probe);
        replica->probeOpenVpnHealth(probe->generation, probe->id, endpoint.address, endpoint.port, probe->packet);
        QTRY_COMPARE_WITH_TIMEOUT(result.size(), 1, 2000);
        const auto response = result.takeFirst();
        QVERIFY(gate.receive(response[0].toULongLong(), response[1].toULongLong(),
                             response[2].toByteArray(), clock.elapsed()));
        QVERIFY(gate.connected(clock.elapsed()));

        // Replace only the test health route with a working underlay route.
        // A valid signed reply is deliberately available DIRECT: the owned
        // tunnel probe must still fail rather than silently selecting that path.
        QCOMPARE(QProcess::execute("ip", {"route", "replace", "10.202.0.1/32",
                                         "via", "192.0.2.100", "dev", "eth0"}), 0);
        QTcpSocket direct;
        direct.setProxy(QNetworkProxy::NoProxy);
        direct.connectToHost(QHostAddress(endpoint.address), endpoint.port);
        QVERIFY(direct.waitForConnected(1000));
        QCOMPARE(direct.write(probe->packet), qint64(36));
        QVERIFY(direct.waitForBytesWritten(1000));
        QByteArray directPacket;
        while (directPacket.size() < 101 && direct.waitForReadyRead(1000))
            directPacket += direct.readAll();
        QCOMPARE(directPacket.size(), 101);
        QCOMPARE(QProcess::execute("ip", {"link", "set", "probe0", "down"}), 0);
        replica->probeOpenVpnHealth(17, 19, endpoint.address, endpoint.port, probe->packet);
        QTRY_COMPARE_WITH_TIMEOUT(result.size(), 1, 2000);
        QVERIFY(result.takeFirst()[2].toByteArray().isEmpty());
        process.terminate();
        QVERIFY(process.waitForFinished(5000));
        replica->probeOpenVpnHealth(23, 29, endpoint.address, endpoint.port, probe->packet);
        QTRY_COMPARE_WITH_TIMEOUT(result.size(), 1, 2000);
        QVERIFY(result.takeFirst()[2].toByteArray().isEmpty());
    }

    void serviceRejectsMissingOwnedProcess()
    {
        IpcServerProcess process;
        QSignalSpy result(&process, &IpcServerProcess::openVpnHealthFinished);
        for (const auto program : {amnezia::PermittedProcess::OpenVPN, amnezia::PermittedProcess::CertUtil}) {
            process.setProgram(program);
            process.probeOpenVpnHealth(7, 9, "10.202.0.1", 18081, "AMZC" + QByteArray(32, 'n'));
            QCOMPARE(result.size(), 1);
            const auto reply = result.takeFirst();
            QCOMPARE(reply[0].toULongLong(), quint64(7));
            QCOMPARE(reply[1].toULongLong(), quint64(9));
            QVERIFY(reply[2].toByteArray().isEmpty());
        }
    }

    void clientRejectsProbeWithoutOwnedServiceProcess()
    {
        OpenVpnProtocol protocol(QJsonObject {});
        QSignalSpy result(&protocol, &VpnProtocol::tunnelHealthProbeFinished);
        protocol.requestTunnelHealthProbe(11, 13, QHostAddress("10.202.0.1"), 18081,
                                         "AMZC" + QByteArray(32, 'n'));
        QCOMPARE(result.size(), 1);
        const auto reply = result.takeFirst();
        QCOMPARE(reply[0].toULongLong(), quint64(11));
        QCOMPARE(reply[1].toULongLong(), quint64(13));
        QVERIFY(reply[2].toByteArray().isEmpty());
    }
};

QTEST_GUILESS_MAIN(OpenVpnTunnelProbeTest)
#include "testOpenVpnTunnelProbe.moc"
