#include <QSignalSpy>
#include <QTest>
#include <memory>
#include <openssl/evp.h>
#include <QLocalServer>
#include <QLocalSocket>
#include <QTemporaryDir>

#include "vpnConnection.h"
#include "core/models/protocols/awgProtocolConfig.h"
#include "core/protocols/wireGuardProtocol.h"
#include "mozilla/localsocketcontroller.h"

using namespace amnezia;

class HealthTestProtocol final : public VpnProtocol
{
public:
    HealthTestProtocol() : VpnProtocol(QJsonObject{}) {}
    bool capable = true;
    int probes = 0;
    int stops = 0;
    quint64 generation = 0;
    quint64 requestId = 0;
    QByteArray request;
    bool supportsTunnelHealthProbe() const override { return capable; }
    ErrorCode start() override { setConnectionState(Vpn::Connected); return ErrorCode::NoError; }
    void stop() override { ++stops; setConnectionState(Vpn::Disconnecting); }
    void acknowledgeStop() { setConnectionState(Vpn::Disconnected); }
    void requestTunnelHealthProbe(quint64 nextGeneration, quint64 nextRequest,
                                  const QHostAddress &, quint16, const QByteArray &packet) override
    {
        ++probes;
        generation = nextGeneration;
        requestId = nextRequest;
        request = packet;
    }
};

class HealthTestConnection final : public VpnConnection
{
public:
    HealthTestConnection() : VpnConnection(nullptr, nullptr) {}
    bool install(const QSharedPointer<HealthTestProtocol> &protocol, const QJsonObject &configuration)
    {
        m_vpnProtocol = protocol;
        createProtocolConnections();
        const bool valid = beginTwoHopCheck(configuration, DockerContainer::Xray);
        if (valid) {
            evaluateTwoHopProbeSupport();
            setConnectionState(Vpn::Connecting);
        }
        return valid;
    }
};

class TestTwoHopVpnConnection : public QObject
{
    Q_OBJECT
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

    static Key signingKey()
    {
        const QByteArray seed(32, '\x37');
        return Key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
            reinterpret_cast<const unsigned char *>(seed.constData()), seed.size()), EVP_PKEY_free);
    }

    static TwoHopHealthEndpoint endpoint()
    {
        auto key = signingKey();
        TwoHopHealthEndpoint result;
        result.pairId = QStringLiteral("11223344-5566-7788-9900-aabbccddeeff");
        result.address = QStringLiteral("172.30.255.1");
        result.port = 62001;
        result.publicKey.resize(32);
        size_t size = result.publicKey.size();
        if (!key || EVP_PKEY_get_raw_public_key(key.get(),
                reinterpret_cast<unsigned char *>(result.publicKey.data()), &size) != 1)
            qFatal("test key failed");
        return result;
    }

    static void respond(const QSharedPointer<HealthTestProtocol> &protocol)
    {
        auto key = signingKey();
        Context context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        const auto nonce = protocol->request.mid(4);
        const auto message = TwoHopConnectionCheck::signedMessage(endpoint().pairId, nonce, true);
        QByteArray signature(64, '\0');
        size_t size = signature.size();
        if (!key || !context || EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) != 1
            || EVP_DigestSign(context.get(), reinterpret_cast<unsigned char *>(signature.data()), &size,
                              reinterpret_cast<const unsigned char *>(message.constData()), message.size()) != 1)
            qFatal("test signature failed");
        emit protocol->tunnelHealthProbeFinished(protocol->generation, protocol->requestId,
                                                  QByteArray("AMZC") + nonce + '\1' + signature);
    }

private slots:
    void routedLiteralWireguardStopRequiresPrivilegedAcknowledgement()
    {
        QTemporaryDir directory;
        QLocalServer server;
        const auto path = directory.filePath("routed-stop.sock");
        QVERIFY(server.listen(path));
        auto *controller = new LocalSocketController(path);
        WireguardProtocol protocol(QJsonObject{{"sing_box_routing", QJsonObject{{"version", 2}}}},
                                   nullptr, controller);
        QTRY_VERIFY(server.hasPendingConnections());
        QScopedPointer<QLocalSocket> service(server.nextPendingConnection());
        QTRY_VERIFY(service->canReadLine());
        service->readLine();
        service->write("{\"type\":\"status\",\"connected\":false}\n");
        service->flush();
        QTest::qWait(30);
        QSignalSpy errors(&protocol, &VpnProtocol::protocolError);
        protocol.m_endpointSession.timing.cleanupMs = 500; // accelerated test-only timeout
        protocol.stop();
        QCOMPARE(protocol.connectionState(), Vpn::Disconnecting);
        // The session cancels any pending lookup before requesting teardown.
        // QTRY_* re-evaluates its expression, so drain with an explicit deadline.
        QJsonObject request;
        QElapsedTimer deadline;
        deadline.start();
        while (deadline.elapsed() < 5000 && request.isEmpty()) {
            while (service->canReadLine()) {
                const auto row = QJsonDocument::fromJson(service->readLine()).object();
                if (row.value("type").toString() == "cancel_endpoint_lookup") continue;
                request = row;
                break;
            }
            if (request.isEmpty()) QTest::qWait(10);
        }
        QCOMPARE(request.value("type").toString(), "deactivate");
        QVERIFY(request.value("request_ack").toBool());
        service->write("{\"type\":\"disconnected\"}\n");
        service->flush();
        QTest::qWait(30);
        QCOMPARE(protocol.connectionState(), Vpn::Disconnecting);
        // A restart request queues behind the outstanding privileged ack.
        QCOMPARE(protocol.start(), ErrorCode::NoError);
        QCOMPARE(protocol.connectionState(), Vpn::Disconnecting);
        QTRY_COMPARE_WITH_TIMEOUT(errors.count(), 1, 2000);
        QVERIFY(protocol.connectionState() != Vpn::Disconnected);
        service->write("{\"type\":\"deactivated\"}\n");
        service->flush();
        QTRY_COMPARE(protocol.connectionState(), Vpn::Disconnected);
    }

    void verificationTimeoutRetainsCaptureUntilExplicitDisconnect()
    {
        HealthTestConnection connection;
        auto protocol = QSharedPointer<HealthTestProtocol>::create();
        QSignalSpy errors(&connection, &VpnConnection::vpnProtocolError);
        QVERIFY(connection.install(protocol, {{TwoHopHealthEndpoint::metadataKey, endpoint().toJson()}}));
        protocol->start();
        QTRY_COMPARE_WITH_TIMEOUT(connection.connectionState(), Vpn::Error, 20000);
        QCOMPARE(errors.size(), 1);
        QCOMPARE(protocol->stops, 0);
        protocol->setConnectionState(Vpn::Connected);
        respond(protocol);
        QCOMPARE(connection.connectionState(), Vpn::Error);
        connection.disconnectFromVpn();
        QCOMPARE(protocol->stops, 1);
        protocol->acknowledgeStop();
        QCOMPARE(connection.connectionState(), Vpn::Disconnected);
    }

    void connectedRequiresSignedExitAndCancellationCannotReopenIt()
    {
        HealthTestConnection connection;
        auto protocol = QSharedPointer<HealthTestProtocol>::create();
        QSignalSpy states(&connection, &VpnConnection::connectionStateChanged);
        QVERIFY(connection.install(protocol, {{TwoHopHealthEndpoint::metadataKey, endpoint().toJson()}}));
        protocol->start();
        QCOMPARE(protocol->probes, 1);
        QCOMPARE(connection.connectionState(), Vpn::Connecting);
        for (const auto &arguments : states)
            QVERIFY(arguments.first().value<Vpn::ConnectionState>() != Vpn::Connected);
        emit protocol->tunnelHealthProbeFinished(protocol->generation, protocol->requestId, QByteArray(101, '\0'));
        QCOMPARE(connection.connectionState(), Vpn::Connecting);
        respond(protocol);
        QCOMPARE(connection.connectionState(), Vpn::Connected);
        connection.disconnectFromVpn();
        QCOMPARE(connection.connectionState(), Vpn::Disconnecting);
        respond(protocol);
        protocol->setConnectionState(Vpn::Connected); // Late backend notification.
        QCOMPARE(connection.connectionState(), Vpn::Disconnecting);
        protocol->acknowledgeStop();
        QCOMPARE(connection.connectionState(), Vpn::Disconnected);
        QCoreApplication::processEvents();
    }

    void explicitStopRejectsLateRecoveryStatesAndAcceptsTeardown()
    {
        HealthTestConnection connection;
        auto protocol = QSharedPointer<HealthTestProtocol>::create();
        QVERIFY(connection.install(protocol, {{TwoHopHealthEndpoint::metadataKey, endpoint().toJson()}}));
        protocol->start();
        respond(protocol);
        protocol->setConnectionState(Vpn::Reconnecting);
        connection.disconnectFromVpn();
        QCOMPARE(connection.connectionState(), Vpn::Disconnecting);
        const auto probes = protocol->probes;
        // Management messages queued before SIGTERM may arrive while stop's
        // service IPC pumps events. None can undo the explicit stop intent.
        for (const auto state : {Vpn::Reconnecting, Vpn::Connecting, Vpn::Connected}) {
            protocol->setConnectionState(state);
            QCOMPARE(connection.connectionState(), Vpn::Disconnecting);
        }
        QCOMPARE(protocol->probes, probes);
        protocol->acknowledgeStop();
        QCOMPARE(connection.connectionState(), Vpn::Disconnected);
        protocol->setConnectionState(Vpn::Reconnecting);
        QCOMPARE(connection.connectionState(), Vpn::Disconnected);
        QCoreApplication::processEvents();
    }

    void reconnectMustVerifyAgainAfterIntermediateDisconnected()
    {
        HealthTestConnection connection;
        auto protocol = QSharedPointer<HealthTestProtocol>::create();
        QVERIFY(connection.install(protocol, {{TwoHopHealthEndpoint::metadataKey, endpoint().toJson()}}));
        protocol->start();
        respond(protocol);
        QCOMPARE(connection.connectionState(), Vpn::Connected);
        protocol->setConnectionState(Vpn::Reconnecting);
        QCOMPARE(connection.connectionState(), Vpn::Reconnecting);
        protocol->setConnectionState(Vpn::Disconnected);
        QCOMPARE(connection.connectionState(), Vpn::Reconnecting);
        protocol->start();
        QCOMPARE(protocol->probes, 2);
        QVERIFY(connection.connectionState() != Vpn::Connected);
        respond(protocol);
        QCOMPARE(connection.connectionState(), Vpn::Connected);
        connection.disconnectFromVpn();
        protocol->acknowledgeStop();
        QCoreApplication::processEvents();
    }

    void ordinaryProfilesKeepTheExistingConnectedSemantics()
    {
        HealthTestConnection connection;
        auto protocol = QSharedPointer<HealthTestProtocol>::create();
        protocol->capable = false;
        QVERIFY(connection.install(protocol, {}));
        protocol->start();
        QCOMPARE(connection.connectionState(), Vpn::Connected);
        QCOMPARE(protocol->probes, 0);
        connection.disconnectFromVpn();
        protocol->acknowledgeStop();
        QCoreApplication::processEvents();
    }

    void probelessTwoHopBackendPublishesTransportConnected()
    {
        // Android's service transport reports a working tunnel session but
        // cannot echo the two-hop health probe. The documented skip
        // behavior must publish the transport state; before this regressed
        // into an endless Connecting spinner while the tunnel passed
        // traffic, because the authenticated-reply gate swallowed the only
        // Connected notification such a backend can ever send.
        HealthTestConnection connection;
        auto protocol = QSharedPointer<HealthTestProtocol>::create();
        protocol->capable = false;
        QSignalSpy errors(&connection, &VpnConnection::vpnProtocolError);
        QVERIFY(connection.install(protocol, {{TwoHopHealthEndpoint::metadataKey, endpoint().toJson()}}));
        protocol->start();
        QCOMPARE(protocol->probes, 0);
        QCOMPARE(connection.connectionState(), Vpn::Connected);
        // No probe reply ever arrives and no verification timeout may fire:
        // the probeless path owns no probe machinery at all.
        QTest::qWait(200);
        QCOMPARE(protocol->probes, 0);
        QCOMPARE(errors.count(), 0);
        QCOMPARE(connection.connectionState(), Vpn::Connected);
        // Transport-level recovery keeps flowing on the probeless path.
        protocol->setConnectionState(Vpn::Reconnecting);
        QCOMPARE(connection.connectionState(), Vpn::Reconnecting);
        protocol->setConnectionState(Vpn::Connected);
        QCOMPARE(connection.connectionState(), Vpn::Connected);
        connection.disconnectFromVpn();
        protocol->acknowledgeStop();
        QCOMPARE(connection.connectionState(), Vpn::Disconnected);
        QCoreApplication::processEvents();
    }

    void malformedMetadataFailsClosedAndSurvivesRoundTrip()
    {
        for (const auto &metadata : {QJsonValue(QJsonValue::Null), QJsonValue(false), QJsonValue(QJsonObject{})}) {
            ContainerConfig container;
            container.container = DockerContainer::Awg2;
            container.protocolConfig = AwgProtocolConfig{};
            container.twoHopHealth = metadata;
            const auto saved = ContainerConfig::fromJson(container.toJson());
            QCOMPARE(saved.twoHopHealth, metadata);
            HealthTestConnection connection;
            auto protocol = QSharedPointer<HealthTestProtocol>::create();
            QVERIFY(!connection.install(protocol, {{TwoHopHealthEndpoint::metadataKey, saved.twoHopHealth}}));
            QCOMPARE(connection.connectionState(), Vpn::Error);
            QCOMPARE(connection.lastError(), ErrorCode::TwoHopHealthConfigInvalid);
            protocol->start();
            QCOMPARE(connection.connectionState(), Vpn::Error);
            QCOMPARE(protocol->probes, 0);
        }
        ContainerConfig ordinary;
        ordinary.container = DockerContainer::Awg2;
        ordinary.protocolConfig = AwgProtocolConfig{};
        QVERIFY(ordinary.twoHopHealth.isUndefined());
        QVERIFY(!ordinary.toJson().contains(TwoHopHealthEndpoint::metadataKey));
    }
};

QTEST_MAIN(TestTwoHopVpnConnection)
#include "testTwoHopVpnConnection.moc"
