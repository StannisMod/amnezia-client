#include <QSignalSpy>
#include <QTest>
#include <memory>
#include <openssl/evp.h>

#include "vpnConnection.h"
#include "core/models/protocols/awgProtocolConfig.h"

using namespace amnezia;

class HealthTestProtocol final : public VpnProtocol
{
public:
    HealthTestProtocol() : VpnProtocol(QJsonObject{}) {}
    bool capable = true;
    int probes = 0;
    quint64 generation = 0;
    quint64 requestId = 0;
    QByteArray request;
    bool supportsTunnelHealthProbe() const override { return capable; }
    ErrorCode start() override { setConnectionState(Vpn::Connected); return ErrorCode::NoError; }
    void stop() override { setConnectionState(Vpn::Disconnecting); }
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
        if (valid)
            setConnectionState(Vpn::Connecting);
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
