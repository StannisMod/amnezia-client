#include <QSharedPointer>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTest>
#include <QTimer>

#include "core/utils/tunnelHealthProbe.h"

using namespace amnezia;

class TestTunnelHealthProbe : public QObject
{
    Q_OBJECT
private slots:
    void authenticatedSocksCarriesTheFixedExchange()
    {
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost));
        int observed = 0;
        connect(&server, &QTcpServer::newConnection, &server, [&] {
            auto *peer = server.nextPendingConnection();
            struct PeerState { QByteArray bytes; int phase = 0; };
            const auto state = QSharedPointer<PeerState>::create();
            connect(peer, &QTcpSocket::readyRead, peer, [&, peer, state] {
                state->bytes += peer->readAll();
                auto &data = state->bytes;
                if (state->phase == 0) {
                    if (data.size() < 2 || data.size() < 2 + quint8(data[1]))
                        return;
                    QCOMPARE(quint8(data[0]), 5);
                    QVERIFY(data.mid(2, quint8(data[1])).contains('\2'));
                    data.remove(0, 2 + quint8(data[1]));
                    peer->write(QByteArray::fromHex("0502"));
                    state->phase = 1;
                }
                if (state->phase == 1) {
                    if (data.size() < 2 || data.size() < 3 + quint8(data[1]))
                        return;
                    const int userLength = quint8(data[1]);
                    const int passwordLength = quint8(data[2 + userLength]);
                    if (data.size() < 3 + userLength + passwordLength)
                        return;
                    QCOMPARE(quint8(data[0]), 1);
                    QCOMPARE(data.mid(2, userLength), QByteArray("synthetic-user"));
                    QCOMPARE(data.mid(3 + userLength, passwordLength), QByteArray("synthetic-password"));
                    data.remove(0, 3 + userLength + passwordLength);
                    peer->write(QByteArray::fromHex("0100"));
                    state->phase = 2;
                }
                if (state->phase == 2) {
                    if (data.size() < 10)
                        return;
                    QCOMPARE(data.left(4), QByteArray::fromHex("05010001"));
                    QCOMPARE(data.mid(4, 4), QByteArray::fromHex("ac1eff01")); // 172.30.255.1
                    QCOMPARE((quint16(quint8(data[8])) << 8) | quint8(data[9]), 62001);
                    data.remove(0, 10);
                    peer->write(QByteArray::fromHex("050000017f0000010000"));
                    state->phase = 3;
                }
                if (state->phase == 3 && data.size() >= 36) {
                    QCOMPARE(data.size(), 36);
                    QCOMPARE(data.left(4), QByteArray("AMZC"));
                    ++observed;
                    // Transport test only: signature validity is tested by the
                    // connection gate's separate Ed25519 tests.
                    const auto response = data + '\1' + QByteArray(64, '\0');
                    peer->write(response.left(50));
                    QTimer::singleShot(5, peer, [peer, response] { peer->write(response.mid(50)); });
                    state->phase = 4;
                }
            });
        });
        bool finished = false;
        QByteArray result;
        const auto request = QByteArray("AMZC") + QByteArray(32, '\x37');
        const QNetworkProxy proxy(QNetworkProxy::Socks5Proxy, "127.0.0.1", server.serverPort(),
                                   "synthetic-user", "synthetic-password");
        QVERIFY(startSocksTunnelHealthProbe(this, proxy, QHostAddress("172.30.255.1"),
            62001, request, [&](QByteArray packet) { result = packet; finished = true; }));
        QTRY_VERIFY_WITH_TIMEOUT(finished, 3000);
        QCOMPARE(observed, 1);
        QCOMPARE(result, request + '\1' + QByteArray(64, '\0'));
    }

    void noDefaultProxyOrDirectFallback()
    {
        const auto request = QByteArray("AMZC") + QByteArray(32, '\0');
        const auto finish = [](QByteArray) { QFAIL("invalid proxy must not launch a probe"); };
        for (const auto &proxy : {
                 QNetworkProxy(QNetworkProxy::NoProxy),
                 QNetworkProxy(QNetworkProxy::DefaultProxy),
                 QNetworkProxy(QNetworkProxy::HttpProxy, "127.0.0.1", 1, "u", "p"),
                 QNetworkProxy(QNetworkProxy::Socks5Proxy, "127.0.0.1", 1),
                 QNetworkProxy(QNetworkProxy::Socks5Proxy, "192.0.2.1", 1, "u", "p")}) {
            QVERIFY(!startSocksTunnelHealthProbe(this, proxy, QHostAddress("172.30.255.1"),
                                                 62001, request, finish));
        }
    }

    void stalledProxyFailsWithinTheProbeDeadline()
    {
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost));
        bool finished = false;
        QByteArray result("not-completed");
        const QNetworkProxy proxy(QNetworkProxy::Socks5Proxy, "127.0.0.1", server.serverPort(), "u", "p");
        QVERIFY(startSocksTunnelHealthProbe(this, proxy, QHostAddress("172.30.255.1"), 62001,
            QByteArray("AMZC") + QByteArray(32, '\0'),
            [&](QByteArray packet) { result = packet; finished = true; }));
        QTRY_VERIFY_WITH_TIMEOUT(finished, 3000);
        QVERIFY(result.isEmpty());
    }
};

QTEST_GUILESS_MAIN(TestTunnelHealthProbe)
#include "testTunnelHealthProbe.moc"
