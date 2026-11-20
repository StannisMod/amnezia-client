#include <QTest>
#include <QUuid>
#include <memory>
#include <openssl/evp.h>

#include "core/models/selfhosted/twoHopConnectionCheck.h"

using namespace amnezia;

class TestTwoHopConnectionCheck : public QObject
{
    Q_OBJECT
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

    static Key key()
    {
        const QByteArray seed(32, '\x37'); // Synthetic test identity only.
        return Key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                               reinterpret_cast<const unsigned char *>(seed.constData()),
                                               seed.size()), EVP_PKEY_free);
    }

    static TwoHopHealthEndpoint endpoint()
    {
        TwoHopHealthEndpoint result;
        result.pairId = QUuid::createUuid().toString(QUuid::WithoutBraces);
        result.address = QStringLiteral("172.30.255.1");
        result.port = 62001;
        auto privateKey = key();
        size_t size = 32;
        result.publicKey.resize(size);
        if (!privateKey || EVP_PKEY_get_raw_public_key(privateKey.get(),
                reinterpret_cast<unsigned char *>(result.publicKey.data()), &size) != 1)
            qFatal("test identity generation failed");
        return result;
    }

    static QByteArray answer(const TwoHopConnectionCheck::Probe &probe, bool ready = true)
    {
        const QByteArray nonce = probe.packet.mid(4);
        const auto message = TwoHopConnectionCheck::signedMessage(probe.endpoint.pairId, nonce, ready);
        auto privateKey = key();
        Context context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        QByteArray signature(64, '\0');
        size_t size = signature.size();
        if (!privateKey || !context
            || EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, privateKey.get()) != 1
            || EVP_DigestSign(context.get(), reinterpret_cast<unsigned char *>(signature.data()), &size,
                              reinterpret_cast<const unsigned char *>(message.constData()), message.size()) != 1)
            qFatal("test signing failed");
        return QByteArrayLiteral("AMZC") + nonce + (ready ? '\1' : '\0') + signature;
    }

private slots:
    void metadataRoundTripAndStrictValidation()
    {
        const auto original = endpoint();
        QVERIFY(original.isValid());
        const auto restored = TwoHopHealthEndpoint::fromJson(original.toJson());
        QVERIFY(restored);
        QCOMPARE(restored->toJson(), original.toJson());
        for (const auto &key : original.toJson().keys()) {
            auto json = original.toJson();
            json.remove(key);
            QVERIFY(!TwoHopHealthEndpoint::fromJson(json));
        }
        for (const auto &change : QList<QPair<QString, QJsonValue>>{
                 {"version", 2}, {"version", "1"}, {"port", 1.5}, {"port", 0},
                 {"port", 65536}, {"port", "62001"}, {"address", "127.0.0.1"},
                 {"address", "exit.example.test"}, {"address", "192.0.2.1"},
                 {"address", "::1"}, {"publicKey", "bad"}, {"pairId", "../other"}}) {
            auto json = original.toJson();
            json[change.first] = change.second;
            QVERIFY(!TwoHopHealthEndpoint::fromJson(json));
        }
        auto json = original.toJson();
        json["allowDirectProbe"] = true;
        QVERIFY(!TwoHopHealthEndpoint::fromJson(json));
    }

    void transportHandshakeDoesNotMeanConnected()
    {
        TwoHopConnectionCheck check;
        QVERIFY(check.start(endpoint(), 0));
        QCOMPARE(check.state(), TwoHopConnectionCheck::State::Checking);
        QVERIFY(!check.poll(0)); // No probe before transport readiness.
        check.transportReady(100);
        const auto probe = check.poll(100);
        QVERIFY(probe);
        QCOMPARE(probe->packet.size(), 36);
        QVERIFY(!check.connected(100));
        QVERIFY(!check.poll(101)); // Only one in flight.
        QVERIFY(check.receive(probe->generation, probe->id, answer(*probe), 200));
        QVERIFY(check.connected(200));
        QCOMPARE(check.state(), TwoHopConnectionCheck::State::Connected);
        QVERIFY(!check.receive(probe->generation, probe->id, answer(*probe), 201));
    }

    void malformedReplayedAndWrongIdentityResponsesCannotOpenGate()
    {
        TwoHopConnectionCheck check;
        QVERIFY(check.start(endpoint(), 0));
        check.transportReady(0);
        auto probe = *check.poll(0);
        const auto correct = answer(probe);
        auto otherPair = probe;
        otherPair.endpoint.pairId = QUuid::createUuid().toString(QUuid::WithoutBraces);
        for (const auto &bad : {QByteArray(), correct.left(100), correct + "extra",
                                answer(otherPair), QByteArray(101, '\0')}) {
            QVERIFY(!check.receive(probe.generation, probe.id, bad, 100));
            QVERIFY(!check.connected(100));
        }
        QVERIFY(!check.receive(probe.generation + 1, probe.id, correct, 100));
        QVERIFY(!check.receive(probe.generation, probe.id + 1, correct, 100));
        auto tampered = correct;
        tampered[36] = '\0';
        QVERIFY(!check.receive(probe.generation, probe.id, tampered, 100));
        QVERIFY(check.receive(probe.generation, probe.id, correct, 100));
    }

    void authenticatedNotReadyClosesAndCanRecover()
    {
        TwoHopConnectionCheck check;
        QVERIFY(check.start(endpoint(), 0));
        check.transportReady(0);
        auto probe = *check.poll(0);
        QVERIFY(check.receive(probe.generation, probe.id, answer(probe), 100));
        probe = *check.poll(3100);
        QVERIFY(check.receive(probe.generation, probe.id, answer(probe, false), 3200));
        QVERIFY(!check.connected(3200));
        QCOMPARE(check.state(), TwoHopConnectionCheck::State::Recovering);
        QVERIFY(!check.poll(4199));
        probe = *check.poll(4200);
        QVERIFY(check.receive(probe.generation, probe.id, answer(probe), 4300));
        QVERIFY(check.connected(4300));
    }

    void cancellationAndReconnectInvalidateLateResponses()
    {
        TwoHopConnectionCheck check;
        const auto config = endpoint();
        QVERIFY(check.start(config, 0));
        check.transportReady(0);
        const auto old = *check.poll(0);
        check.cancel();
        QVERIFY(!check.receive(old.generation, old.id, answer(old), 100));
        QVERIFY(!check.poll(100));
        QVERIFY(check.start(config, 200));
        check.transportReady(200);
        const auto current = *check.poll(200);
        QVERIFY(current.generation != old.generation);
        QVERIFY(current.packet != old.packet);
        QVERIFY(!check.receive(old.generation, old.id, answer(old), 300));
        QVERIFY(check.receive(current.generation, current.id, answer(current), 300));
        check.transportLost(400);
        QVERIFY(!check.connected(400));
        QVERIFY(!check.receive(current.generation, current.id, answer(current), 500));
        check.poll(15400);
        QCOMPARE(check.state(), TwoHopConnectionCheck::State::Failed);
    }

    void deadlineAndFreshnessCannotBeExtendedByLateReplies()
    {
        TwoHopConnectionCheck check;
        QVERIFY(check.start(endpoint(), 0));
        check.transportReady(0);
        const auto first = *check.poll(0);
        QVERIFY(!check.receive(first.generation, first.id, answer(first), 1500));
        check.poll(1500);
        QVERIFY(!check.connected(1500));
        auto second = *check.poll(2500);
        QVERIFY(check.receive(second.generation, second.id, answer(second), 2600));
        QVERIFY(check.connected(8599));
        QVERIFY(!check.connected(8600));
        check.poll(8600);
        QCOMPARE(check.state(), TwoHopConnectionCheck::State::Recovering);
        check.poll(23600);
        QCOMPARE(check.state(), TwoHopConnectionCheck::State::Failed);
        QVERIFY(!check.receive(second.generation, second.id, answer(second), 23601));
    }

    void initialFailureIsBoundedWithoutAnyTransport()
    {
        TwoHopConnectionCheck check;
        QVERIFY(check.start(endpoint(), 0));
        check.poll(60000);
        QCOMPARE(check.state(), TwoHopConnectionCheck::State::Failed);
        check.transportReady(61000);
        QVERIFY(!check.poll(61000));
        QVERIFY(!check.connected(61000));
    }
};

QTEST_GUILESS_MAIN(TestTwoHopConnectionCheck)
#include "testTwoHopConnectionCheck.moc"
