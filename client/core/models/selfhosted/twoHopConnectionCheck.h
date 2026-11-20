#ifndef TWOHOPCONNECTIONCHECK_H
#define TWOHOPCONNECTIONCHECK_H

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <optional>

namespace amnezia {

// Public verification identity included in an Amnezia profile, not the
// administrative HMAC key used by the server-to-server admission monitor.
struct TwoHopHealthEndpoint {
    static constexpr const char *metadataKey = "twoHopHealth";
    QString pairId;
    QString address;
    int port = 0;
    QByteArray publicKey;

    bool isValid() const;
    QJsonObject toJson() const;
    static std::optional<TwoHopHealthEndpoint> fromJson(const QJsonObject &json);
};

// Deterministic connection-state gate. The caller supplies monotonic time and
// transports probe bytes INSIDE the selected VPN, never via a default OS socket.
// Starting a local interface or completing the entry handshake cannot mark this
// gate Connected.
class TwoHopConnectionCheck
{
public:
    enum class State { Idle, Checking, Connected, Recovering, Failed };
    struct Probe {
        quint64 generation = 0;
        quint64 id = 0;
        QByteArray packet;
        TwoHopHealthEndpoint endpoint;
    };

    static constexpr qint64 probeTimeoutMs = 1500;
    static constexpr qint64 probeIntervalMs = 3000;
    static constexpr qint64 freshnessMs = 6000;
    static constexpr qint64 connectionTimeoutMs = 15000;
    static constexpr qint64 transportTimeoutMs = 60000;

    bool start(const TwoHopHealthEndpoint &endpoint, qint64 now);
    void cancel();
    void transportReady(qint64 now);
    void transportLost(qint64 now);
    std::optional<Probe> poll(qint64 now);
    bool receive(quint64 generation, quint64 requestId, const QByteArray &packet, qint64 now);
    State state() const { return m_state; }
    bool connected(qint64 now) const;
    quint64 generation() const { return m_generation; }
    static QByteArray signedMessage(const QString &pairId, const QByteArray &nonce, bool ready);

private:
    void failedProbe(qint64 now);
    State m_state = State::Idle;
    TwoHopHealthEndpoint m_endpoint;
    quint64 m_generation = 0;
    quint64 m_requestId = 0;
    bool m_transportReady = false;
    bool m_wasConnected = false;
    qint64 m_failureDeadline = 0;
    qint64 m_freshUntil = 0;
    qint64 m_nextProbe = 0;
    qint64 m_probeDeadline = 0;
    QByteArray m_nonce;
};

} // namespace amnezia
#endif
