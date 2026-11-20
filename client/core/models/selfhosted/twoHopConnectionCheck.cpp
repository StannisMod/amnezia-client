#include "twoHopConnectionCheck.h"

#include <QHostAddress>
#include <QUuid>
#include <limits>
#include <memory>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace amnezia {
namespace {
bool verify(const QByteArray &publicKey, const QByteArray &message, const QByteArray &signature)
{
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    Key key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr,
                                      reinterpret_cast<const unsigned char *>(publicKey.constData()),
                                      publicKey.size()), EVP_PKEY_free);
    Context context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    return key && context && EVP_DigestVerifyInit(context.get(), nullptr, nullptr, nullptr, key.get()) == 1
        && EVP_DigestVerify(context.get(), reinterpret_cast<const unsigned char *>(signature.constData()),
                            signature.size(), reinterpret_cast<const unsigned char *>(message.constData()),
                            message.size()) == 1;
}
} // namespace

bool TwoHopHealthEndpoint::isValid() const
{
    const QUuid uuid(pairId);
    QHostAddress host;
    if (uuid.isNull() || uuid.toString(QUuid::WithoutBraces) != pairId
        || !host.setAddress(address) || host.protocol() != QAbstractSocket::IPv4Protocol
        || host.toString() != address || port < 1 || port > 65535 || publicKey.size() != 32)
        return false;
    const quint32 ip = host.toIPv4Address();
    return (ip & 0xff000000U) == 0x0a000000U
        || (ip & 0xfff00000U) == 0xac100000U
        || (ip & 0xffff0000U) == 0xc0a80000U;
}

QJsonObject TwoHopHealthEndpoint::toJson() const
{
    return {{"version", 1}, {"pairId", pairId}, {"address", address},
            {"port", port}, {"publicKey", QString::fromLatin1(publicKey.toBase64())}};
}

std::optional<TwoHopHealthEndpoint> TwoHopHealthEndpoint::fromJson(const QJsonObject &json)
{
    if (json.size() != 5 || !json.value("version").isDouble()
        || json.value("version").toDouble() != 1
        || !json.value("port").isDouble()
        || json.value("port").toDouble() != json.value("port").toInt())
        return std::nullopt;
    TwoHopHealthEndpoint endpoint;
    endpoint.pairId = json.value("pairId").toString();
    endpoint.address = json.value("address").toString();
    endpoint.port = json.value("port").toInt();
    const QString key = json.value("publicKey").toString();
    endpoint.publicKey = QByteArray::fromBase64(key.toLatin1());
    if (QString::fromLatin1(endpoint.publicKey.toBase64()) != key || !endpoint.isValid())
        return std::nullopt;
    return endpoint;
}

bool TwoHopConnectionCheck::start(const TwoHopHealthEndpoint &endpoint, qint64 now)
{
    cancel();
    if (!endpoint.isValid() || now < 0) {
        m_state = State::Failed;
        return false;
    }
    m_endpoint = endpoint;
    m_state = State::Checking;
    m_failureDeadline = now + transportTimeoutMs;
    return true;
}

void TwoHopConnectionCheck::cancel()
{
    ++m_generation;
    m_state = State::Idle;
    m_transportReady = false;
    m_wasConnected = false;
    m_failureDeadline = m_freshUntil = m_nextProbe = m_probeDeadline = 0;
    m_nonce.clear();
}

void TwoHopConnectionCheck::transportReady(qint64 now)
{
    if (m_state == State::Idle || m_state == State::Failed || m_transportReady)
        return;
    m_transportReady = true;
    m_nextProbe = now;
    if (!m_wasConnected)
        m_failureDeadline = qMin(m_failureDeadline, now + connectionTimeoutMs);
}

void TwoHopConnectionCheck::transportLost(qint64 now)
{
    if (m_state == State::Idle || m_state == State::Failed)
        return;
    ++m_generation;
    m_transportReady = false;
    m_nonce.clear();
    m_freshUntil = m_probeDeadline = 0;
    m_state = m_wasConnected ? State::Recovering : State::Checking;
    if (m_failureDeadline == 0)
        m_failureDeadline = now + connectionTimeoutMs;
}

bool TwoHopConnectionCheck::connected(qint64 now) const
{
    return m_state == State::Connected && m_transportReady && now >= 0 && now < m_freshUntil;
}

void TwoHopConnectionCheck::failedProbe(qint64 now)
{
    m_nonce.clear();
    m_probeDeadline = 0;
    m_freshUntil = 0;
    m_state = m_wasConnected ? State::Recovering : State::Checking;
    if (m_failureDeadline == 0)
        m_failureDeadline = now + connectionTimeoutMs;
    m_nextProbe = now + 1000;
}

std::optional<TwoHopConnectionCheck::Probe> TwoHopConnectionCheck::poll(qint64 now)
{
    if (m_state == State::Idle || m_state == State::Failed)
        return std::nullopt;
    if (m_failureDeadline != 0 && now >= m_failureDeadline) {
        m_state = State::Failed;
        m_nonce.clear();
        return std::nullopt;
    }
    if (!m_nonce.isEmpty() && now >= m_probeDeadline)
        failedProbe(now);
    if (m_state == State::Connected && now >= m_freshUntil)
        failedProbe(now);
    if (!m_transportReady || !m_nonce.isEmpty() || now < m_nextProbe)
        return std::nullopt;
    if (m_requestId == std::numeric_limits<quint64>::max()) {
        m_state = State::Failed;
        return std::nullopt;
    }
    m_nonce.resize(32);
    if (RAND_bytes(reinterpret_cast<unsigned char *>(m_nonce.data()), m_nonce.size()) != 1) {
        m_state = State::Failed;
        m_nonce.clear();
        return std::nullopt;
    }
    m_probeDeadline = now + probeTimeoutMs;
    return Probe{m_generation, ++m_requestId, QByteArrayLiteral("AMZC") + m_nonce, m_endpoint};
}

QByteArray TwoHopConnectionCheck::signedMessage(const QString &pairId, const QByteArray &nonce, bool ready)
{
    QByteArray message = QByteArrayLiteral("amnezia-two-hop-client-health-v1");
    message += '\0';
    message += pairId.toLatin1();
    message += '\0';
    message += nonce;
    message += ready ? '\1' : '\0';
    return message;
}

bool TwoHopConnectionCheck::receive(quint64 generation, quint64 requestId,
                                  const QByteArray &packet, qint64 now)
{
    if (!m_transportReady || m_nonce.isEmpty() || generation != m_generation || requestId != m_requestId
        || m_state == State::Idle || m_state == State::Failed || now >= m_probeDeadline
        || (m_failureDeadline != 0 && now >= m_failureDeadline)
        || packet.size() != 101 || !packet.startsWith("AMZC") || packet.mid(4, 32) != m_nonce
        || (packet.at(36) != '\0' && packet.at(36) != '\1'))
        return false;
    const bool ready = packet.at(36) == '\1';
    if (!verify(m_endpoint.publicKey, signedMessage(m_endpoint.pairId, m_nonce, ready), packet.mid(37)))
        return false;
    if (!ready) {
        failedProbe(now);
        return true;
    }
    m_nonce.clear();
    m_probeDeadline = m_failureDeadline = 0;
    m_wasConnected = true;
    m_state = State::Connected;
    m_freshUntil = now + freshnessMs;
    m_nextProbe = now + probeIntervalMs;
    return true;
}
} // namespace amnezia
