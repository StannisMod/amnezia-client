#include "tunnelHealthProbe.h"

#include <QPointer>
#include <QSharedPointer>
#include <QTcpSocket>
#include <QTimer>

#include "core/models/selfhosted/twoHopConnectionCheck.h"

namespace amnezia {
QTcpSocket *startSocksTunnelHealthProbe(QObject *owner, const QNetworkProxy &proxy,
                                      const QHostAddress &address, quint16 port,
                                      const QByteArray &request,
                                      const std::function<void(QByteArray)> &finished)
{
    if (!owner || !finished || proxy.type() != QNetworkProxy::Socks5Proxy
        || proxy.hostName() != QLatin1String("127.0.0.1") || proxy.port() == 0
        || proxy.user().isEmpty() || proxy.password().isEmpty()
        || address.protocol() != QAbstractSocket::IPv4Protocol || port == 0
        || request.size() != 36 || !request.startsWith("AMZC"))
        return nullptr;
    const QPointer<QObject> ownerGuard(owner);
    auto *socket = new QTcpSocket(owner);
    socket->setProxy(proxy);
    socket->setReadBufferSize(102);
    const QPointer<QTcpSocket> guard(socket);
    const auto done = QSharedPointer<bool>::create(false);
    const auto bytes = QSharedPointer<QByteArray>::create();
    const auto complete = [guard, ownerGuard, done, finished](QByteArray result) {
        if (!guard || !ownerGuard || *done)
            return;
        *done = true;
        guard->abort();
        guard->deleteLater();
        finished(result);
    };
    QObject::connect(socket, &QTcpSocket::connected, owner, [guard, request, complete] {
        if (!guard || guard->write(request) != request.size())
            complete({});
    });
    QObject::connect(socket, &QTcpSocket::readyRead, owner, [guard, bytes, complete] {
        if (!guard)
            return;
        *bytes += guard->readAll();
        if (bytes->size() > 101)
            complete({});
        else if (bytes->size() == 101)
            complete(*bytes);
    });
    QObject::connect(socket, &QTcpSocket::disconnected, owner, [complete] { complete({}); });
    QObject::connect(socket, &QTcpSocket::errorOccurred, owner,
                     [complete](QAbstractSocket::SocketError) { complete({}); });
    QTimer::singleShot(TwoHopConnectionCheck::probeTimeoutMs, socket, [complete] { complete({}); });
    socket->connectToHost(address, port);
    return socket;
}
} // namespace amnezia
