#ifndef TUNNELHEALTHPROBE_H
#define TUNNELHEALTHPROBE_H

#include <QByteArray>
#include <QHostAddress>
#include <QNetworkProxy>
#include <QObject>
#include <functional>

class QTcpSocket;

namespace amnezia {
// A bounded fixed health exchange through an explicitly authenticated local
// SOCKS5 session. Never consults the application/default proxy or direct route.
QTcpSocket *startSocksTunnelHealthProbe(QObject *owner, const QNetworkProxy &proxy,
                                      const QHostAddress &address, quint16 port,
                                      const QByteArray &request,
                                      const std::function<void(QByteArray)> &finished);
}
#endif
