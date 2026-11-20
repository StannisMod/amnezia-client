#ifndef TWOHOPWORKERBUNDLE_H
#define TWOHOPWORKERBUNDLE_H

#include <QByteArray>
#include <QMap>
#include <QString>
#include <optional>
#include "core/utils/errorCodes.h"

namespace amnezia {
class TwoHopSshTransport;

// Public code only. Private operation payloads are supplied separately and
// never interpolated into a command, manifest or receipt.
struct TwoHopStagedTransfer {
    ErrorCode error = ErrorCode::InternalError;
    QString directory;
    QString uid;
    QString workers;
    QString state;
    QString cleanupCommand;

    ErrorCode cleanup(TwoHopSshTransport &transport) const;
};

class TwoHopWorkerBundle
{
public:
    static std::optional<TwoHopWorkerBundle> packaged();
    QString digest() const { return m_digest; }
    TwoHopStagedTransfer stage(const QString &pairId, const QString &requestDigest,
        const QMap<QString, QByteArray> &payloads, TwoHopSshTransport &transport) const;
private:
    QMap<QString, QByteArray> m_modules;
    QByteArray m_manifest;
    QByteArray m_bootstrap;
    QByteArray m_transfer;
    QString m_digest;
};
}
#endif
