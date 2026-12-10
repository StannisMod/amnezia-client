#ifndef TWOHOPWORKERBUNDLE_H
#define TWOHOPWORKERBUNDLE_H

#include <QByteArray>
#include <QMap>
#include <QString>
#include <functional>
#include <optional>
#include "core/utils/errorCodes.h"

class SecureQSettings;
namespace amnezia {
class TwoHopSshTransport;

// Public code only. Private operation payloads are supplied separately and
// never interpolated into a command, manifest or receipt.

// Live staging progress sink (files complete, files total) for the install
// UI. Called from worker threads; owners must marshal to the GUI thread.
using TwoHopProgressFn = std::function<void(int, int)>;

struct TwoHopStagedTransfer {
    ErrorCode error = ErrorCode::InternalError;
    QString directory;
    QString uid;
    QString workers;
    QString state;
    QString cleanupCommand;
    // Token-validated stderr category from a failed staging/bootstrap command.
    QString diagnostic;
    SecureQSettings *settings = nullptr;
    QString journalKey, requestDigest;

    ErrorCode cleanup(TwoHopSshTransport &transport, QString *diagnosticOut = nullptr) const;
};

class TwoHopWorkerBundle
{
public:
    static std::optional<TwoHopWorkerBundle> packaged();
    QString digest() const { return m_digest; }
    TwoHopStagedTransfer stage(const QString &pairId, const QString &requestDigest,
        const QMap<QString, QByteArray> &payloads, TwoHopSshTransport &transport,
        SecureQSettings *settings = nullptr, const QString &role = {},
        const TwoHopProgressFn &progress = {}) const;
    ErrorCode cleanRoleTransfers(const QString &pairId, const QString &role,
        SecureQSettings &settings, TwoHopSshTransport &transport) const;
private:
    QMap<QString, QByteArray> m_modules;
    QByteArray m_manifest;
    QByteArray m_bootstrap;
    QByteArray m_transfer;
    QString m_digest;
};
}
#endif
