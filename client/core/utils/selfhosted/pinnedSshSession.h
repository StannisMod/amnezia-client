#ifndef PINNEDSSHSESSION_H
#define PINNEDSSHSESSION_H

#include <QByteArray>
#include <QIODevice>
#include <QString>
#include <atomic>
#include <memory>
#include "core/utils/commonStructs.h"

namespace amnezia {
// Migration uses a reviewed fingerprint and a literal address after discovery;
// DNS cutover must never redirect a subsequent management connection.
struct SshIdentity {
    QString address;
    QString fingerprint;
    QString algorithm;
    QString error;
    bool valid() const { return error.isEmpty() && !address.isEmpty() && !fingerprint.isEmpty(); }
};
struct SshCommandResult {
    QByteArray output;
    int exitCode = -1;
    QString error;
    // Bounded stderr tail. Never logged; callers must validate it against the
    // fixed two-hop failure-token pattern before displaying anything.
    QByteArray diagnostic;
    bool succeeded() const { return error.isEmpty() && exitCode == 0; }
};
// Classifies a libssh ssh_userauth_* return value into the reviewed-session
// error tokens. SSH_AUTH_ERROR is a transport-level failure (timeout, dropped
// connection during the exchange) and must surface as connection_failed, not
// as a credential rejection: the server never denied the login.
QString pinnedSshAuthOutcomeCategory(int status);
// Bounded retry schedule for reviewed-session transport failures, shared by
// the connect and auth phases. Returns the delay before the next attempt, or
// -1 once the budget is exhausted (exactly two retries, never a third).
// Connect-phase failures (SYN blackhole, timeout, reset) ride longer
// reachability waves than mid-auth drops: measured 2026-12-16, an exit host
// flapped new-connection reachability in 30-90s waves while the deployment
// needed only one clean window to finish; one 15s attempt dead-ended the
// chain. Credential refusals and host-key changes are never retried.
int reviewedSshRetryDelayMs(bool connectPhase, int attempt);
class PinnedSshSession {
public:
    PinnedSshSession();
    ~PinnedSshSession();
    PinnedSshSession(const PinnedSshSession &) = delete;
    PinnedSshSession &operator=(const PinnedSshSession &) = delete;
    static SshIdentity discover(const QString &host, int port);
    QString connect(const ServerCredentials &credentials, const SshIdentity &approved);
    SshCommandResult execute(const QString &command, int timeoutMs = 120000, qsizetype outputLimit = 65536,
                             const std::atomic_bool *cancel = nullptr);
    QString download(const QString &remoteFile, QIODevice &destination, qint64 expectedBytes,
                     const QByteArray &expectedSha256, const std::atomic_bool *cancel = nullptr);
    QString upload(QIODevice &source, const QString &remoteFile, qint64 expectedBytes,
                    const std::atomic_bool *cancel = nullptr);
    // Reuse this reviewed SSH connection without changing migration behavior.
    SshCommandResult executeBoundedPublic(const QString &command);
    QString uploadPrivate(const QString &remoteFile, const QByteArray &payload);
    QString downloadPrivate(const QString &remoteFile, qint64 expectedBytes,
                            const QByteArray &expectedSha256, QByteArray &payload);
private:
    struct State;
    std::unique_ptr<State> m_state;
};
}
#endif
