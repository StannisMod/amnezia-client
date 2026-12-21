#include "pinnedSshSession.h"
#include "privateSftpUpload.h"
#include "sshTransportDeadline.h"

#include <QCryptographicHash>
#include <QElapsedTimer>
#include <QHostAddress>
#include <QHostInfo>
#include <QThread>
#include <libssh/libssh.h>
#include <libssh/sftp.h>
#include <cerrno>
#include <fcntl.h>
#include <cstring>
#include <mutex>
#ifdef Q_OS_WINDOWS
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <unistd.h>
#include <poll.h>
#endif

namespace amnezia {
namespace {
constexpr qint64 archiveLimit = qint64(2) * 1024 * 1024 * 1024;
struct SessionDeleter { void operator()(ssh_session s) const { if (s) { ssh_disconnect(s); ssh_free(s); } } };
using Session = std::unique_ptr<ssh_session_struct, SessionDeleter>;
struct SftpDeleter { void operator()(sftp_session s) const { if (s) sftp_free(s); } };
using Sftp = std::unique_ptr<sftp_session_struct, SftpDeleter>;
struct FileDeleter { void operator()(sftp_file f) const { if (f) sftp_close(f); } };
using RemoteFile = std::unique_ptr<sftp_file_struct, FileDeleter>;
struct ChannelDeleter { void operator()(ssh_channel c) const { if (c) { ssh_channel_close(c); ssh_channel_free(c); } } };
using Channel = std::unique_ptr<ssh_channel_struct, ChannelDeleter>;
int closeDescriptor(int fd);
int duplicateDescriptor(int fd);
Session transport(const QString &host, int port)
{
    if (host.isEmpty() || port < 1 || port > 65535) return {};
    Session session(ssh_new()); if (!session) return {};
    const auto address = host.toUtf8(); long timeout = 15;
    if (ssh_options_set(session.get(), SSH_OPTIONS_HOST, address.constData()) != SSH_OK
        || ssh_options_set(session.get(), SSH_OPTIONS_PORT, &port) != SSH_OK
        || ssh_options_set(session.get(), SSH_OPTIONS_TIMEOUT, &timeout) != SSH_OK) return {};
    if (ssh_connect(session.get()) != SSH_OK) {
        // libssh text can contain addresses/server-controlled material. Emit
        // only fixed diagnostic classes, never the original string.
        const auto message = QString::fromUtf8(ssh_get_error(session.get())).toLower();
        const char *category = "handshake-or-transport";
        if (message.contains("refused")) category = "connection-refused";
        else if (message.contains("timeout") || message.contains("timed out")) category = "timeout";
        else if (message.contains("reset")) category = "connection-reset";
        else if (message.contains("no route") || message.contains("unreachable")) category = "unreachable";
        else if (message.contains("eof") || message.contains("closed")) category = "peer-closed";
        qWarning("Reviewed SSH transport failed: %s", category);
        return {};
    }
    return session;
}
// A jump session has no TCP peer of its own: its socket is one end of a
// local pair whose other end is pumped to the entry's forwarding channel.
// The address pin is therefore the literal destination this client told
// the entry to dial - chosen client-side, never resolved by either server -
// and the fingerprint stays the end-to-end anchor it always was.
SshIdentity identity(ssh_session session, const QString &jumpDestination = {})
{
    SshIdentity result; ssh_key key = nullptr; unsigned char *hash = nullptr; size_t hashSize = 0;
    if (ssh_get_server_publickey(session, &key) != SSH_OK) { result.error = "host_key_unavailable"; return result; }
    result.algorithm = QString::fromLatin1(ssh_key_type_to_char(ssh_key_type(key)));
    if (ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &hash, &hashSize) == SSH_OK) {
        result.fingerprint = "SHA256:" + QString::fromLatin1(QByteArray(reinterpret_cast<char *>(hash), hashSize).toBase64(QByteArray::OmitTrailingEquals));
    }
    ssh_clean_pubkey_hash(&hash); ssh_key_free(key);
    if (!jumpDestination.isEmpty()) {
        result.address = jumpDestination;
    } else {
        sockaddr_storage peer{};
#ifdef Q_OS_WINDOWS
        int length = sizeof(peer);
#else
        socklen_t length = sizeof(peer);
#endif
        if (getpeername(ssh_get_fd(session), reinterpret_cast<sockaddr *>(&peer), &length) == 0) {
            QHostAddress address; address.setAddress(reinterpret_cast<sockaddr *>(&peer)); result.address = address.toString();
        }
    }
    if (result.address.isEmpty() || result.fingerprint.isEmpty()) result.error = "host_identity_unavailable";
    return result;
}
bool canceled(const std::atomic_bool *flag) { return flag && flag->load(); }
bool validSize(qint64 value) { return value >= 0 && value <= archiveLimit; }
// A hostname is resolved on this client only: the exit node must never see
// even a resolution request from here, and the pinned literal keeps the
// DNS-cutover protection of a direct session. IPv4 is preferred because
// the entry dials it exactly like the reviewed dual-family listener set.
QString literalAddress(const QString &host)
{
    if (!QHostAddress(host).isNull()) return host;
    const auto found = QHostInfo::fromName(host);
    for (const auto &address : found.addresses())
        if (address.protocol() == QAbstractSocket::IPv4Protocol) return address.toString();
    for (const auto &address : found.addresses())
        if (!address.isNull()) return address.toString();
    return {};
}
// The jump session's SSH exchange runs over one end of the local pair.
// libssh closes the descriptor it adopted, so it is handed a duplicate and
// the pump's original stays under the jump state's control.
Session transportOverFd(int fd, const QString &host)
{
    Session session(ssh_new());
    if (!session) return {};
    const auto address = host.toUtf8(); long timeout = 15;
    if (ssh_options_set(session.get(), SSH_OPTIONS_HOST, address.constData()) != SSH_OK
        || ssh_options_set(session.get(), SSH_OPTIONS_TIMEOUT, &timeout) != SSH_OK) return {};
    const int owned = duplicateDescriptor(fd);
    if (owned < 0 || ssh_options_set(session.get(), SSH_OPTIONS_FD, &owned) != SSH_OK) {
        if (owned >= 0) closeDescriptor(owned);
        return {};
    }
    if (ssh_connect(session.get()) != SSH_OK) {
        const auto message = QString::fromUtf8(ssh_get_error(session.get())).toLower();
        const char *category = "handshake-or-transport";
        if (message.contains("refused")) category = "connection-refused";
        else if (message.contains("timeout") || message.contains("timed out")) category = "timeout";
        else if (message.contains("reset")) category = "connection-reset";
        else if (message.contains("eof") || message.contains("closed")) category = "peer-closed";
        qWarning("Reviewed jump transport failed: %s", category);
        return {};
    }
    return session;
}
int closeDescriptor(int fd)
{
#ifdef Q_OS_WINDOWS
    return ::closesocket(fd);
#else
    return ::close(fd);
#endif
}
int duplicateDescriptor(int fd)
{
#ifdef Q_OS_WINDOWS
    // A Winsock SOCKET is not a CRT descriptor, so there is no dup(): the
    // documented in-process duplicate is WSADuplicateSocket + WSASocket.
    // Like dup(), the copy is an independent handle - closing either side
    // leaves the pair open until both are closed, which is the ownership
    // contract transportOverFd relies on when libssh frees its session.
    WSAPROTOCOL_INFOW info {};
    if (WSADuplicateSocketW(fd, GetCurrentProcessId(), &info) != 0) return -1;
    const SOCKET duplicated = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO,
                                         FROM_PROTOCOL_INFO, &info, 0,
                                         WSA_FLAG_OVERLAPPED);
    return duplicated == INVALID_SOCKET ? -1 : int(duplicated);
#else
    return ::dup(fd);
#endif
}
// Only the pump's own end of the pair is made non-blocking: the two ends of
// a pair are distinct sockets, so the exit session's duplicate keeps its
// blocking behavior while pumpWrite never wedges on a full buffer.
bool setDescriptorNonBlocking(int fd)
{
#ifdef Q_OS_WINDOWS
    u_long mode = 1;
    return ::ioctlsocket(fd, FIONBIO, &mode) == 0;
#else
    const int flags = ::fcntl(fd, F_GETFL, 0);
    return flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}
// Two connected loopback sockets stand in for socketpair on Windows.
bool makeSocketPair(int &first, int &second)
{
#ifdef Q_OS_WINDOWS
    const auto listener = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listener == INVALID_SOCKET) return false;
    sockaddr_in loopback {}; loopback.sin_family = AF_INET;
    loopback.sin_addr.s_addr = htonl(INADDR_LOOPBACK); loopback.sin_port = 0;
    if (::bind(listener, reinterpret_cast<sockaddr *>(&loopback), sizeof(loopback)) != 0
        || ::listen(listener, 1) != 0) { ::closesocket(listener); return false; }
    sockaddr_in bound {}; int boundSize = sizeof(bound);
    if (::getsockname(listener, reinterpret_cast<sockaddr *>(&bound), &boundSize) != 0) { ::closesocket(listener); return false; }
    const auto outbound = ::socket(AF_INET, SOCK_STREAM, 0);
    if (outbound == INVALID_SOCKET
        || ::connect(outbound, reinterpret_cast<sockaddr *>(&bound), sizeof(bound)) != 0) { ::closesocket(listener); return false; }
    const auto inbound = ::accept(listener, nullptr, nullptr);
    ::closesocket(listener);
    if (inbound == INVALID_SOCKET) { ::closesocket(outbound); return false; }
    first = int(inbound); second = int(outbound);
    return true;
#else
    int pair[2] = {-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) return false;
    first = pair[0]; second = pair[1];
    return true;
#endif
}
// Writes toward the exit ride a non-blocking descriptor with a bounded
// poll, so a stalled or abandoned exit side can never wedge the pump and
// block teardown's join. A dead peer must also never raise SIGPIPE and
// take the whole client down.
bool pumpWrite(int fd, const char *data, qint64 size, const std::atomic_bool &stopping)
{
    while (size > 0) {
        if (stopping.load()) return false;
#ifdef Q_OS_WINDOWS
        const auto written = ::send(fd, data, int(size), 0);
        const bool again = written == SOCKET_ERROR
            && (WSAGetLastError() == WSAEWOULDBLOCK || WSAGetLastError() == WSAEINTR);
#else
        const auto written = ::send(fd, data, size,
#ifdef MSG_NOSIGNAL
            MSG_NOSIGNAL
#else
            0
#endif
        );
        const bool again = written < 0
            && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
#endif
        if (again) {
            struct pollfd waiter {};
            waiter.fd = fd;
            waiter.events = POLLOUT;
#ifdef Q_OS_WINDOWS
            ::WSAPoll(&waiter, 1, 25);
#else
            ::poll(&waiter, 1, 25);
#endif
            continue;
        }
        if (written <= 0) return false;
        data += written; size -= written;
    }
    return true;
}
}

// The exit session's transport: a forwarding channel on the reviewed entry
// session plus a local socket pair. The pump thread moves bytes between the
// pair and the channel; every channel call runs under the entry session's
// mutex so the (single) worker thread and the pump serialize exactly like
// two callers of the same libssh session, while pump writes toward the exit
// session deliberately happen OUTSIDE that lock - a full socket pair must
// never stall entry-side operations.
struct PinnedSshSession::JumpState {
    // Shared with the entry session's State: a jump can outlive the entry
    // PinnedSshSession object itself (the entry may be reset or destroyed
    // while the exit session still holds this jump), so both the entry-side
    // lock and the entry ssh_session object must survive independently of
    // the entry's own State.
    struct EntrySide { std::recursive_mutex mutex; };
    std::shared_ptr<EntrySide> entryLock;
    std::shared_ptr<Session> entrySession;
    Channel channel;
    int exitFd = -1;
    int pumpFd = -1;
    std::thread pump;
    std::atomic_bool stopping { false };
    ~JumpState()
    {
        stopping.store(true);
        if (pump.joinable()) pump.join();
        // Still safe: entryLock and entrySession keep the entry-side lock and
        // the ssh_session object alive even if the entry side already
        // destroyed its own references.
        std::lock_guard<std::recursive_mutex> lock(entryLock->mutex);
        channel.reset();
        if (exitFd >= 0) { closeDescriptor(exitFd); exitFd = -1; }
        if (pumpFd >= 0) { closeDescriptor(pumpFd); pumpFd = -1; }
    }
    void pumpLoop()
    {
        char buffer[32768];
        while (!stopping.load()) {
            bool channelDead = false;
            qint64 pending = 0;
            {
                std::lock_guard<std::recursive_mutex> lock(entryLock->mutex);
                if (!channel) channelDead = true;
                else if (ssh_channel_is_closed(channel.get()) || ssh_channel_is_eof(channel.get())) channelDead = true;
                else {
                    const int available = ssh_channel_poll(channel.get(), 0);
                    if (available == SSH_ERROR) channelDead = true;
                    else if (available > 0) {
                        const int size = ssh_channel_read_nonblocking(channel.get(), buffer, sizeof(buffer), 0);
                        if (size == SSH_ERROR) channelDead = true;
                        else if (size > 0) pending = size;
                    }
                }
            }
            if (pending > 0 && !pumpWrite(pumpFd, buffer, pending, stopping)) {
                if (stopping.load()) return;
                channelDead = true;
            }
            if (channelDead) {
                // The entry tunnel is gone: the exit session must observe a
                // transport-level end of stream, not a silent stall.
#ifdef Q_OS_WINDOWS
                ::shutdown(pumpFd, SD_SEND);
#else
                ::shutdown(pumpFd, SHUT_WR);
#endif
                return;
            }
            struct pollfd waiter {};
            waiter.fd = pumpFd;
            waiter.events = POLLIN;
            const int ready =
#ifdef Q_OS_WINDOWS
                ::WSAPoll(&waiter, 1, 25);
#else
                ::poll(&waiter, 1, 25);
#endif
            if (stopping.load()) return;
            if (ready > 0 && (waiter.revents & (POLLIN | POLLHUP | POLLERR))) {
                const auto size = ::recv(pumpFd, buffer, sizeof(buffer), 0);
                if (size == 0) {
                    // The exit session closed its end: propagate EOF and stop.
                    std::lock_guard<std::recursive_mutex> lock(entryLock->mutex);
                    if (channel) ssh_channel_send_eof(channel.get());
                    return;
                }
                if (size > 0) {
                    std::lock_guard<std::recursive_mutex> lock(entryLock->mutex);
                    if (!channel || ssh_channel_write(channel.get(), buffer, size) == SSH_ERROR)
                        return;
                }
            }
        }
    }
};

// Declaration order is the teardown order (reverse): the exit session
// disconnects first while the pump still forwards its final bytes through
// the entry, then the jump stops and closes the channel and descriptors.
// The per-session lock is shared so that a jump in another session can keep
// using the entry side after this object is gone.
struct PinnedSshSession::State {
    std::unique_ptr<JumpState> jump;
    std::shared_ptr<Session> session;
    std::shared_ptr<JumpState::EntrySide> entryLock = std::make_shared<JumpState::EntrySide>();
};
PinnedSshSession::PinnedSshSession() : m_state(std::make_unique<State>()) {}
PinnedSshSession::~PinnedSshSession() = default;
SshIdentity PinnedSshSession::discover(const QString &host, int port)
{
    auto session = transport(host, port);
    if (!session) return { {}, {}, {}, "connection_failed" };
    // No username, password, private key or authentication attempt is sent here.
    return identity(session.get());
}
SshIdentity PinnedSshSession::discoverViaJump(PinnedSshSession &entry, const QString &host, int port)
{
    if (host.isEmpty() || port < 1 || port > 65535) return { {}, {}, {}, "connection_failed" };
    const auto destination = literalAddress(host);
    if (destination.isEmpty()) return { {}, {}, {}, "connection_failed" };
    QString failure;
    auto jump = openJump(entry, destination, port, &failure);
    if (!jump)
        return { {}, {}, {}, failure.isEmpty() ? QStringLiteral("connection_failed") : failure };
    // libssh owns a duplicate; the pair's original stays with the jump state.
    auto session = transportOverFd(jump->exitFd, destination);
    if (!session) return { {}, {}, {}, "connection_failed" };
    // No username, password, private key or authentication attempt is sent
    // here, to either node: the exchange runs inside the already reviewed
    // entry tunnel and pins the exit end to end.
    return identity(session.get(), destination);
}
QString pinnedSshAuthOutcomeCategory(int status)
{
    if (status == SSH_AUTH_SUCCESS) return {};
    // libssh reports a server-side refusal (DENIED/PARTIAL/INFO/AGAIN) and a
    // transport-level failure (ERROR: the exchange timed out or the
    // connection dropped mid-auth) through the same call. Collapsing both
    // into authentication_failed showed "wrong login" for a transient
    // network blip: measured 2026-12-16, the exit host stopped answering the
    // auth request for ~15 seconds mid-deployment, the client reported an
    // authentication failure and the whole chain dead-ended.
    if (status == SSH_AUTH_ERROR) return QStringLiteral("connection_failed");
    return QStringLiteral("authentication_failed");
}

int reviewedSshRetryDelayMs(bool connectPhase, int attempt)
{
    if (attempt < 0 || attempt >= 2) return -1;
    return connectPhase ? (attempt == 0 ? 5000 : 15000) : (attempt == 0 ? 2000 : 6000);
}

std::unique_ptr<PinnedSshSession::JumpState> PinnedSshSession::openJump(PinnedSshSession &entry,
    const QString &destination, int port, QString *failureCategory)
{
    if (failureCategory) failureCategory->clear();
    auto jump = std::make_unique<JumpState>();
    {
        // The lock and the entry session are shared: both must outlive the
        // entry PinnedSshSession object if the exit session outlives it.
        jump->entryLock = entry.m_state->entryLock;
        std::lock_guard<std::recursive_mutex> entrySide(jump->entryLock->mutex);
        // Shared ownership: the channel must stay valid even if the entry
        // side resets its own session reference after a transport failure.
        jump->entrySession = entry.m_state->session;
        if (!jump->entrySession) {
            if (failureCategory) *failureCategory = QStringLiteral("entry_not_connected");
            return {};
        }
        ssh_channel raw = ssh_channel_new(jump->entrySession->get());
        if (!raw) {
            if (failureCategory) *failureCategory = QStringLiteral("connection_failed");
            return {};
        }
        const auto dial = destination.toUtf8();
        if (ssh_channel_open_forward(raw, dial.constData(), port, "127.0.0.1", 0) != SSH_OK) {
            // Fixed classes only; the entry relays the exit's TCP verdict.
            const auto message = QString::fromUtf8(ssh_get_error(jump->entrySession->get())).toLower();
            const char *category = "connection_failed";
            if (message.contains("administratively") || message.contains("prohibited"))
                category = "entry_forwarding_denied";
            else if (message.contains("refused")) category = "connection-refused";
            else if (message.contains("timeout") || message.contains("timed out")) category = "timeout";
            else if (message.contains("no route") || message.contains("unreachable")) category = "unreachable";
            qWarning("Reviewed jump channel failed: %s", category);
            if (failureCategory) *failureCategory = QString::fromLatin1(category);
            // The open was rejected, so the entry's sshd has already freed its
            // side of this channel: sending CHANNEL_CLOSE or EOF for it is a
            // protocol violation that drops the whole entry session
            // (measured 2026-12-21: "ieof packet referred to nonexistent
            // channel" disconnected the entry). Free only the local object;
            // no channel message is sent for a rejected open.
            ssh_channel_free(raw);
            return {};
        }
        jump->channel.reset(raw);
    }
    if (!makeSocketPair(jump->exitFd, jump->pumpFd)) {
        if (failureCategory) *failureCategory = QStringLiteral("connection_failed");
        return {};
    }
    if (!setDescriptorNonBlocking(jump->pumpFd)) {
        closeDescriptor(jump->exitFd);
        closeDescriptor(jump->pumpFd);
        jump->exitFd = jump->pumpFd = -1;
        if (failureCategory) *failureCategory = QStringLiteral("connection_failed");
        return {};
    }
    jump->pump = std::thread([state = jump.get()] { state->pumpLoop(); });
    return jump;
}

QString PinnedSshSession::connect(const ServerCredentials &credentials, const SshIdentity &approved,
                                  PinnedSshSession *viaEntry)
{
    {
        std::lock_guard<std::recursive_mutex> lock(m_state->entryLock->mutex);
        // Teardown order: the exit session's final bytes ride the pump while
        // the jump is still alive, then the jump stops.
        m_state->session.reset();
        m_state->jump.reset();
    }
    if (!credentials.isValid() || !approved.valid() || QHostAddress(approved.address).isNull()) return "invalid_approved_identity";
    if (viaEntry) {
        std::lock_guard<std::recursive_mutex> entryLock(viaEntry->m_state->entryLock->mutex);
        if (!viaEntry->m_state->session) return "entry_not_connected";
    }
    const auto user = credentials.userName.toUtf8(); const auto secret = credentials.secretData.toUtf8();
    const bool keyAuth = secret.contains("BEGIN") && secret.contains("PRIVATE KEY");
    if (keyAuth) {
        // Fail fast on an unreadable key, before any network activity.
        ssh_key probe = nullptr;
        if (ssh_pki_import_privkey_base64(secret.constData(), nullptr, nullptr, nullptr, &probe) != SSH_OK) return "private_key_needs_decryption";
        ssh_key_free(probe);
    }
    for (int attempt = 0; ; ++attempt) {
        if (viaEntry) {
            QString jumpFailure;
            std::lock_guard<std::recursive_mutex> lock(m_state->entryLock->mutex);
            m_state->jump = openJump(*viaEntry, approved.address, credentials.port, &jumpFailure);
            if (!m_state->jump) {
                // A forwarding refusal is a configuration verdict, not a
                // wave: retrying cannot change the entry's sshd policy.
                if (jumpFailure == QLatin1String("entry_forwarding_denied")
                    || jumpFailure == QLatin1String("entry_not_connected"))
                    return jumpFailure;
                // A connect-phase failure from the entry's vantage point is
                // the same bounded wave the direct path already rides.
                const auto delay = reviewedSshRetryDelayMs(true, attempt);
                if (delay < 0) return "connection_failed";
                qWarning("Reviewed SSH jump connect-phase failure, bounded retry %d", attempt + 1);
                QThread::msleep(delay);
                continue;
            }
        }
        auto session = viaEntry
            ? transportOverFd(m_state->jump->exitFd, approved.address)
            : transport(approved.address, credentials.port);
        if (!session) {
            std::lock_guard<std::recursive_mutex> lock(m_state->entryLock->mutex);
            m_state->jump.reset();
            // A connect-phase failure (SYN blackhole, timeout, reset - or the
            // entry's channel to the exit hitting one) is as transient during
            // a deployment as an auth-phase drop: measured 2026-12-16, the
            // exit host flapped new-connection reachability in 30-90s waves
            // while the deployment only needed one clean window to finish.
            // Ride the wave with the same bounded budget instead of
            // dead-ending the chain.
            const auto delay = reviewedSshRetryDelayMs(true, attempt);
            if (delay < 0) return "connection_failed";
            qWarning("Reviewed SSH connect-phase failure, bounded retry %d", attempt + 1);
            QThread::msleep(delay);
            continue;
        }
        const auto actual = identity(session.get(), viaEntry ? approved.address : QString());
        if (!actual.valid() || actual.address != approved.address || actual.fingerprint != approved.fingerprint) {
            // Exit-session teardown first: its final bytes still ride the
            // pump while the jump is alive.
            session.reset();
            std::lock_guard<std::recursive_mutex> lock(m_state->entryLock->mutex);
            m_state->jump.reset();
            return "host_key_changed";
        }
        // Authenticate only after the reviewed server key has matched.
        int status = SSH_ERROR;
        if (keyAuth) {
            ssh_key key = nullptr;
            if (ssh_pki_import_privkey_base64(secret.constData(), nullptr, nullptr, nullptr, &key) != SSH_OK) return "private_key_needs_decryption";
            status = ssh_userauth_publickey(session.get(), user.constData(), key); ssh_key_free(key);
        } else status = ssh_userauth_password(session.get(), user.constData(), secret.constData());
        const auto outcome = pinnedSshAuthOutcomeCategory(status);
        if (outcome.isEmpty()) {
            std::lock_guard<std::recursive_mutex> lock(m_state->entryLock->mutex);
            m_state->session = std::make_shared<Session>(std::move(session));
            return {};
        }
        // Same teardown order as the host-key path: the exit session's final
        // bytes ride the pump before the jump stops.
        session.reset();
        {
            std::lock_guard<std::recursive_mutex> lock(m_state->entryLock->mutex);
            m_state->jump.reset();
        }
        const auto delay = reviewedSshRetryDelayMs(false, attempt);
        if (outcome != QLatin1String("connection_failed") || delay < 0) return outcome;
        // An auth-phase transport failure is transient in the middle of a
        // deployment - the same reviewed host answered a minute ago. Reconnect
        // and retry the bounded exchange instead of dead-ending the chain.
        // Credential refusals and host-key changes are never retried.
        qWarning("Reviewed SSH auth transport failure, bounded retry %d", attempt + 1);
        QThread::msleep(delay);
    }
}
SshCommandResult PinnedSshSession::execute(const QString &command, int timeoutMs, qsizetype outputLimit, const std::atomic_bool *cancel)
{
    std::lock_guard<std::recursive_mutex> lock(m_state->entryLock->mutex);
    SshCommandResult result;
    if (!m_state->session || timeoutMs <= 0 || timeoutMs > 1800000 || outputLimit < 0 || outputLimit > 4 * 1024 * 1024) { result.error = "invalid_request"; return result; }
    if (canceled(cancel)) { result.error = "canceled_before_start"; return result; }
    Channel channel(ssh_channel_new(m_state->session->get()));
    if (!channel || ssh_channel_open_session(channel.get()) != SSH_OK) { result.error = "command_start_failed"; return result; }
    if (canceled(cancel)) { result.error = "canceled_before_start"; return result; }
    if (ssh_channel_request_exec(channel.get(), command.toUtf8().constData()) != SSH_OK) { result.error = "command_start_failed"; return result; }
    QElapsedTimer elapsed; elapsed.start(); char buffer[16384]; qint64 diagnosticBytes = 0;
    while (!ssh_channel_is_eof(channel.get())) {
        if (canceled(cancel) || elapsed.elapsed() > timeoutMs) { result.error = canceled(cancel) ? "canceled_unknown_result" : "command_timeout_unknown_result"; return result; }
        for (int stream = 0; stream < 2; ++stream) {
            const int size = ssh_channel_read_timeout(channel.get(), buffer, sizeof(buffer), stream, 100);
            if (size == SSH_ERROR) { result.error = "connection_lost_unknown_result"; return result; }
            if (size <= 0) continue;
            if (stream == 0) {
                if (result.output.size() + size > outputLimit) { result.error = "output_limit"; return result; }
                result.output.append(buffer, size);
            } else {
                // Retain only a bounded stderr tail for fixed-category failure
                // diagnostics; it is never logged and must be token-validated
                // by the caller before display.
                result.diagnostic.append(buffer, size);
                if (result.diagnostic.size() > 1024)
                    result.diagnostic.remove(0, result.diagnostic.size() - 1024);
                diagnosticBytes += size; if (diagnosticBytes > 4 * 1024 * 1024) { result.error = "diagnostic_limit"; return result; }
            }
        }
    }
    result.exitCode = ssh_channel_get_exit_status(channel.get());
    if (result.exitCode < 0) result.error = "missing_exit_status_unknown_result";
    return result;
}
QString PinnedSshSession::download(const QString &remoteFile, QIODevice &destination, qint64 expectedBytes,
                                  const QByteArray &expectedSha256, const std::atomic_bool *cancel)
{
    std::lock_guard<std::recursive_mutex> lock(m_state->entryLock->mutex);
    if (!m_state->session || !validSize(expectedBytes) || expectedSha256.size() != 32 || !destination.isWritable()) return "invalid_transfer";
    Sftp sftp(sftp_new(m_state->session->get())); if (!sftp || sftp_init(sftp.get()) != SSH_OK) return "sftp_unavailable";
    RemoteFile file(sftp_open(sftp.get(), remoteFile.toUtf8(), O_RDONLY, 0)); if (!file) return "remote_file_unavailable";
    sftp_attributes attributes = sftp_fstat(file.get());
    const bool sizeOK = attributes && attributes->type == SSH_FILEXFER_TYPE_REGULAR && attributes->size == static_cast<uint64_t>(expectedBytes);
    if (attributes) sftp_attributes_free(attributes); if (!sizeOK) return "remote_size_changed";
    QCryptographicHash hash(QCryptographicHash::Sha256); qint64 total = 0; char buffer[65536];
    while (true) {
        if (canceled(cancel)) return "transfer_canceled";
        const auto size = sftp_read(file.get(), buffer, sizeof(buffer)); if (size < 0) return "download_failed"; if (size == 0) break;
        total += size; if (total > expectedBytes) return "remote_size_changed";
        if (destination.write(buffer, size) != size) return "local_write_failed";
        hash.addData(QByteArrayView(buffer, size));
    }
    if (total != expectedBytes || hash.result() != expectedSha256) return "snapshot_digest_mismatch";
    return {};
}
SshCommandResult PinnedSshSession::executeBoundedPublic(const QString &command)
{
    SshCommandResult result;
    std::lock_guard<std::recursive_mutex> lock(m_state->entryLock->mutex);
    if (!m_state->session || command.contains('\n') || command.contains('\r') || command.contains(QChar('\0')))
        return {{}, -1, "invalid_worker_command"};
    libssh::TransportDeadline deadline(m_state->session->get());
    result = execute(command, 30000, 65536);
    const bool expired = deadline.finish();
    if (expired || !result.error.isEmpty()) {
        libssh::shutdownTransport(m_state->session->get());
        m_state->session.reset();
        m_state->jump.reset();
        if (expired)
            result.error = "command_timeout_unknown_result";
    }
    return result;
}

QString PinnedSshSession::uploadPrivate(const QString &remoteFile, const QByteArray &payload)
{
    std::lock_guard<std::recursive_mutex> lock(m_state->entryLock->mutex);
    if (!m_state->session)
        return "not_connected";
    const auto result = libssh::uploadPrivateSftpFile(m_state->session->get(), remoteFile, payload);
    switch (result) {
    case libssh::PrivateUploadResult::Success: return {};
    case libssh::PrivateUploadResult::InvalidRequest: return "invalid_private_upload";
    case libssh::PrivateUploadResult::UnsafePath: return "unsafe_private_upload_path";
    case libssh::PrivateUploadResult::TransferFailed:
        libssh::shutdownTransport(m_state->session->get());
        m_state->session.reset();
        m_state->jump.reset();
        return "private_upload_unknown_result";
    }
    return "private_upload_failed";
}

QString PinnedSshSession::downloadPrivate(const QString &remoteFile, qint64 expectedBytes,
                                        const QByteArray &expectedSha256, QByteArray &payload)
{
    std::lock_guard<std::recursive_mutex> lock(m_state->entryLock->mutex);
    payload.clear();
    if (!m_state->session)
        return "not_connected";
    const auto result = libssh::downloadPrivateSftpFile(
        m_state->session->get(), remoteFile, expectedBytes, expectedSha256, payload);
    switch (result) {
    case libssh::PrivateDownloadResult::Success: return {};
    case libssh::PrivateDownloadResult::InvalidRequest: return "invalid_private_download";
    case libssh::PrivateDownloadResult::UnsafePath: return "unsafe_private_download_path";
    case libssh::PrivateDownloadResult::TransferFailed:
        libssh::shutdownTransport(m_state->session->get());
        m_state->session.reset();
        m_state->jump.reset();
        return "private_download_failed";
    }
    return "private_download_failed";
}

QString PinnedSshSession::upload(QIODevice &source, const QString &remoteFile, qint64 expectedBytes, const std::atomic_bool *cancel)
{
    std::lock_guard<std::recursive_mutex> lock(m_state->entryLock->mutex);
    if (!m_state->session || !validSize(expectedBytes) || !source.isReadable()) return "invalid_transfer";
    if (canceled(cancel)) return "transfer_canceled";
    Sftp sftp(sftp_new(m_state->session->get())); if (!sftp || sftp_init(sftp.get()) != SSH_OK) return "sftp_unavailable";
    RemoteFile file(sftp_open(sftp.get(), remoteFile.toUtf8(), O_WRONLY | O_CREAT | O_EXCL, 0600)); if (!file) return "remote_file_exists_or_unavailable";
    qint64 total = 0; char buffer[65536];
    while (true) {
        if (canceled(cancel)) return "transfer_canceled";
        const auto size = source.read(buffer, sizeof(buffer)); if (size < 0) return "local_read_failed"; if (!size) break;
        total += size; if (total > expectedBytes) return "local_size_changed";
        qint64 written = 0; while (written < size) { const auto bytes = sftp_write(file.get(), buffer + written, size - written); if (bytes <= 0) return "upload_failed"; written += bytes; }
    }
    if (total != expectedBytes || sftp_fsync(file.get()) != SSH_OK) return "upload_incomplete";
    return {};
}
}
