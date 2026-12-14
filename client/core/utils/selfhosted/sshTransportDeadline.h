#ifndef SSHTRANSPORTDEADLINE_H
#define SSHTRANSPORTDEADLINE_H

#include <QtGlobal>
#include <libssh/libssh.h>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#ifdef Q_OS_WIN
#include <winsock2.h>
#else
#include <sys/socket.h>
#endif

namespace libssh {
inline void shutdownTransport(ssh_session session)
{
#ifdef Q_OS_WIN
    ::shutdown(ssh_get_fd(session), SD_BOTH);
#else
    ::shutdown(ssh_get_fd(session), SHUT_RDWR);
#endif
}

// Socket remains owned by libssh until this guard joins. Only thread-safe OS
// shutdown runs on the timer thread; no concurrent libssh calls or fd reuse.
class TransportDeadline
{
public:
    // The default flat budget bounds small request/reply exchanges. Uploads
    // pass a size-aware budget instead: on slow proxied links (measured
    // ~1 KiB/s mid-transfer) a 64 KiB worker module legitimately needs more
    // than 30 s, and killing the socket at a flat 30 s aborted every such
    // staged upload mid-file (measured 2026-12-14: install died at worker
    // file 4/23 while the size-aware inner budget never got to apply).
    explicit TransportDeadline(ssh_session session,
                               std::chrono::milliseconds budget = std::chrono::seconds(30))
        : worker([this, descriptor = ssh_get_fd(session), budget] {
            std::unique_lock<std::mutex> lock(mutex);
            if (changed.wait_for(lock, budget, [this] { return finished; }))
                return;
            expired = true;
#ifdef Q_OS_WIN
            ::shutdown(descriptor, SD_BOTH);
#else
            ::shutdown(descriptor, SHUT_RDWR);
#endif
        })
    {
    }
    bool finish()
    {
        {
            std::lock_guard<std::mutex> lock(mutex);
            finished = true;
        }
        changed.notify_one();
        if (worker.joinable())
            worker.join();
        return expired;
    }
    ~TransportDeadline() { finish(); }
    TransportDeadline(const TransportDeadline &) = delete;
    TransportDeadline &operator=(const TransportDeadline &) = delete;
private:
    std::mutex mutex;
    std::condition_variable changed;
    bool finished = false;
    bool expired = false;
    std::thread worker;
};
}
#endif
