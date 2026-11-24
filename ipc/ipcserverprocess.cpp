#include "ipcserverprocess.h"
#include "ipc.h"
#include <QProcess>
#include <QDir>
#include <QFile>
#include <QHostAddress>
#include <QSocketNotifier>
#include <QTimer>
#include <QRegularExpression>
#include "../client/core/models/selfhosted/twoHopConnectionCheck.h"

#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
#include <net/if.h>
#include <sys/socket.h>
#include <unistd.h>
#include <netinet/in.h>
#include <cerrno>
#endif

#ifndef Q_OS_IOS

IpcServerProcess::IpcServerProcess(QObject *parent) :
    IpcProcessInterfaceSource(parent),
    m_process(QSharedPointer<QProcess>(new QProcess()))
{
    connect(m_process.data(), &QProcess::errorOccurred, this, &IpcServerProcess::errorOccurred);
    connect(m_process.data(), QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished), this, &IpcServerProcess::finished);
    connect(m_process.data(), &QProcess::readyRead, this, &IpcServerProcess::readyRead);
    connect(m_process.data(), &QProcess::readyReadStandardError, this, &IpcServerProcess::readyReadStandardError);
    connect(m_process.data(), &QProcess::readyReadStandardOutput, this, &IpcServerProcess::readyReadStandardOutput);
    connect(m_process.data(), &QProcess::started, this, &IpcServerProcess::started);
    connect(m_process.data(), &QProcess::stateChanged, this, &IpcServerProcess::stateChanged);

    connect(m_process.data(), &QProcess::errorOccurred, [&](QProcess::ProcessError error){
        qDebug() << "IpcServerProcess errorOccurred " << error;
    });

}

IpcServerProcess::~IpcServerProcess()
{
    qDebug() << "IpcServerProcess::~IpcServerProcess";
}

void IpcServerProcess::start()
{
    if (m_process->program().isEmpty()) {
        qDebug() << "IpcServerProcess failed to start, program is empty";
    }

    Utils::killProcessByName(m_process->program());
    m_process->start();
    qDebug() << "IpcServerProcess started, " << m_process->program() << m_process->arguments();

    m_process->waitForStarted();
}

void IpcServerProcess::terminate() {
    m_process->terminate();
}

void IpcServerProcess::kill() {
    m_process->kill();
}

void IpcServerProcess::close()
{
    m_process->close();
}

void IpcServerProcess::setArguments(const QStringList &arguments)
{
    m_process->setArguments(amnezia::sanitizeArguments(m_program, arguments));
}

void IpcServerProcess::setInputChannelMode(QProcess::InputChannelMode mode)
{
     m_process->setInputChannelMode(mode);
}

void IpcServerProcess::setNativeArguments(const QString &arguments)
{
#ifdef Q_OS_WIN
    m_process->setNativeArguments(arguments);
#endif
}

void IpcServerProcess::setProcessChannelMode(QProcess::ProcessChannelMode mode)
{
    m_process->setProcessChannelMode(mode);
}

void IpcServerProcess::setProgram(int programId)
{
    Q_ASSERT(programId > static_cast<int>(amnezia::PermittedProcess::Invalid) &&
             programId < static_cast<int>(amnezia::PermittedProcess::PermittedProcessCount));
    m_program = static_cast<amnezia::PermittedProcess>(programId);
    m_process->setProgram(amnezia::permittedProcessPath(m_program));
    m_process->setArguments({});
}

void IpcServerProcess::setWorkingDirectory(const QString &dir)
{
    m_process->setWorkingDirectory(dir);
}

QByteArray IpcServerProcess::readAll()
{
    return m_process->readAll();
}

QByteArray IpcServerProcess::readAllStandardError()
{
    return m_process->readAllStandardError();
}

QByteArray IpcServerProcess::readAllStandardOutput()
{
    return m_process->readAllStandardOutput();
}

bool IpcServerProcess::waitForStarted() {
    return m_process->waitForStarted();
}

bool IpcServerProcess::waitForStarted(int msecs) {
    return m_process->waitForStarted(msecs);
}

bool IpcServerProcess::waitForFinished() {
    return m_process->waitForFinished();
}

bool IpcServerProcess::waitForFinished(int msecs) {
    return m_process->waitForFinished(msecs);
}

void IpcServerProcess::probeOpenVpnHealth(quint64 generation, quint64 requestId,
    const QString &address, quint16 port, const QByteArray &request)
{
    const auto reject = [this, generation, requestId] {
        emit openVpnHealthFinished(generation, requestId, {});
    };
#if defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    const QHostAddress destination(address);
    if (m_healthProbe || m_program != amnezia::PermittedProcess::OpenVPN
        || m_process->state() != QProcess::Running || m_process->processId() <= 0
        || destination.protocol() != QAbstractSocket::IPv4Protocol || port == 0
        || request.size() != 36 || !request.startsWith("AMZC")) {
        reject();
        return;
    }
    const auto pid = m_process->processId();
    // Never accept an interface name supplied by the UI or discovered from a
    // route. Only the actual TUN descriptor held by this owned child authorizes it.
    const QString proc = QStringLiteral("/proc/%1/").arg(pid);
    QByteArray device;
    const QRegularExpression iff(QStringLiteral("^iff:\\s+([a-zA-Z0-9_.-]{1,15})\\s*$"),
                                 QRegularExpression::MultilineOption);
    const auto descriptors = QDir(proc + "fdinfo").entryList(QDir::Files);
    for (const auto &fd : descriptors) {
        if (QFile::symLinkTarget(proc + "fd/" + fd) != QLatin1String("/dev/net/tun"))
            continue;
        QFile info(proc + "fdinfo/" + fd);
        if (!info.open(QIODevice::ReadOnly))
            continue;
        const auto match = iff.match(QString::fromLatin1(info.read(8192)));
        if (!match.hasMatch())
            continue;
        const auto candidate = match.captured(1).toLatin1();
        if (!device.isEmpty() && device != candidate) {
            reject();
            return;
        }
        device = candidate;
    }
    const auto index = device.isEmpty() ? 0 : if_nametoindex(device.constData());
    if (!index) {
        reject();
        return;
    }
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        reject();
        return;
    }
    if (::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, device.constData(), device.size() + 1) != 0) {
        ::close(fd);
        reject();
        return;
    }
    // Keep the SAME kernel socket for connect/send/recv so no framework
    // descriptor replacement can discard the kernel interface binding.
    auto *operation = new QObject(this);
    m_healthProbe = operation;
    const QPointer<QObject> guard(operation);
    const auto descriptor = QSharedPointer<int>(new int(fd), [](int *value) {
        if (*value >= 0) ::close(*value);
        delete value;
    });
    auto *readable = new QSocketNotifier(fd, QSocketNotifier::Read, operation);
    auto *writable = new QSocketNotifier(fd, QSocketNotifier::Write, operation);
    const auto done = QSharedPointer<bool>::create(false);
    const auto bytes = QSharedPointer<QByteArray>::create();
    const auto sent = QSharedPointer<qsizetype>::create(0);
    const auto complete = [this, guard, done, descriptor, readable, writable,
                           generation, requestId, device, index, pid](QByteArray packet) {
        if (!guard || *done)
            return;
        *done = true;
        if (m_program != amnezia::PermittedProcess::OpenVPN
            || m_process->state() != QProcess::Running || m_process->processId() != pid
            || if_nametoindex(device.constData()) != index)
            packet.clear();
        readable->setEnabled(false);
        writable->setEnabled(false);
        ::close(*descriptor);
        *descriptor = -1;
        guard->deleteLater();
        m_healthProbe.clear();
        emit openVpnHealthFinished(generation, requestId, packet);
    };
    const auto sendRequest = [done, descriptor, writable, request, sent, complete] {
        if (*done)
            return;
        int error = 0;
        socklen_t size = sizeof(error);
        if (::getsockopt(*descriptor, SOL_SOCKET, SO_ERROR, &error, &size) != 0 || error) {
            complete({});
            return;
        }
        while (*sent < request.size()) {
            const auto count = ::send(*descriptor, request.constData() + *sent,
                                      request.size() - *sent, MSG_NOSIGNAL);
            if (count < 0 && errno == EINTR)
                continue;
            if (count < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                return;
            if (count <= 0) {
                complete({});
                return;
            }
            *sent += count;
        }
        writable->setEnabled(false);
    };
    connect(writable, &QSocketNotifier::activated, operation, sendRequest);
    connect(readable, &QSocketNotifier::activated, operation, [done, descriptor, bytes, complete] {
        if (*done)
            return;
        char buffer[102];
        const auto count = ::recv(*descriptor, buffer, sizeof(buffer), 0);
        if (count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            return;
        if (count <= 0) {
            complete({});
            return;
        }
        bytes->append(buffer, count);
        if (bytes->size() > 101)
            complete({});
        else if (bytes->size() == 101)
            complete(*bytes);
    });
    connect(m_process.data(), &QProcess::stateChanged, operation,
            [complete](QProcess::ProcessState state) { if (state != QProcess::Running) complete({}); });
    QTimer::singleShot(amnezia::TwoHopConnectionCheck::probeTimeoutMs, operation, [complete] { complete({}); });
    sockaddr_in target {};
    target.sin_family = AF_INET;
    target.sin_port = htons(port);
    target.sin_addr.s_addr = htonl(destination.toIPv4Address());
    const auto connected = ::connect(fd, reinterpret_cast<const sockaddr *>(&target), sizeof(target));
    if (connected == 0)
        sendRequest();
    else if (errno != EINPROGRESS)
        complete({});
#else
    Q_UNUSED(address)
    Q_UNUSED(port)
    Q_UNUSED(request)
    reject();
#endif
}

#endif
