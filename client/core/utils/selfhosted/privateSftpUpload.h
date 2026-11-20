#ifndef PRIVATESFTPUPLOAD_H
#define PRIVATESFTPUPLOAD_H

#include <QByteArray>
#include <QString>
#include <libssh/libssh.h>

namespace libssh {
enum class PrivateTransferResult { Success, InvalidRequest, UnsafePath, TransferFailed };
using PrivateUploadResult = PrivateTransferResult;
using PrivateDownloadResult = PrivateTransferResult;

// Creates a NEW owner-only staging file in an existing private directory.
// Never overwrites a destination or logs payload/commands. The remote host job
// must validate and atomically publish the staged file before acknowledging it.
PrivateUploadResult uploadPrivateSftpFile(ssh_session session, const QString &remotePath,
                                          const QByteArray &payload);

// Returns bytes only after private-path/file checks, exact size/hash validation,
// EOF, close and the transport deadline. Never logs or deletes the source.
PrivateDownloadResult downloadPrivateSftpFile(ssh_session session, const QString &remotePath,
    qint64 expectedBytes, const QByteArray &sha256Hex, QByteArray &payload);
}

#endif
