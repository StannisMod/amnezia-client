#ifndef PRIVATESFTPUPLOAD_H
#define PRIVATESFTPUPLOAD_H

#include <QByteArray>
#include <QString>
#include <libssh/libssh.h>

namespace libssh {
enum class PrivateUploadResult { Success, InvalidRequest, UnsafePath, TransferFailed };

// Creates a NEW owner-only staging file in an existing private directory.
// Never overwrites a destination or logs payload/commands. The remote host job
// must validate and atomically publish the staged file before acknowledging it.
PrivateUploadResult uploadPrivateSftpFile(ssh_session session, const QString &remotePath,
                                          const QByteArray &payload);
}

#endif
