#include "privateSftpUpload.h"
#include "sshTransportDeadline.h"

#include <QElapsedTimer>
#include <QRegularExpression>
#include <QStringList>
#include <fcntl.h>
#include <libssh/sftp.h>

namespace libssh {
namespace {
struct Session {
    sftp_session value = nullptr;
    ~Session() { if (value) sftp_free(value); }
};
struct Attributes {
    sftp_attributes value = nullptr;
    ~Attributes() { if (value) sftp_attributes_free(value); }
};
}

static PrivateUploadResult uploadPrivateSftpFileImpl(ssh_session session, const QString &remotePath,
                                                    const QByteArray &payload)
{
    static const QRegularExpression component(QStringLiteral("\\A[a-zA-Z0-9_.-]{1,128}\\z"));
    const auto parts = remotePath.split('/');
    if (!session || !remotePath.startsWith('/') || remotePath.size() > 2048
        || parts.size() < 3 || parts.size() > 32 || payload.size() > 2 * 1024 * 1024)
        return PrivateUploadResult::InvalidRequest;
    for (qsizetype index = 1; index < parts.size(); ++index) {
        if (parts[index] == "." || parts[index] == ".." || !component.match(parts[index]).hasMatch())
            return PrivateUploadResult::InvalidRequest;
    }
    // Do not change existing session options: the independent transport
    // deadline bounds SFTP without changing subsequent ordinary operations.
    QElapsedTimer deadline;
    deadline.start();
    const auto expired = [&] { return deadline.elapsed() >= 30000; };
    Session sftp {sftp_new(session)};
    if (!sftp.value || sftp_init(sftp.value) != SSH_OK || expired())
        return PrivateUploadResult::TransferFailed;
    const QString parent = remotePath.left(remotePath.lastIndexOf('/'));
    const QByteArray parentBytes = parent.toUtf8();
    char *canonical = sftp_canonicalize_path(sftp.value, parentBytes.constData());
    if (!canonical)
        return PrivateUploadResult::UnsafePath;
    const bool samePath = QByteArray(canonical) == parentBytes;
    ssh_string_free_char(canonical);
    if (!samePath || expired())
        return PrivateUploadResult::UnsafePath;
    Attributes directory {sftp_lstat(sftp.value, parentBytes.constData())};
    constexpr uint32_t ownerFields = SSH_FILEXFER_ATTR_PERMISSIONS | SSH_FILEXFER_ATTR_UIDGID;
    if (!directory.value || (directory.value->flags & ownerFields) != ownerFields
        || directory.value->type != SSH_FILEXFER_TYPE_DIRECTORY
        || (directory.value->permissions & 0077) != 0)
        return PrivateUploadResult::UnsafePath;
    // No writable non-sticky ancestor can rename/replace the private directory
    // between validation and creation. Root and the directory owner are trusted.
    QString ancestor;
    for (qsizetype index = 1; index < parts.size() - 1; ++index) {
        ancestor += "/" + parts[index];
        Attributes attributes {sftp_lstat(sftp.value, ancestor.toUtf8().constData())};
        if (expired() || !attributes.value || (attributes.value->flags & ownerFields) != ownerFields
            || attributes.value->type != SSH_FILEXFER_TYPE_DIRECTORY
            || (attributes.value->uid != 0 && attributes.value->uid != directory.value->uid)
            || ((attributes.value->permissions & 0022) != 0 && (attributes.value->permissions & 01000) == 0))
            return PrivateUploadResult::UnsafePath;
    }
    const QByteArray path = remotePath.toUtf8();
    sftp_file file = sftp_open(sftp.value, path.constData(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (!file)
        return PrivateUploadResult::UnsafePath;
    auto fail = [&](PrivateUploadResult result) {
        sftp_close(file);
        // This path was exclusively created by us in a validated owner-only
        // directory. No pre-existing file is ever removed on failure.
        sftp_unlink(sftp.value, path.constData());
        return result;
    };
    Attributes created {sftp_fstat(file)};
    if (!created.value || (created.value->flags & ownerFields) != ownerFields
        || created.value->type != SSH_FILEXFER_TYPE_REGULAR
        || created.value->uid != directory.value->uid || (created.value->permissions & 0777) != 0600)
        return fail(PrivateUploadResult::UnsafePath);
    qsizetype written = 0;
    while (written < payload.size()) {
        if (expired())
            return fail(PrivateUploadResult::TransferFailed);
        const auto count = sftp_write(file, payload.constData() + written,
                                      static_cast<size_t>(qMin<qsizetype>(16384, payload.size() - written)));
        if (count <= 0)
            return fail(PrivateUploadResult::TransferFailed);
        written += count;
    }
    Attributes completed {sftp_fstat(file)};
    if (expired() || !completed.value || !(completed.value->flags & SSH_FILEXFER_ATTR_SIZE)
        || completed.value->size != static_cast<uint64_t>(payload.size()))
        return fail(PrivateUploadResult::TransferFailed);
    if (sftp_close(file) != SSH_OK || expired()) {
        sftp_unlink(sftp.value, path.constData());
        return PrivateUploadResult::TransferFailed;
    }
    return PrivateUploadResult::Success;
}

PrivateUploadResult uploadPrivateSftpFile(ssh_session session, const QString &remotePath,
                                          const QByteArray &payload)
{
    if (!session)
        return PrivateUploadResult::InvalidRequest;
    // Inner Session (including cleanup) finishes before we cancel/join the
    // timer. A timeout during cleanup must not return a successful upload.
    TransportDeadline deadline(session);
    const auto result = uploadPrivateSftpFileImpl(session, remotePath, payload);
    return deadline.finish() ? PrivateUploadResult::TransferFailed : result;
}
}
