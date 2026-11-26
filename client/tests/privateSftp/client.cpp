#include <QCoreApplication>
#include <QFile>
#include <QCryptographicHash>
#include <cstdio>
#include <libssh/libssh.h>
#include "core/utils/selfhosted/privateSftpUpload.h"
#include "core/utils/selfhosted/sshTransportDeadline.h"
#include "core/utils/selfhosted/pinnedSshSession.h"

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    if (args.size() < 5)
        return 10;
    if ((args.size() == 6 && (args[4] == "--pinned-upload" || args[4] == "--pinned-command"))
        || (args.size() == 8 && args[4] == "--pinned-download")) {
        QFile secret(args[2]);
        if (!secret.open(QIODevice::ReadOnly))
            return 20;
        amnezia::ServerCredentials credentials;
        credentials.hostName = "127.0.0.1";
        credentials.userName = "root";
        credentials.port = args[1].toInt();
        credentials.secretData = QString::fromUtf8(secret.readAll());
        amnezia::SshIdentity identity;
        identity.address = "127.0.0.1";
        identity.algorithm = "ssh-ed25519";
        identity.fingerprint = "SHA256:" + QString::fromLatin1(
            QCryptographicHash::hash(QByteArray::fromBase64(args[3].toLatin1()), QCryptographicHash::Sha256)
                .toBase64(QByteArray::OmitTrailingEquals));
        amnezia::PinnedSshSession pinned;
        if (!pinned.connect(credentials, identity).isEmpty())
            return 21;
        if (args[4] == "--pinned-download") {
            QByteArray payload("must-be-cleared");
            const auto error = pinned.downloadPrivate(args[5], args[6].toLongLong(), args[7].toLatin1(), payload);
            if (!error.isEmpty())
                return payload.isEmpty() ? 25 : 30;
            if (QCryptographicHash::hash(payload, QCryptographicHash::Sha256).toHex() != args[7].toLatin1())
                return 30;
            // A successful private read leaves this same reviewed session usable.
            return pinned.executeBoundedPublic("printf '{\"complete\":true}'").succeeded() ? 0 : 26;
        }
        if (args[4] == "--pinned-command") {
            QString command;
            if (args[5] == "encoded-public-python") {
                const auto source = QByteArray("import json\nprint(json.dumps({'complete':True},separators=(',',':')))\n");
                // Preserve the production transport's rejection, including on
                // this already-authenticated real SSH connection.
                if (pinned.executeBoundedPublic(QString::fromUtf8(source)).succeeded())
                    return 31;
                command = "python3 -I -c \"import base64;exec(base64.b64decode('"
                    + QString::fromLatin1(source.toBase64()) + "'))\"";
            } else command = args[5] == "stall" ? QStringLiteral("sleep 60") : QStringLiteral(
                "python3 -I -c 'import os; os.write(2,b\"x\"*131072); os.write(1,b\"{\\\"complete\\\":true}\")'");
            const auto result = pinned.executeBoundedPublic(command);
            if (!result.succeeded())
                return 22;
            std::fwrite(result.output.constData(), 1, static_cast<size_t>(result.output.size()), stdout);
            return 0;
        }
        QFile input;
        if (!input.open(stdin, QIODevice::ReadOnly))
            return 23;
        return pinned.uploadPrivate(args[5], input.readAll()).isEmpty() ? 0 : 24;
    }
    ssh_session session = ssh_new();
    if (!session)
        return 11;
    int port = args[1].toInt();
    const char *host = "127.0.0.1";
    const char *user = "root";
    long timeout = 5;
    ssh_options_set(session, SSH_OPTIONS_HOST, host);
    ssh_options_set(session, SSH_OPTIONS_USER, user);
    ssh_options_set(session, SSH_OPTIONS_PORT, &port);
    ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout);
    if (ssh_connect(session) != SSH_OK)
        return 12;
    ssh_key hostKey = nullptr;
    char *encoded = nullptr;
    if (ssh_get_server_publickey(session, &hostKey) != SSH_OK
        || ssh_pki_export_pubkey_base64(hostKey, &encoded) != SSH_OK
        || QByteArray(encoded) != args[3].toLatin1())
        return 13;
    ssh_string_free_char(encoded);
    ssh_key_free(hostKey);
    ssh_key key = nullptr;
    if (ssh_pki_import_privkey_file(args[2].toUtf8().constData(), nullptr, nullptr, nullptr, &key) != SSH_OK
        || ssh_userauth_publickey(session, user, key) != SSH_AUTH_SUCCESS)
        return 14;
    ssh_key_free(key);
    if (args.size() == 5 && args[4] == "--stall-command") {
        long noTimeout = 0;
        ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &noTimeout);
        libssh::TransportDeadline deadline(session);
        ssh_channel channel = ssh_channel_new(session);
        if (!channel || ssh_channel_open_session(channel) != SSH_OK
            || ssh_channel_request_exec(channel, "sleep 60") != SSH_OK)
            return 16;
        char byte;
        ssh_channel_read(channel, &byte, 1, 0);
        const bool expired = deadline.finish();
        ssh_channel_free(channel);
        ssh_disconnect(session);
        ssh_free(session);
        return expired ? 3 : 17;
    }
    if (args.size() == 8 && args[4] == "--download") {
        QByteArray payload("must-be-cleared");
        const auto result = libssh::downloadPrivateSftpFile(
            session, args[5], args[6].toLongLong(), args[7].toLatin1(), payload);
        const bool valid = result == libssh::PrivateDownloadResult::Success
            ? QCryptographicHash::hash(payload, QCryptographicHash::Sha256).toHex() == args[7].toLatin1()
            : payload.isEmpty();
        ssh_disconnect(session);
        ssh_free(session);
        return valid ? static_cast<int>(result) : 30;
    }
    QFile input;
    if (!input.open(stdin, QIODevice::ReadOnly))
        return 15;
    const auto payload = input.readAll();
    int result = 0;
    for (qsizetype index = 4; index < args.size(); ++index) {
        result = static_cast<int>(libssh::uploadPrivateSftpFile(session, args[index], payload));
        std::printf("%d\n", result);
        if (result)
            break;
    }
    ssh_disconnect(session);
    ssh_free(session);
    return result;
}
