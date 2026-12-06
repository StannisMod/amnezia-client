#ifndef SECUREQSETTINGS_H
#define SECUREQSETTINGS_H

#include <QMutex>
#include <QMutexLocker>
#include <QRecursiveMutex>
#include <QObject>
#include <QSettings>

#include "../client/3rd/qtkeychain/qtkeychain/keychain.h"

class SecureQSettings : public QObject
{
    Q_OBJECT

public:
    explicit SecureQSettings(const QString &organization, const QString &application = QString(),
                             QObject *parent = nullptr, bool enableEncryption = true);

    QVariant value(const QString &key, const QVariant &defaultValue = QVariant()) const;
    // Read-only key enumeration (e.g. discovering stored two-hop journals).
    QStringList allKeys() const;
    void setValue(const QString &key, const QVariant &value);
    void remove(const QString &key);
    // Flush pending writes before a caller performs irreversible remote work.
    bool sync();

    QByteArray backupAppConfig() const;
    bool restoreAppConfig(const QByteArray &json);

    void clearSettings();

private:
    QByteArray encryptText(const QByteArray &value) const;
    QByteArray decryptText(const QByteArray &ba) const;

    bool encryptionRequired() const;
    bool encryptKey(const QString &key) const;
    bool isExcludedFromBackup(const QString &key) const;

    QByteArray getEncKey() const;
    QByteArray getEncIv() const;

    static QByteArray getSecTag(const QString &tag);
    static void setSecTag(const QString &tag, const QByteArray &data);

    QSettings m_settings;

    mutable QHash<QString, QVariant> m_cache;

    QStringList encryptedKeys; // encode only key listed here
    // only this fields need for backup
    QStringList m_fieldsToBackup = {
        "Conf/", "Servers/",
    };

    // The two-hop deployment chain (journal, plans, receipts) is public
    // cross-host history: restoring it after a reinstall brings the pair back,
    // while administration still requires fresh SSH credentials. Only truly
    // private or in-flight mutation caches stay out of backups.
    QStringList m_fieldsExcludedFromBackup = {
        "Conf/installationUuid", "Conf/proxyUrls/", "Conf/serverMigration",
        "Conf/twoHopUserActions/",
        "Conf/twoHopUserProfiles/",
        "Conf/twoHopUserPending/",
        "Conf/twoHopUserExportPending/",
        "Conf/twoHopStagedTransfers/",
        "Conf/twoHopStagedUserActions/",
        "Conf/twoHopPrerequisites/",
    };

    mutable QByteArray m_key;
    mutable QByteArray m_iv;

    const QByteArray magicString { "EncData" }; // Magic keyword used for mark encrypted QByteArray

    bool m_encryptionEnabled;

    mutable QRecursiveMutex m_mutex;
};

#endif // SECUREQSETTINGS_H
