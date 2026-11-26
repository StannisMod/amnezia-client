#ifndef TWOHOPCONFIG_H
#define TWOHOPCONFIG_H

#include <QJsonObject>
#include <QString>
#include <QVector>
#include <optional>

#include "core/utils/containerEnum.h"

namespace amnezia {

// These are server-side capabilities, not capabilities of the administrator's
// device. The second hop runs on the entry Linux server.
enum class TwoHopTransport { IpTunnel, Proxy };

struct TwoHopProtocol {
    DockerContainer container;
    TwoHopTransport transport;
};

struct TwoHopConfig {
    static constexpr int formatVersion = 1;

    // References to separately stored administrative server records. Credentials
    // and service-client secrets never belong in this public topology descriptor.
    QString id;
    QString entryServerId;
    QString exitServerId;
    DockerContainer entryProtocol = DockerContainer::None;
    DockerContainer exitProtocol = DockerContainer::None;

    static QVector<TwoHopProtocol> protocols();
    static bool supports(DockerContainer container);

    bool isValid(QString *error = nullptr) const;
    QJsonObject toJson() const;
    static std::optional<TwoHopConfig> fromJson(const QJsonObject &json, QString *error = nullptr);
};

// The journal describes *acknowledged* steps. A lost reply leaves a pending
// action, not a guessed success. The worker must reconcile that action against
// the hosts before recording its receipt or retrying it.
struct TwoHopOperation {
    enum class Step {
        Preflight,
        PrepareExit,
        PrepareEntry,
        Verify,
        Activate,
        Complete,
        RemoveEntry,
        RemoveExit,
        Removed
    };

    TwoHopConfig topology;
    QString id;
    Step step = Step::Preflight;
    bool pending = false;
    quint64 revision = 0;

    bool begin(QString *error = nullptr);
    bool acknowledge(const QString &operationId, Step completedStep, quint64 expectedRevision,
                     QString *error = nullptr);
    bool requestRemoval(QString *error = nullptr);
    bool interruptForRemoval(QString *error = nullptr);
    bool canIssueProfiles() const;
    bool isValid(QString *error = nullptr) const;
    QJsonObject toJson() const;
    static std::optional<TwoHopOperation> fromJson(const QJsonObject &json, QString *error = nullptr);
    static QString stepName(Step step);
};

} // namespace amnezia
#endif
